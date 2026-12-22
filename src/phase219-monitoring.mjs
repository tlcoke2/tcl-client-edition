/** TCL v0.222.0 — Phases 219–220: platform monitoring and managed updates.
 * - Operational health, capacity and availability: uptime, memory, event-loop delay,
 *   request rate and error rate, running jobs, sessions, disk use of protected folders,
 *   Docker and Ollama reachability, with thresholds and history (last 24 h, 5-min samples).
 * - Managed updates: an update package (MANIFEST + .sig) is verified against the pinned
 *   publisher key and the running version before anyone runs its installer.
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {monitorEventLoopDelay} from 'node:perf_hooks';
import {createPublicKey,createHash,verify as edVerify} from 'node:crypto';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});

function dirSize(d,limit=200_000){let bytes=0,files=0;const stack=[d];while(stack.length&&files<limit){const x=stack.pop();let ents;try{ents=fs.readdirSync(x,{withFileTypes:true})}catch{continue}
 for(const e of ents){const f=path.join(x,e.name);if(e.isSymbolicLink())continue;if(e.isDirectory())stack.push(f);else if(e.isFile()){try{bytes+=fs.statSync(f).size;files++}catch{}}}}return {bytes,files}}

export function openMonitoring({base,now=()=>Date.now(),probes={}}={}){
 const loop=monitorEventLoopDelay({resolution:20});loop.enable();
 const started=now();let requests=0,errors5xx=0;const samples=[];
 const counter={request(status){requests++;if(status>=500)errors5xx++}};
 function sample(){
  const mem=process.memoryUsage();const s={at:new Date(now()).toISOString(),rssMb:Math.round(mem.rss/1e6),heapMb:Math.round(mem.heapUsed/1e6),loopP99Ms:+(loop.percentile(99)/1e6).toFixed(1),requests,errors5xx,load1:+os.loadavg()[0].toFixed(2)};
  loop.reset();requests=0;errors5xx=0;samples.push(s);if(samples.length>288)samples.shift();return s;
 }
 const timer=setInterval(sample,300_000);timer.unref?.();
 async function snapshot(extra={}){
  const mem=process.memoryUsage();const cur={rssMb:Math.round(mem.rss/1e6),heapMb:Math.round(mem.heapUsed/1e6),loopP99Ms:+(loop.percentile(99)/1e6).toFixed(1)};
  const disk={private:dirSize(path.join(base,'.private')),backups:dirSize(path.join(base,'.backups'))};
  let free=null;try{const st=fs.statfsSync(base);free=Math.round(st.bavail*st.bsize/1e9*10)/10}catch{}
  const svc={};for(const [k,fn] of Object.entries(probes)){const t0=Date.now();try{const ok=await Promise.race([fn(),new Promise(r=>setTimeout(()=>r(false),3000))]);svc[k]={ok:!!ok,ms:Date.now()-t0}}catch{svc[k]={ok:false,ms:Date.now()-t0}}}
  const last=samples.slice(-12);const req=last.reduce((a,s)=>a+s.requests,0)+requests,err=last.reduce((a,s)=>a+s.errors5xx,0)+errors5xx;
  const checks=[];const c=(id,status,detail)=>checks.push({id,status,detail});
  c('MEMORY',cur.rssMb<1500?'PASS':cur.rssMb<3000?'WARN':'FAIL',cur.rssMb+' MB resident');
  c('EVENT_LOOP',cur.loopP99Ms<200?'PASS':cur.loopP99Ms<1000?'WARN':'FAIL','p99 delay '+cur.loopP99Ms+' ms');
  c('ERROR_RATE',!req||err/req<0.01?'PASS':err/req<0.05?'WARN':'FAIL',err+' server error(s) in '+req+' request(s), last hour');
  c('DISK_FREE',free==null?'WARN':free>10?'PASS':free>2?'WARN':'FAIL',free==null?'unknown':free+' GB free');
  c('PROTECTED_DATA',disk.private.bytes<2e9?'PASS':'WARN',Math.round(disk.private.bytes/1e6)+' MB in .private, '+Math.round(disk.backups.bytes/1e6)+' MB in .backups');
  for(const [k,v] of Object.entries(svc))c(k.toUpperCase(),v.ok?'PASS':'WARN',(v.ok?'reachable':'not reachable')+' ('+v.ms+' ms)');
  return {at:new Date(now()).toISOString(),uptimeHours:+((now()-started)/3600_000).toFixed(2),node:process.version,cpus:os.cpus().length,totalMemGb:+(os.totalmem()/1e9).toFixed(1),current:cur,disk,freeGb:free,services:svc,...extra,
   checks,status:checks.some(x=>x.status==='FAIL')?'DEGRADED':checks.some(x=>x.status==='WARN')?'WATCH':'HEALTHY',history:samples.slice(-288)};
 }
 return {counter,snapshot,sample,stop:()=>{clearInterval(timer);loop.disable()}};
}

const cmp=(a,b)=>{const x=String(a).split('.').map(Number),y=String(b).split('.').map(Number);for(let i=0;i<3;i++){if((x[i]||0)!==(y[i]||0))return (x[i]||0)-(y[i]||0)}return 0};
/** Verifies an update manifest + signature against the pinned publisher key and the running version. */
export function verifyUpdate({manifestText,signatureB64,pinnedPem,runningVersion,channel='stable'}){
 if(!pinnedPem)throw hold('No publisher key is pinned in this Workbench (TCL-RELEASE-SIGNING.pub).',409);
 let m;try{m=JSON.parse(manifestText)}catch{throw hold('The manifest is not valid JSON.',400)}
 let ok=false;try{ok=edVerify(null,Buffer.from(manifestText),createPublicKey(pinnedPem),Buffer.from(String(signatureB64).trim(),'base64'))}catch{}
 const fp='sha256:'+createHash('sha256').update(createPublicKey(pinnedPem).export({type:'spki',format:'der'})).digest('hex');
 const checks=[{id:'SIGNATURE',ok,detail:ok?'Signed by the pinned publisher key '+fp.slice(0,23)+'…':'Signature does NOT match the pinned publisher key — do not install'},
  {id:'CHANNEL',ok:m.channel===channel,detail:'Channel '+(m.channel||'none')+(m.channel===channel?'':' (this Workbench follows '+channel+')')},
  {id:'UPGRADE_PATH',ok:m.from===runningVersion,detail:m.from===runningVersion?'Upgrades the running v'+runningVersion+' to v'+m.release:'Requires v'+m.from+' but this Workbench runs v'+runningVersion},
  {id:'NEWER',ok:cmp(m.release,runningVersion)>0,detail:cmp(m.release,runningVersion)>0?'Newer than the running version':'Not newer than the running version (downgrades are refused)'}];
 return {release:m.release||null,from:m.from||null,phases:m.phases||null,files:Object.keys(m.files||{}).length,ready:checks.every(c=>c.ok),checks,
  next:checks.every(c=>c.ok)?'Stop the Workbench and run Install-v'+m.release+'-Upgrade.cmd from the extracted update folder. The installer re-verifies everything.':'Do not install this package.'};
}
