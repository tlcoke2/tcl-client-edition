/** TCL v0.258.0 — Phases 253–256: My Apps — keep deployed apps running.
 *
 * Every minute, each live app (for example the CRM you deployed) is checked on its own /health
 * endpoint on 127.0.0.1. Two failed checks in a row mark it DOWN: the Workbench records an
 * incident, raises an `app.down` event (webhooks, notifications) and — if automatic restart is on —
 * starts its containers again (the database first), at most once every 10 minutes. When the app
 * answers again it is marked UP and `app.recovered` is raised.
 * Also: 24-hour uptime and response time, a Restart button and the latest log lines (secrets removed).
 */
import fs from 'node:fs';
import path from 'node:path';
import {writeFileAtomic,redactText} from './phase208-reliability.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
export const DEFAULT_APP_POLICY=Object.freeze({enabled:true,autoRestart:true,intervalSec:60,failuresBeforeDown:2,restartCooldownMin:10});
const DAY=86_400_000;

/** Container names for a live app (full-stack apps also have a database container). */
export function containersFor({projectId,id,revision,fullStack}){
 projectId=projectId??id;if(!/^[a-f0-9]{24}$/.test(String(projectId))||!Number.isInteger(+revision))throw hold('Invalid app.',400);
 return fullStack?{app:`tcl-ship-${projectId}-r${revision}`,db:`tcl-ship-${projectId}-db`}:{app:`tcl-ship-${projectId}-r${revision}`,db:null};
}

export function openAppMonitor({privateDir,listApps,exec,fetchFn=globalThis.fetch,now=()=>Date.now(),audit=()=>{},notify=()=>{}}){
 const dir=path.join(privateDir,'apps');const file=path.join(dir,'monitor.json');
 let st={policy:{...DEFAULT_APP_POLICY},apps:{},known:[]};
 try{const j=JSON.parse(fs.readFileSync(file,'utf8'));st={...st,...j,policy:{...DEFAULT_APP_POLICY,...(j.policy||{})}}}catch{}
 let dirty=false;const save=()=>{try{fs.mkdirSync(dir,{recursive:true});writeFileAtomic(file,JSON.stringify(st));dirty=false}catch{}};
 const iso=t=>new Date(t??now()).toISOString();
 const run=async(args,timeoutMs=15000)=>{try{const r=await exec(args,{timeoutMs});return {ok:r.code===0,out:String(r.stdout||'').trim(),err:String(r.stderr||'').trim()}}catch(e){return {ok:false,out:'',err:String(e.message)}}};
 const rec=id=>st.apps[id]??={samples:[],state:'UNKNOWN',since:iso(),fails:0,incidents:[],restarts:[]};

 async function probe(app){
  const t0=now();
  try{const r=await fetchFn(`http://127.0.0.1:${app.port}/health`,{signal:AbortSignal.timeout(5000)});return {ok:r.status===200,status:r.status,ms:now()-t0}}
  catch(e){return {ok:false,status:0,ms:now()-t0,error:/timeout|abort/i.test(String(e?.name)+e?.message)?'no answer within 5 s':'connection refused'}}
 }
 async function containerState(app){
  const c=containersFor(app);const one=async n=>{if(!n)return null;const r=await run(['inspect','--format','{{.State.Status}}',n],8000);return r.ok?r.out:(/Cannot connect|daemon|pipe/i.test(r.err)?'docker-down':'missing')};
  return {app:await one(c.app),db:await one(c.db)};
 }
 async function restartContainers(app,why){
  const c=containersFor(app);const steps=[];
  const cs=await containerState(app);
  if(cs.app==='docker-down')return {status:'MANUAL',detail:'Docker is not running. Start Docker Desktop (TCL-E101); the app starts with it.',steps};
  if(cs.app==='missing')return {status:'MANUAL',detail:'The app container no longer exists. Deploy the project again from Build & Ship.',steps};
  if(c.db&&cs.db!=='running'){const r=await run(['start',c.db],30000);steps.push('database '+(r.ok?'started':'failed to start'))}
  const r=await run(cs.app==='running'?['restart','-t','10',c.app]:['start',c.app],45000);
  steps.push('app '+(r.ok?(cs.app==='running'?'restarted':'started'):'failed: '+redactText(r.err).slice(0,160)));
  const a=rec(app.id);a.restarts.push({at:iso(),why,ok:r.ok});a.restarts=a.restarts.filter(x=>now()-Date.parse(x.at)<7*DAY).slice(-50);dirty=true;
  audit('app.restarted',{project:app.id,why,ok:r.ok});
  return {status:r.ok?'STARTED':'FAILED',detail:steps.join(', ')+'.',steps};
 }

 let busy=false;
 async function tick(){
  if(busy||!st.policy.enabled)return null;busy=true;
  try{
   const apps=await listApps();const ids=new Set(apps.map(a=>a.id));
   st.known=apps.map(a=>({id:a.id,title:a.title,port:a.port}));
   for(const id of Object.keys(st.apps))if(!ids.has(id)){delete st.apps[id];dirty=true}
   for(const app of apps){
    if(app.busy)continue; // a deploy or rollback is in progress for this project
    const a=rec(app.id);const p=await probe(app);
    a.samples.push({t:now(),ok:p.ok,ms:p.ms,s:p.status});a.samples=a.samples.filter(x=>now()-x.t<DAY);a.lastCheckAt=iso();dirty=true;
    if(p.ok){a.fails=0;
     if(a.state!=='UP'){const was=a.state;a.state='UP';a.since=iso();const inc=a.incidents.at(-1);
      if(inc&&!inc.end){inc.end=iso();inc.minutes=Math.round((Date.parse(inc.end)-Date.parse(inc.start))/60000);audit('app.recovered',{project:app.id,title:app.title,downMinutes:inc.minutes});notify({kind:'recovered',app,incident:inc})}
      else if(was==='UNKNOWN')a.since=iso()}
     continue}
    a.fails++;
    if(a.fails<st.policy.failuresBeforeDown||a.state==='DOWN'&&!st.policy.autoRestart)continue;
    if(a.state!=='DOWN'){a.state='DOWN';a.since=iso();const cs=await containerState(app);
     const reason=cs.app==='docker-down'?'Docker is not running':cs.app==='missing'?'the app container is missing':cs.app&&cs.app!=='running'?'the app container is '+cs.app:cs.db&&cs.db!=='running'?'the database container is '+(cs.db==='missing'?'missing':cs.db):'the app is running but /health '+(p.status?'returned HTTP '+p.status:'did not answer ('+(p.error||'error')+')');
     a.incidents.push({start:iso(),end:null,reason});a.incidents=a.incidents.slice(-20);
     audit('app.down',{project:app.id,title:app.title,reason});notify({kind:'down',app,reason})}
    const last=a.restarts.at(-1);
    if(st.policy.autoRestart&&(!last||now()-Date.parse(last.at)>=st.policy.restartCooldownMin*60_000)){
     const r=await restartContainers(app,'automatic');const inc=a.incidents.at(-1);if(inc)inc.action=(inc.action?inc.action+'; ':'')+'automatic restart: '+r.status.toLowerCase()}
   }
  }finally{busy=false;if(dirty)save()}
  return list();
 }
 function summary(app){
  const a=st.apps[app.id]||{samples:[],state:'UNKNOWN',incidents:[],restarts:[]};const s=a.samples||[];const ok=s.filter(x=>x.ok);
  return {id:app.id,title:app.title,url:app.url,port:app.port,revision:app.revision,fullStack:!!app.fullStack,state:a.state,since:a.since||null,lastCheckAt:a.lastCheckAt||null,
   uptime24h:s.length?+(ok.length/s.length*100).toFixed(2):null,checks24h:s.length,lastMs:s.at(-1)?.ms??null,avgMs:ok.length?Math.round(ok.reduce((x,y)=>x+y.ms,0)/ok.length):null,
   incidents:(a.incidents||[]).slice(-5).reverse(),restarts24h:(a.restarts||[]).filter(x=>now()-Date.parse(x.at)<DAY).length,
   history:bucket(s)};
 }
 // 24 one-hour buckets for a small uptime strip: share of passed checks, or null for no data.
 function bucket(s){const out=[];const end=now();for(let i=23;i>=0;i--){const lo=end-(i+1)*3600_000,hi=end-i*3600_000;const b=s.filter(x=>x.t>lo&&x.t<=hi);out.push(b.length?+(b.filter(x=>x.ok).length/b.length).toFixed(2):null)}return out}
 let lastApps=[];
 async function list(){lastApps=await listApps();return {policy:{...st.policy},apps:lastApps.map(summary)}}
 const find=async id=>{const a=(await listApps()).find(x=>x.id===id);if(!a)throw hold('That project has no live deployment.',404);return a};
 async function restart(id,{actor=null}={}){const app=await find(id);const r=await restartContainers(app,'manual'+(actor?' by '+actor:''));setTimeout(()=>{tick().catch(()=>{})},4000).unref?.();return r}
 async function logs(id,{tail=120}={}){const app=await find(id);const c=containersFor(app);const n=Math.max(20,Math.min(400,parseInt(tail,10)||120));
  const r=await run(['logs','--timestamps','--tail',String(n),c.app],15000);
  if(!r.ok&&!r.out)throw hold(/Cannot connect|daemon|pipe/i.test(r.err)?'Docker is not running (TCL-E101).':'Could not read the logs: '+redactText(r.err).slice(0,200));
  return {container:c.app,lines:redactText((r.out+'\n'+r.err).trim()).split(/\r?\n/).slice(-n)}}
 async function checkNow(id){await find(id);await tick();return summary((await listApps()).find(x=>x.id===id))}
 function setPolicy(p={}){const n={...st.policy};
  for(const k of ['enabled','autoRestart'])if(k in p)n[k]=!!p[k];
  if('intervalSec' in p){const v=parseInt(p.intervalSec,10);if(!(v>=30&&v<=900))throw hold('Check interval must be 30–900 seconds.',400);n.intervalSec=v}
  st.policy=n;save();schedule();return {...n}}
 let timer=null;
 function schedule(){if(timer)clearInterval(timer);timer=null;if(!st.policy.enabled)return;timer=setInterval(()=>{tick().catch(()=>{})},st.policy.intervalSec*1000);timer.unref?.()}
 function stop(){if(timer)clearInterval(timer);timer=null;if(dirty)save()}
 return {tick,list,restart,logs,checkNow,setPolicy,schedule,stop,policy:()=>({...st.policy}),hasKnownApps:()=>(st.known||[]).length>0};
}
/** True if a previous run saw live apps — used to start monitoring at Workbench start-up. */
export function knownLiveApps(privateDir){try{return (JSON.parse(fs.readFileSync(path.join(privateDir,'apps','monitor.json'),'utf8')).known||[]).length>0}catch{return false}}
