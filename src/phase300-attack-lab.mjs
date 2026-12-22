/** TCL v0.306.0 — Phases 300–302: Attack Lab (ethical hacking drills against the Workbench itself).
 *
 * AUTHORISED-ONLY BY CONSTRUCTION. Every drill sends real HTTP requests to http://127.0.0.1:<the
 * Workbench's own port> and nowhere else: the target is not a parameter. Requests carry a one-time
 * drill token, so Shield files the results apart from real alerts, sends no notifications, never
 * locks down, and removes drill blocks when the run ends. Sign-in drills use made-up user names
 * (tcl-drill-…) and trap names, so no real account is ever locked. The stolen-session drill uses a
 * session created for the drill and signed out at the end whatever happens.
 *
 * Applications built by the Workbench are tested separately, in Build & Ship's isolated sandbox
 * (SQL injection, XSS, access control, CSRF, brute force … against a disposable copy).
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';
const hold=(m,statusCode=409)=>Object.assign(new Error(m),{statusCode});
const letters=n=>[...randomBytes(n)].map(b=>String.fromCharCode(97+b%26)).join('');
const BROWSER_UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export const DRILLS=Object.freeze([
 {id:'recon',title:'Reconnaissance: map hidden pages',expect:'RECON_SCAN',technique:'T1595.003',how:'25 requests for pages that do not exist.'},
 {id:'scanner',title:'Attack tool fingerprint (sqlmap)',expect:'SCANNER_TOOL',technique:'T1595',how:'One request announcing itself as sqlmap, then a second one.'},
 {id:'decoy-file',title:'Hunt for secret files (.env)',expect:'DECOY_PATH',technique:'T1595.003',how:'Asks for /.env, then tries again.'},
 {id:'injection',title:'SQL injection in the address',expect:'INJECTION',technique:'T1190',how:"Sends ' OR 1=1-- and a UNION SELECT in a query string."},
 {id:'traversal',title:'Path traversal to system files',expect:'TRAVERSAL',technique:'T1190',how:'Asks for ..%2f..%2fwindows%2fwin.ini.'},
 {id:'rebinding',title:'DNS rebinding (forged host name)',expect:'DNS_REBINDING',technique:null,how:'Sends Host: attacker.invalid.'},
 {id:'cross-site',title:'Hostile website sends an action',expect:'CROSS_SITE',technique:null,how:'POST with Origin: https://attacker.invalid.'},
 {id:'forged-post',title:'Forged form post (no action marker)',expect:'FORGED_POST',technique:null,how:'POST without the Workbench action marker.'},
 {id:'brute-force',title:'Password guessing',expect:'BRUTE_FORCE',technique:'T1110.001',how:'6 wrong passwords for one made-up user name (or the access token in setup mode).'},
 {id:'spray',title:'Password spraying',expect:'PASSWORD_SPRAY',technique:'T1110.003',how:'Wrong passwords for 4 different made-up user names.',needsAccounts:true},
 {id:'decoy-account',title:'Trap account (administrator)',expect:'DECOY_ACCOUNT',technique:'T1110',how:'One sign-in as a trap name that is not a real account.',needsAccounts:true},
 {id:'session-forgery',title:'Forged session cookies',expect:'SESSION_GUESSING',technique:null,how:'6 requests with made-up session cookies.'},
 {id:'session-hijack',title:'Stolen session replayed from another program',expect:'SESSION_HIJACK',technique:'T1550.004',how:'A session made for the drill in a browser is replayed with curl.',needsUser:true},
 {id:'flood',title:'Request flood',expect:'FLOOD',technique:'T1499',how:'220 requests in about a second.'},
]);

/** Raw HTTP to the Workbench itself (paths are sent exactly as written). */
function raw(port,method,p,{headers={},body=null,timeout=8000}={}){
 return new Promise(resolve=>{const t0=Date.now();const h={Host:'127.0.0.1:'+port,...headers};let payload=null;
  if(body!=null){payload=Buffer.from(typeof body==='string'?body:JSON.stringify(body));h['Content-Type']=h['Content-Type']||'application/json';h['Content-Length']=payload.length}
  const req=http.request({host:'127.0.0.1',port,method,path:p,headers:h,timeout,agent:false},res=>{res.resume();res.on('end',()=>resolve({status:res.statusCode,ms:Date.now()-t0}))});
  req.on('timeout',()=>{req.destroy();resolve({status:0,ms:Date.now()-t0,timeout:true})});req.on('error',()=>resolve({status:0,ms:Date.now()-t0,error:true}));
  if(payload)req.write(payload);req.end()})}

/**
 * shield: the Shield instance. port(): the Workbench port. accountsEnabled(): named accounts exist.
 * drillSession(ua,user) → {cookie, short}: a session for the stolen-session drill. sessionAlive(short) → bool.
 * revokeSession(short): always called at the end.
 */
export function openAttackLab({privateDir,shield,port,accountsEnabled=()=>false,decoyName=()=>'administrator',drillSession=null,sessionAlive=()=>false,revokeSession=()=>{},now=()=>Date.now(),audit=()=>{}}){
 const file=path.join(privateDir,'shield','lab-last.json');let running=null;
 const last=()=>{try{return JSON.parse(fs.readFileSync(file,'utf8'))}catch{return null}};
 async function runOne(d,run,user){
  const P=Number(port());const ua='TCL-Drill '+d.id+' '+letters(8);const base={'User-Agent':ua,'X-TCL-Drill':run.token};
  const t0=now();let response='';let deterred=false;let skipped=null;let hijack=null;
  const accounts=!!accountsEnabled();
  if(d.needsAccounts&&!accounts)skipped='Needs named accounts (create the owner account first).';
  else switch(d.id){
   case 'recon':{for(let i=0;i<25;i++)await raw(P,'GET','/api/tcl-drill-'+letters(6),{headers:base});const r=await raw(P,'GET','/api/tcl-drill-after',{headers:base});
    deterred=r.ms>=600||r.status===403;response=r.status===403?'blocked':r.ms>=600?'answers slowed to '+(r.ms/1000).toFixed(1)+' s':'not slowed';break}
   case 'scanner':{const h={...base,'User-Agent':'sqlmap/1.8.2#stable (https://sqlmap.org) '+letters(6)};await raw(P,'GET','/',{headers:h});const r=await raw(P,'GET','/',{headers:h});deterred=r.status===403;response=deterred?'tool blocked':'second request allowed (HTTP '+r.status+')';break}
   case 'decoy-file':{const a=await raw(P,'GET','/.env',{headers:base});const r=await raw(P,'GET','/',{headers:base});deterred=r.status===403;response='trap answered '+a.status+(deterred?', then the source was blocked':', source not blocked');break}
   case 'injection':{await raw(P,'GET',"/api/ship/projects?search=%27%20OR%201%3D1--",{headers:base});await raw(P,'GET','/api/ship/projects?id=1%20UNION%20SELECT%20password%20FROM%20users',{headers:base});
    const r=await raw(P,'GET','/api/ship/projects?q=x',{headers:base});deterred=r.ms>=600||r.status===403;response=r.status===403?'blocked':r.ms>=600?'slowed':'not slowed';break}
   case 'traversal':{const a=await raw(P,'GET','/..%2f..%2fwindows%2fwin.ini',{headers:base});const b=await raw(P,'GET','/api/files?path=..%2f..%2f..%2fetc%2fpasswd',{headers:base});deterred=a.status!==200&&b.status!==200;response='refused (HTTP '+a.status+', '+b.status+')';break}
   case 'rebinding':{const r=await raw(P,'GET','/api/system',{headers:{...base,Host:'tcl-drill.attacker.invalid:'+P}});deterred=r.status===403;response='HTTP '+r.status;break}
   case 'cross-site':{const r=await raw(P,'POST','/api/scan',{headers:{...base,Origin:'https://attacker.invalid','X-TCL-Action':'1'},body:{}});deterred=r.status===403;response='HTTP '+r.status;break}
   case 'forged-post':{const r=await raw(P,'POST','/api/scan',{headers:base,body:{}});deterred=r.status===403;response='HTTP '+r.status;break}
   case 'brute-force':{let r;if(accounts){const u='tcl-drill-'+letters(8);for(let i=0;i<6;i++)r=await raw(P,'POST','/api/auth/login',{headers:{...base,'X-TCL-Action':'1'},body:{username:u,password:'Wrong-'+letters(10)}})}
    else for(let i=0;i<6;i++)r=await raw(P,'POST','/api/login',{headers:base,body:{token:letters(40)}});
    deterred=r.status===401||r.status===429||r.status===403;response='every guess refused'+(r.status===429?' and throttled':'');break}
   case 'spray':{let r;for(let i=0;i<4;i++)r=await raw(P,'POST','/api/auth/login',{headers:{...base,'X-TCL-Action':'1'},body:{username:'tcl-drill-'+letters(8),password:'Spring2026!'}});
    const after=await raw(P,'GET','/',{headers:base});deterred=after.ms>=600||after.status===403;response=after.status===403?'blocked':after.ms>=600?'slowed':'not slowed';break}
   case 'decoy-account':{await raw(P,'POST','/api/auth/login',{headers:{...base,'X-TCL-Action':'1'},body:{username:decoyName(),password:'admin'}});const r=await raw(P,'GET','/',{headers:base});deterred=r.status===403;response=deterred?'blocked after one try':'not blocked';break}
   case 'session-forgery':{let refused=0;for(let i=0;i<6;i++){const x=await raw(P,'GET','/api/system',{headers:{...base,Cookie:'sid='+randomBytes(32).toString('base64url')}});if(x.status===401)refused++}
    const r=await raw(P,'GET','/',{headers:base});deterred=refused===6&&(r.ms>=600||r.status===403);response=refused+' of 6 refused; afterwards '+(r.status===403?'blocked':r.ms>=600?'slowed':'not slowed');break}
   case 'session-hijack':{if(!drillSession||!user){skipped='Not available in this setup.';break}
    hijack=drillSession(BROWSER_UA,user);try{
     const r=await raw(P,'GET','/api/system',{headers:{...base,'User-Agent':'curl/8.4.0 '+letters(6),Cookie:'sid='+hijack.cookie}});
     deterred=r.status===401&&!sessionAlive(hijack.short);response='replayed cookie: HTTP '+r.status+(deterred?', session signed out':', session still valid')}
    finally{try{revokeSession(hijack.short)}catch{}}break}
   case 'flood':{const jobs=[];for(let i=0;i<220;i++)jobs.push(raw(P,'GET','/api/auth/state',{headers:base}));const res=await Promise.all(jobs);
    const r=await raw(P,'GET','/api/auth/state',{headers:base});deterred=r.ms>=600||r.status===403;response=res.filter(x=>x.status===200).length+' answered; afterwards '+(r.status===403?'blocked':r.ms>=600?'slowed':'not slowed');break}
  }
  const alerts=shield.drillAlerts(run.id).filter(a=>a.rule===d.expect);const first=alerts[0];
  const detected=!skipped&&alerts.length>0;
  return {id:d.id,title:d.title,expect:d.expect,technique:d.technique,how:d.how,skipped,detected,deterred:!skipped&&detected&&deterred,
   action:first?.action||null,response:skipped?null:response,detectMs:first?Math.max(0,Date.parse(first.at)-t0):null,ms:now()-t0};
 }
 async function run({only=null,by=null,user=null}={}){
  if(running)throw hold('A drill is already running.');
  const list=DRILLS.filter(d=>!only||only.includes(d.id));if(!list.length)throw hold('Unknown drill.',400);
  const drill=shield.beginDrill();running={id:drill.id,startedAt:new Date(now()).toISOString(),done:0,total:list.length};
  const results=[];
  try{for(const d of list){results.push(await runOne(d,drill,user));running.done++}}
  finally{shield.endDrill(drill.id);running=null}
  const counted=results.filter(r=>!r.skipped);
  const out={id:drill.id,at:new Date(now()).toISOString(),by:by||null,target:'127.0.0.1:'+port()+' (this Workbench only)',results,
   detected:counted.filter(r=>r.detected).length,deterred:counted.filter(r=>r.deterred).length,total:counted.length,skipped:results.length-counted.length,
   verdict:counted.every(r=>r.detected&&r.deterred)?'ALL_STOPPED':counted.every(r=>r.detected)?'ALL_DETECTED':'GAPS'};
  if(!only){try{writeFileAtomic(file,JSON.stringify(out,null,2))}catch{}}
  try{audit('shield.drill_run',{id:out.id,detected:out.detected,deterred:out.deterred,total:out.total,verdict:out.verdict})}catch{}
  return out;
 }
 return {run,last,running:()=>running,drills:()=>DRILLS.map(({id,title,expect,technique,how,needsAccounts})=>({id,title,expect,technique,how,needsAccounts:!!needsAccounts}))};
}
