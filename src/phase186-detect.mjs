/** TCL v0.186.0 — Phase 183: security event collection, detection, incident correlation and
 * tamper-evident storage for applications built and deployed by the Workbench.
 *
 * Generated apps write one JSON line per security-relevant request through the platform layer
 * (tcl-http / tcl-auth): "TCL_SECURITY_EVENT {...}". The Workbench reads them from the container
 * logs (no agent inside the app), runs deterministic detection rules, correlates alerts from the
 * same source into incidents, and stores everything in an HMAC hash-chained log so later edits or
 * deletions are detectable. ATT&CK technique IDs are only given where the mapping is exact.
 */
import fs from 'node:fs';import path from 'node:path';
import {createHash,createHmac,randomBytes,timingSafeEqual} from 'node:crypto';
const sha=t=>createHash('sha256').update(String(t)).digest('hex');

// ------------------------------- Parsing ---------------------------------------------
const PREFIX='TCL_SECURITY_EVENT ';
const ALLOWED=new Set(['ts','type','ip','method','path','query','ua','status','account','known','user','role','reason','origin','target','active']);
/** Extracts events from container log text. Unknown keys are dropped; values are length-limited. */
export function parseEvents(text,{since=null}={}){
 const out=[];
 for(const line of String(text||'').split('\n')){const i=line.indexOf(PREFIX);if(i<0)continue;
  let e;try{e=JSON.parse(line.slice(i+PREFIX.length))}catch{continue}
  if(!e||typeof e!=='object'||typeof e.type!=='string'||!Date.parse(e.ts))continue;
  const c={};for(const [k,v] of Object.entries(e))if(ALLOWED.has(k))c[k]=typeof v==='string'?v.slice(0,200):typeof v==='number'||typeof v==='boolean'||v===null?v:String(v).slice(0,60);
  if(since&&Date.parse(c.ts)<=Date.parse(since))continue;
  out.push(c)}
 return out.sort((a,b)=>Date.parse(a.ts)-Date.parse(b.ts));
}
// ------------------------------- Detection rules -------------------------------------
export const ATTACK_SIGNATURES=/(?:'|%27|")\s*(?:or|and|\|\||;|--|\))|\bunion(?:\s|%20|\+)+(?:all(?:\s|%20|\+)+)?select\b|pg_sleep|\bsleep\s*\(|benchmark\s*\(|<\s*script|%3cscript|onerror\s*=|onload\s*=|javascript:|\.\.(?:\/|%2f|\\)|%2e%2e|\/etc\/passwd|win\.ini|__proto__|constructor(?:\.|%2e|\[)prototype|\$\{jndi:/i;
export const RULES=Object.freeze([
 {id:'BRUTE_FORCE',title:'Password guessing against an account',severity:'high',technique:'T1110 Brute Force'},
 {id:'PASSWORD_SPRAY',title:'Many accounts tried from one source',severity:'high',technique:'T1110.003 Password Spraying'},
 {id:'INJECTION_PROBE',title:'Injection / exploit payloads in requests',severity:'high',technique:'T1190 Exploit Public-Facing Application'},
 {id:'PATH_TRAVERSAL',title:'Attempts to read files outside the app',severity:'medium',technique:'T1190 Exploit Public-Facing Application'},
 {id:'PRIVILEGE_ABUSE',title:'Signed-in user repeatedly refused for actions above their role',severity:'medium',technique:null},
 {id:'CSRF_ATTEMPT',title:'Cross-site request with a session was blocked',severity:'medium',technique:null},
 {id:'SESSION_GUESSING',title:'Invalid or forged session tokens presented',severity:'medium',technique:null},
 {id:'SCANNING',title:'High rate of rejected requests (scanning or fuzzing)',severity:'medium',technique:'T1595 Active Scanning'},
 {id:'ERROR_SPIKE',title:'Burst of server errors (possible exploitation or outage)',severity:'high',technique:null},
 {id:'PRIVILEGED_CHANGE',title:'Administrator account or role change',severity:'low',technique:null},
 {id:'INPUT_ABUSE',title:'Many malformed or oversized requests',severity:'low',technique:null},
]);
const RULE=Object.fromEntries(RULES.map(r=>[r.id,r]));
const T=e=>Date.parse(e.ts);
/** Sliding-window counter: groups events by key and reports groups with >= n events within windowMs. */
function windows(events,keyOf,n,windowMs){
 const by=new Map();for(const e of events){const k=keyOf(e);if(k==null)continue;(by.get(k)||by.set(k,[]).get(k)).push(e)}
 const hits=[];for(const [k,list] of by){let i=0;let best=null;
  for(let j=0;j<list.length;j++){while(T(list[j])-T(list[i])>windowMs)i++;if(j-i+1>=n&&(!best||j-i+1>best.length))best=list.slice(i,j+1)}
  if(best)hits.push({key:k,events:list.filter(e=>T(e)>=T(best[0])&&T(e)<=T(best.at(-1))+windowMs)})}
 return hits;
}
function alert(ruleId,events,key){const r=RULE[ruleId];const ips=[...new Set(events.map(e=>e.ip).filter(Boolean))];
 return {id:sha(ruleId+'|'+key+'|'+events[0].ts).slice(0,16),rule:ruleId,title:r.title,severity:r.severity,technique:r.technique,key:String(key).slice(0,80),ip:ips[0]||'',ips,
  first:events[0].ts,last:events.at(-1).ts,count:events.length,samples:events.slice(0,5).map(e=>({ts:e.ts,type:e.type,method:e.method,path:e.path,query:e.query,status:e.status}))}}
export function detect(events){
 const ev=[...(events||[])].sort((a,b)=>T(a)-T(b));const out=[];const of=t=>ev.filter(e=>e.type===t||(Array.isArray(t)&&t.includes(e.type)));
 for(const h of windows(of(['auth.login_failed','auth.locked_attempt']),e=>e.account||null,5,10*60e3))out.push(alert('BRUTE_FORCE',h.events,h.key));
 for(const e of of('auth.lockout'))if(!out.some(a=>a.rule==='BRUTE_FORCE'&&a.key===e.account))out.push(alert('BRUTE_FORCE',[e],e.account));
 {const fails=of('auth.login_failed');const by=new Map();for(const e of fails){const k=e.ip;(by.get(k)||by.set(k,[]).get(k)).push(e)}
  for(const [ip,list] of by){const accts=new Set(list.map(e=>e.account));if(accts.size>=5&&T(list.at(-1))-T(list[0])<=10*60e3)out.push(alert('PASSWORD_SPRAY',list,ip))}}
 const inj=ev.filter(e=>{let s=(e.path||'')+' '+(e.query||'');try{s+=' '+decodeURIComponent(s)}catch{}return ATTACK_SIGNATURES.test(s)&&e.type!=='probe.path_traversal'});
 for(const h of windows(inj,e=>e.ip||'unknown',1,30*60e3))out.push(alert('INJECTION_PROBE',h.events,h.key));
 for(const h of windows(of('probe.path_traversal'),e=>e.ip||'unknown',1,30*60e3))out.push(alert('PATH_TRAVERSAL',h.events,h.key));
 for(const h of windows(of('access.denied').filter(e=>e.user!=null),e=>String(e.user),2,10*60e3))out.push(alert('PRIVILEGE_ABUSE',h.events,'user '+h.key));
 for(const h of windows(of('csrf.blocked'),e=>e.ip||'unknown',1,30*60e3))out.push(alert('CSRF_ATTEMPT',h.events,h.key));
 for(const h of windows(of('auth.session_invalid'),e=>e.ip||'unknown',5,10*60e3))out.push(alert('SESSION_GUESSING',h.events,h.key));
 for(const h of windows(ev.filter(e=>e.status>=400&&e.status<500),e=>e.ip||'unknown',30,2*60e3))out.push(alert('SCANNING',h.events,h.key));
 for(const h of windows(of(['server.error','server.unavailable']),()=>'app',3,5*60e3))out.push(alert('ERROR_SPIKE',h.events,'app'));
 for(const e of ev.filter(e=>(e.type==='admin.user_created'&&e.role==='admin')||(e.type==='admin.user_updated'&&(e.role==='admin'||e.active===false))))out.push(alert('PRIVILEGED_CHANGE',[e],e.target??''));
 for(const h of windows(of(['input.rejected','input.too_large']),e=>e.ip||'unknown',10,5*60e3))out.push(alert('INPUT_ABUSE',h.events,h.key));
 const rank={high:3,medium:2,low:1,info:0};
 return out.sort((a,b)=>rank[b.severity]-rank[a.severity]||Date.parse(a.first)-Date.parse(b.first));
}
/** Groups alerts from the same source that overlap or follow within 30 minutes into incidents. */
export function correlate(alerts,{gapMs=30*60e3}={}){
 const rank={high:3,medium:2,low:1,info:0};const by=new Map();
 for(const a of [...(alerts||[])].sort((x,y)=>Date.parse(x.first)-Date.parse(y.first))){const k=a.ip||'app';(by.get(k)||by.set(k,[]).get(k)).push(a)}
 const incidents=[];
 for(const [src,list] of by){let cur=null;
  for(const a of list){if(cur&&Date.parse(a.first)-Date.parse(cur.last)<=gapMs){cur.alerts.push(a);if(Date.parse(a.last)>Date.parse(cur.last))cur.last=a.last}
   else{cur={source:src,first:a.first,last:a.last,alerts:[a]};incidents.push(cur)}}}
 return incidents.map(i=>{const sev=i.alerts.reduce((m,a)=>rank[a.severity]>rank[m]?a.severity:m,'info');
  const techniques=[...new Set(i.alerts.map(a=>a.technique).filter(Boolean))];
  return {id:'INC-'+sha(i.source+'|'+i.first).slice(0,10).toUpperCase(),source:i.source,first:i.first,last:i.last,severity:sev,
   title:(i.alerts.length>1?'Coordinated activity: ':'')+i.alerts.map(a=>RULE[a.rule].title).filter((v,k,arr)=>arr.indexOf(v)===k).slice(0,3).join('; '),
   rules:[...new Set(i.alerts.map(a=>a.rule))],techniques,alertIds:i.alerts.map(a=>a.id),events:i.alerts.reduce((n,a)=>n+a.count,0)}})
  .sort((a,b)=>rank[b.severity]-rank[a.severity]||Date.parse(b.last)-Date.parse(a.last));
}
/** Detection coverage: which simulated attacks were seen by the detection rules. */
export function coverage(attacks,alerts){
 const seen=new Set((alerts||[]).map(a=>a.rule));
 const rows=(attacks||[]).filter(a=>a.detectBy&&a.status!=='SKIP').map(a=>({attack:a.id,title:a.title,expected:a.detectBy,detected:seen.has(a.detectBy)}));
 const expected=[...new Set(rows.map(r=>r.expected))];const missed=expected.filter(r=>!seen.has(r));
 return {rows,expected,detected:expected.filter(r=>seen.has(r)),missed,ratio:expected.length?(expected.length-missed.length)/expected.length:1};
}
// ------------------------------- Tamper-evident store --------------------------------
/** Append-only JSONL where every record carries an HMAC over (record + previous HMAC). */
export function openChainedLog(file,key){
 if(!Buffer.isBuffer(key)||key.length<32)throw new Error('Chained log key must be at least 32 bytes');
 fs.mkdirSync(path.dirname(file),{recursive:true,mode:0o700});
 const mac=r=>createHmac('sha256',key).update(JSON.stringify(r)).digest('hex');
 function read(){if(!fs.existsSync(file))return [];return fs.readFileSync(file,'utf8').split('\n').filter(Boolean).map(l=>{try{return JSON.parse(l)}catch{return {corrupt:l.slice(0,80)}}})}
 function verify(){let prev='0'.repeat(64),n=0;const rows=read();
  for(const row of rows){if(row.corrupt!==undefined)return {ok:false,count:n,head:prev,reason:'Unreadable record '+(n+1)};
   const {hmac,...rec}=row;const exp=mac(rec);const a=Buffer.from(String(hmac||'')),b=Buffer.from(exp);
   if(rec.previous!==prev||a.length!==b.length||!timingSafeEqual(a,b))return {ok:false,count:n,head:prev,reason:'Chain broken at record '+(n+1)};prev=hmac;n++}
  return {ok:true,count:n,head:prev};}
 function append(kind,data){const v=verify();if(!v.ok)throw Object.assign(new Error('Security log integrity HOLD: '+v.reason),{statusCode:409});
  const rec={at:new Date().toISOString(),kind:String(kind).slice(0,40),data,previous:v.head};const row={...rec,hmac:mac(rec)};
  fs.appendFileSync(file,JSON.stringify(row)+'\n',{mode:0o600});return row}
 function appendMany(kind,list){if(!list.length)return verify();const v=verify();if(!v.ok)throw Object.assign(new Error('Security log integrity HOLD: '+v.reason),{statusCode:409});
  let prev=v.head;const lines=[];for(const data of list){const rec={at:new Date().toISOString(),kind:String(kind).slice(0,40),data,previous:prev};const h=mac(rec);lines.push(JSON.stringify({...rec,hmac:h}));prev=h}
  fs.appendFileSync(file,lines.join('\n')+'\n',{mode:0o600});return {ok:true,count:v.count+list.length,head:prev}}
 return {read,verify,append,appendMany,file};
}
export function loadOrCreateKey(file){
 if(fs.existsSync(file)){const k=fs.readFileSync(file);if(k.length!==32)throw new Error('Invalid security log key');return k}
 fs.mkdirSync(path.dirname(file),{recursive:true,mode:0o700});const k=randomBytes(32);fs.writeFileSync(file,k,{mode:0o600,flag:'wx'});return k;
}
