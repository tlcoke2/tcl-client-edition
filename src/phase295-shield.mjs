/** TCL v0.306.0 — Phases 295–298: Shield. Live attack detection and automatic response for the
 * Workbench itself.
 *
 * Every request passes through inspect() before routing and after() once answered; sign-in and
 * MFA failures arrive through observe() from the audit stream. Signals add points to the source
 * (IP + browser family). Points fade by half every 10 minutes. The response ladder:
 *     18+ points → answers slowed down (tarpit)        33+ → slowed down more
 *     60+ points → source blocked for 15 min, doubling for each repeat block (max 24 h)
 * A trap (decoy file or decoy account) gives 60 points at once, so it is blocked immediately.
 *
 * What is deliberately NOT blocked, to avoid locking the owner out:
 *  - Anything from a request with a valid session (an insider is already inside; roles, step-up
 *    and the audit chain deal with that).
 *  - Browser-borne attacks (a hostile website making YOUR browser call the Workbench: cross-site
 *    origin, forged Host / DNS rebinding, missing action marker). The request is refused and you
 *    are alerted, but blocking the source would block your own browser.
 * A stolen session used from a different browser is revoked at once (critical alert).
 *
 * Lockdown: only the owner can use the Workbench; every other session is signed out. Turned on by
 * hand, or automatically on a critical alert (owner setting, on by default).
 *
 * Drills (Attack Lab) carry a one-time, in-memory token in X-TCL-Drill. Drill alerts are kept apart:
 * no notifications, no lockdown, and their blocks are removed when the drill ends.
 *
 * Alerts are stored in an HMAC hash-chained log (.private/shield) so edits or deletions are
 * detectable. ATT&CK technique IDs are given only where the mapping is direct.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes,timingSafeEqual} from 'node:crypto';
import {ATTACK_SIGNATURES,openChainedLog,loadOrCreateKey} from './phase186-detect.mjs';
import {writeFileAtomic} from './phase208-reliability.mjs';

const sha=t=>createHash('sha256').update(String(t)).digest('hex');
const clip=(s,n)=>String(s??'').replace(/[\u0000-\u001f\u007f]/g,' ').slice(0,n);
const hold=(m,statusCode=409)=>Object.assign(new Error(m),{statusCode});
export const LOCKDOWN_PHRASE='LOCKDOWN';
/** Response ladder (points fade by half every 10 minutes, so thresholds sit just under the rule points). */
export const SLOW_AT=18,SLOW_MORE_AT=33,BLOCK_AT=60;
export const SEVERITY_RANK=Object.freeze({critical:4,high:3,medium:2,low:1,info:0});

export const SHIELD_RULES=Object.freeze([
 {id:'DECOY_PATH',severity:'high',points:60,technique:'T1595.003 Wordlist Scanning',title:'Someone looked for secret files that do not exist (a trap)',
  plain:'Requests for files like .env or .git/config only come from attack tools looking for passwords. Nothing was there; the source was blocked.'},
 {id:'DECOY_ACCOUNT',severity:'high',points:60,technique:'T1110 Brute Force',title:'Sign-in tried with a trap account name',
  plain:'Names like admin, root or administrator are not accounts here. Only someone guessing would try them; the source was blocked.'},
 {id:'SCANNER_TOOL',severity:'high',points:60,technique:'T1595 Active Scanning',title:'A known hacking or scanning tool',
  plain:'The request announced itself as an attack tool (for example sqlmap or nikto).'},
 {id:'INJECTION',severity:'high',points:30,technique:'T1190 Exploit Public-Facing Application',title:'Injection attempt (SQL, script or code)',
  plain:'The address contained code meant to trick a database or page. The Workbench does not run it; the attempt is counted against the source.'},
 {id:'TRAVERSAL',severity:'high',points:30,technique:'T1190 Exploit Public-Facing Application',title:'Attempt to read files outside the Workbench',
  plain:'The address tried to climb out of the Workbench folder (../) to read system files.'},
 {id:'RECON_SCAN',severity:'medium',points:35,technique:'T1595.003 Wordlist Scanning',title:'Many requests for pages that do not exist or need a sign-in',
  plain:'Someone is mapping the Workbench by trying many addresses.'},
 {id:'FLOOD',severity:'medium',points:30,technique:'T1499 Endpoint Denial of Service',title:'Request flood',
  plain:'Far more requests than a person or the Workbench page would make.'},
 {id:'BRUTE_FORCE',severity:'high',points:30,technique:'T1110.001 Password Guessing',title:'Password guessing against one account',
  plain:'Several wrong passwords for the same user in a short time. The account lockout also protects it.'},
 {id:'PASSWORD_SPRAY',severity:'high',points:40,technique:'T1110.003 Password Spraying',title:'Passwords tried against many accounts',
  plain:'Wrong passwords for several different user names from one source.'},
 {id:'MFA_GUESSING',severity:'high',points:30,technique:'T1110 Brute Force',title:'Authenticator codes being guessed',
  plain:'Several wrong 6-digit codes. Someone may already have the password: change it.'},
 {id:'SESSION_GUESSING',severity:'medium',points:20,technique:null,title:'Made-up or stolen sign-in cookies presented',
  plain:'Several requests carried session cookies that do not exist.'},
 {id:'SESSION_HIJACK',severity:'critical',points:60,technique:'T1550.004 Web Session Cookie',title:'A signed-in session was used from a different browser',
  plain:'The session cookie was copied and replayed from another program. The session was signed out at once.'},
 {id:'CROSS_SITE',severity:'medium',points:0,technique:null,title:'A website tried to make your browser act on the Workbench',
  plain:'A page from another site sent an action to the Workbench. It was refused. Check which sites were open in your browser.'},
 {id:'DNS_REBINDING',severity:'medium',points:0,technique:null,title:'Request with a forged host name (DNS rebinding)',
  plain:'A request used a host name other than 127.0.0.1 or localhost, a trick websites use to reach local apps. It was refused.'},
 {id:'FORGED_POST',severity:'low',points:0,technique:null,title:'Action without the Workbench marker',
  plain:'A form or script outside the Workbench page tried to perform an action. It was refused.'},
 {id:'PROGRAM_TAMPER',severity:'critical',points:0,technique:'T1554 Compromise Host Software Binary',title:'Workbench program files changed outside an update',
  plain:'A program file no longer matches the signed release. Restore it from Repair Center or reinstall the release.'},
 {id:'LOG_TAMPER',severity:'critical',points:0,technique:'T1070 Indicator Removal',title:'A security log was edited or cut short',
  plain:'The tamper-evident log chain is broken. Someone with access to this PC may be hiding activity.'},
]);
const RULE=Object.fromEntries(SHIELD_RULES.map(r=>[r.id,r]));

export const DECOY_PATHS=Object.freeze(['/.env','/.env.local','/.env.production','/.git/config','/.git/HEAD','/.aws/credentials','/.ssh/id_rsa','/wp-admin','/wp-login.php','/xmlrpc.php',
 '/phpmyadmin','/pma','/admin.php','/server-status','/actuator/env','/config.php','/backup.zip','/backup.sql','/db.sql','/dump.sql','/.DS_Store','/id_rsa','/web.config','/vendor/phpunit',
 '/api/admin/export-secrets','/api/admin/backup/download-all','/api/v1/secrets','/.vscode/sftp.json','/credentials.json','/secrets.json']);
export const DECOY_ACCOUNTS=Object.freeze(['admin','administrator','root','sa','test','guest','user','support','oracle','postgres','sysadmin','webmaster']);
export const SCANNER_UA=/\b(?:sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb\/|ffuf|feroxbuster|wfuzz|nuclei|wpscan|hydra|medusa|acunetix|nessus|openvas|w3af|arachni|skipfish|whatweb|jaeles|commix|xsstrike|netsparker|appscan|qualys|havij|zmeu|morfeus)\b/i;
export const TRAVERSAL=/\.\.(?:\/|\\|%2f|%5c)|%2e%2e|%252e|\/etc\/(?:passwd|shadow)|win\.ini|boot\.ini|\\windows\\system32/i;

/** Browser family: name and OS without version numbers, so browser updates do not look like theft. */
export function uaFamily(ua){
 const s=String(ua||'');if(!s)return '';
 const os=/Windows/i.test(s)?'windows':/Android/i.test(s)?'android':/iPhone|iPad/i.test(s)?'ios':/Mac OS X|Macintosh/i.test(s)?'mac':/Linux/i.test(s)?'linux':'other';
 const b=/Edg\//.test(s)?'edge':/OPR\//.test(s)?'opera':/Firefox\//.test(s)?'firefox':/Chrome\//.test(s)?'chrome':/Safari\//.test(s)?'safari':null;
 return b?b+'/'+os:s.replace(/[\d.]+/g,'').replace(/\s+/g,' ').trim().slice(0,60).toLowerCase();
}
const decodeAll=s=>{let x=String(s||'');for(let i=0;i<2;i++){try{const d=decodeURIComponent(x);if(d===x)break;x=d}catch{break}}return x};

export function createShield({privateDir,now=()=>Date.now(),allowedHosts=[],allowedOrigins=[],realUser=()=>false,revokeSession=()=>0,revokeNonOwner=()=>0,notify=()=>{},maxSources=5000}){
 const dir=path.join(privateDir,'shield');fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const settingsFile=path.join(dir,'settings.json');
 const log=openChainedLog(path.join(dir,'threat-log.jsonl'),loadOrCreateKey(path.join(dir,'threat-log.key')));
 const DEFAULTS={mode:'protect',autoLockdown:true,lockdown:{on:false,since:null,reason:null,by:null}};
 let settings=(()=>{try{const s=JSON.parse(fs.readFileSync(settingsFile,'utf8'));return {...DEFAULTS,...s,lockdown:{...DEFAULTS.lockdown,...(s.lockdown||{})}}}catch{return structuredClone(DEFAULTS)}})();
 const saveSettings=()=>writeFileAtomic(settingsFile,JSON.stringify(settings,null,2));
 const sources=new Map();const drills=new Map();
 let alerts=[];let logState={ok:true,count:0};let logTamperRaised=false;let integrity={status:'NOT_CHECKED',checkedAt:null};
 // Restore recent alerts from the chained log (verifying the chain first).
 try{logState=log.verify();if(logState.ok)alerts=log.read().filter(r=>r.kind==='alert').slice(-300).map(r=>r.data)}catch{logState={ok:false,reason:'Unreadable'}}

 const decay=src=>{const t=now();const dt=t-src.scoredAt;if(dt>0){src.score*=Math.pow(0.5,dt/600_000);src.scoredAt=t}return src.score};
 function sourceOf(req){
  const ip=String(req.socket?.remoteAddress||'unknown').replace(/^::ffff:/,'');const ua=String(req.headers['user-agent']||'');const fam=uaFamily(ua);
  const key=sha(ip+'|'+fam).slice(0,12);let s=sources.get(key);
  if(!s){if(sources.size>=maxSources){const oldest=[...sources.values()].sort((a,b)=>a.lastAt-b.lastAt)[0];if(oldest)sources.delete(oldest.key)}
   const local=ip==='::1'||/^127\./.test(ip)||ip==='localhost';
   s={key,ip,local,label:ip+' · '+(fam||'no browser name'),ua:clip(ua,120),score:0,scoredAt:now(),lastAt:now(),firstAt:now(),blockedUntil:0,blocks:0,drill:null,
    hits:[],rejected:[],badSessions:[],fails:[],mfaFails:[],flagged:{}};sources.set(key,s)}
  s.lastAt=now();return s;
 }
 const trim=(arr,ms)=>{const t=now();while(arr.length&&(typeof arr[0]==='number'?arr[0]:arr[0].t)<t-ms)arr.shift();return arr};

 function persist(a){if(!logState.ok)return;try{const row=log.append(a.drill?'drill':'alert',a);logState={ok:true,count:(logState.count||0)+1,head:row.hmac}}catch(e){logState={ok:false,reason:String(e.message).slice(0,160)};raiseLogTamper()}}
 function raiseLogTamper(){if(logTamperRaised)return;logTamperRaised=true;const r=RULE.LOG_TAMPER;
  const a={id:sha('LOG|'+now()).slice(0,16),at:new Date(now()).toISOString(),last:new Date(now()).toISOString(),rule:r.id,title:r.title,plain:r.plain,severity:r.severity,technique:r.technique,source:'this PC',key:null,count:1,action:'alerted',samples:[],drill:null};
  alerts.push(a);try{notify(a)}catch{}if(settings.autoLockdown)setLockdown(true,{reason:'Automatic: '+r.title,by:'Shield'})}

 /** Records a rule hit. Same rule + source within 10 minutes increases the count of one alert. */
 function raise(ruleId,src,{req=null,status=null,detail=null,action=null}={}){
  const r=RULE[ruleId];const t=now();const drill=src?.drill||null;
  const sample=req?{method:req.method,path:clip(decodeAll(req.url),140),status,detail:detail?clip(detail,80):null}:detail?{detail:clip(detail,120)}:null;
  let a=alerts.findLast?.(x=>x.rule===ruleId&&x.key===(src?.key||null)&&x.drill===drill&&t-Date.parse(x.last)<600_000);
  if(a){a.count++;a.last=new Date(t).toISOString();if(sample&&a.samples.length<5)a.samples.push(sample);if(action)a.action=action;return a}
  a={id:sha(ruleId+'|'+(src?.key||'')+'|'+t+'|'+randomBytes(4).toString('hex')).slice(0,16),at:new Date(t).toISOString(),last:new Date(t).toISOString(),rule:ruleId,title:r.title,plain:r.plain,
   severity:r.severity,technique:r.technique,source:src?.label||'this PC',key:src?.key||null,count:1,action:action||'recorded',samples:sample?[sample]:[],drill};
  alerts.push(a);if(alerts.length>600)alerts=alerts.slice(-500);
  persist(a);
  if(!drill&&SEVERITY_RANK[a.severity]>=3){try{notify(a)}catch{}}
  if(!drill&&a.severity==='critical'&&settings.autoLockdown&&!settings.lockdown.on)setLockdown(true,{reason:'Automatic: '+r.title,by:'Shield'});
  return a;
 }
 /** Adds points and applies the response ladder. Returns what happened. */
 function score(src,ruleId,pts){
  if(!pts||settings.mode==='monitor')return 'recorded';
  // The Workbench is loopback-only: the local machine is the owner, never a remote attacker, so it is
  // never blocked or slowed. Detection, alerts, stolen-session sign-out and lockdown still apply.
  // Drill traffic (Attack Lab) still deters, so it can prove blocking works.
  if(src.local&&!src.drill)return 'recorded';
  decay(src);src.score+=pts;
  if(src.score>=BLOCK_AT){src.blocks++;const ms=Math.min(24*3600_000,15*60_000*2**(src.blocks-1));src.blockedUntil=now()+ms;src.score=0;src.blockedFor=ruleId;return 'blocked'}
  return src.score>=SLOW_AT?'slowed':'recorded';
 }
 function hit(ruleId,src,opt={}){const pts=opt.points??RULE[ruleId].points;const action=opt.refused?'refused':score(src,ruleId,pts);
  const a=raise(ruleId,src,{...opt,action:action==='recorded'&&opt.refused?'refused':action});return {alert:a,action}}

 function drillOf(req){const t=String(req.headers['x-tcl-drill']||'');if(!/^[a-f0-9]{48}$/.test(t))return null;
  for(const [id,d] of drills){if(d.expires<now()){drills.delete(id);continue}const a=Buffer.from(t),b=Buffer.from(d.token);if(a.length===b.length&&timingSafeEqual(a,b))return id}return null}

 /**
  * Runs before routing. hasSession() is called only when a signal needs it (valid session = trusted).
  * Returns {key, drill, block:{status,error,retryAfter}|null, delayMs, decoy:boolean}.
  */
 function inspect(req,{hasSession=()=>false}={}){
  const src=sourceOf(req);const drill=drillOf(req);if(drill)src.drill=drill;
  const out={key:src.key,drill,block:null,delayMs:0,decoy:false};
  const raw=String(req.url||'/');const pathname=raw.split('?')[0];const decoded=decodeAll(raw);const lowerPath=decodeAll(pathname).toLowerCase().replace(/\/+$/,'')||'/';
  let session=null;const authed=()=>session??(session=!!hasSession());
  // Already blocked (a valid session always gets through: the owner is never locked out by Shield).
  if(src.blockedUntil>now()&&settings.mode!=='monitor'&&!authed()&&!(src.local&&!src.drill)){const secs=Math.ceil((src.blockedUntil-now())/1000);
   out.block={status:403,error:'Blocked by Shield for '+(secs>90?Math.ceil(secs/60)+' minutes':secs+' seconds')+' after suspicious activity from this program. If this is you, close other tools and try again later; the owner can unblock it in Administration → Shield.',retryAfter:secs};return out}
  // Flood (unauthenticated only).
  src.hits.push(now());trim(src.hits,10_000);
  if(src.hits.length>200&&!src.flagged.flood&&!authed()){src.flagged.flood=now();hit('FLOOD',src,{req})}
  if(src.flagged.flood&&now()-src.flagged.flood>60_000)src.flagged.flood=0;
  // Browser-borne: refused by the server anyway; alert only.
  const host=String(req.headers.host||'');
  if(allowedHosts.length&&!allowedHosts.includes(host))hit('DNS_REBINDING',src,{req,detail:'Host: '+host,refused:true});
  else if(req.method==='POST'&&req.headers.origin&&allowedOrigins.length&&!allowedOrigins.includes(req.headers.origin))hit('CROSS_SITE',src,{req,detail:'Origin: '+req.headers.origin,refused:true});
  else if(req.method==='POST'&&pathname!=='/api/login'&&req.headers['x-tcl-action']!=='1')hit('FORGED_POST',src,{req,refused:true});
  // Traps.
  if(DECOY_PATHS.some(d=>lowerPath===d.toLowerCase()||lowerPath.startsWith(d.toLowerCase()+'/'))){out.decoy=true;
   if(authed()){raise('DECOY_PATH',src,{req,status:404,action:'recorded (signed-in session)'});return out}
   hit('DECOY_PATH',src,{req,status:404});return out}
  if(authed())return out;
  if(SCANNER_UA.test(String(req.headers['user-agent']||'')))hit('SCANNER_TOOL',src,{req,detail:clip(req.headers['user-agent'],60)});
  if(TRAVERSAL.test(raw)||TRAVERSAL.test(decoded))hit('TRAVERSAL',src,{req});
  else if(ATTACK_SIGNATURES.test(decoded))hit('INJECTION',src,{req});
  return finish(out,src);
 }
 function finish(out,src){
  if(settings.mode==='monitor')return out;
  if(src.local&&!src.drill)return out;
  if(src.blockedUntil>now()){const secs=Math.ceil((src.blockedUntil-now())/1000);out.block={status:403,error:'Blocked by Shield after suspicious activity from this program.',retryAfter:secs};return out}
  const sc=decay(src);out.delayMs=sc>=SLOW_MORE_AT?2000:sc>=SLOW_AT?750:0;return out;
 }
 /** Runs when the response is sent. */
 function after(req,status,{key,authed=false}={}){
  const src=key&&sources.get(key);if(!src||authed)return;
  const pathname=String(req.url||'').split('?')[0];
  const fromWorkbenchPage=String(req.headers['sec-fetch-site']||'')==='same-origin';
  if((status===404||(status===401&&pathname.startsWith('/api/')))&&!fromWorkbenchPage&&!pathname.startsWith('/api/auth/')){
   src.rejected.push(now());trim(src.rejected,120_000);
   if(src.rejected.length>=25){src.rejected.length=0;hit('RECON_SCAN',src,{req,status})}}
  if(status===401&&/(?:^|;\s*)sid=/.test(String(req.headers.cookie||''))){
   src.badSessions.push(now());trim(src.badSessions,600_000);
   if(src.badSessions.length>=6){src.badSessions.length=0;hit('SESSION_GUESSING',src,{req,status})}}
 }
 /** Audit events (sign-in failures etc.). ctx = {key} of the request that caused them. */
 function observe(type,detail={},ctx=null){
  const src=ctx?.key&&sources.get(ctx.key);if(!src)return;
  if(type==='auth.signin_failed'||type==='auth.login_denied'){
   const name=String(detail.username??'(access token)').toLowerCase().slice(0,32);
   if(DECOY_ACCOUNTS.includes(name)&&!realUser(name)){hit('DECOY_ACCOUNT',src,{detail:'user name "'+name+'"'});return}
   src.fails.push({t:now(),name});trim(src.fails,600_000);
   const same=src.fails.filter(f=>f.name===name).length;const names=new Set(src.fails.map(f=>f.name)).size;
   if(names>=4&&!src.flagged['spray']){src.flagged.spray=now();hit('PASSWORD_SPRAY',src,{detail:names+' different user names'})}
   else if(same>=5&&src.flagged['bf:'+name]!==same){src.flagged['bf:'+name]=same;if(same===5||same%5===0)hit('BRUTE_FORCE',src,{detail:'user "'+name+'", '+same+' wrong passwords'})}
   if(src.flagged.spray&&now()-src.flagged.spray>600_000)src.flagged.spray=0;
  }
  if(type==='auth.mfa_failed'){src.mfaFails.push(now());trim(src.mfaFails,600_000);if(src.mfaFails.length>=4){src.mfaFails.length=0;hit('MFA_GUESSING',src,{detail:'user "'+clip(detail.username||'',32)+'"'})}}
 }
 /** Stolen-session check: the session's browser family must match the one it was created with. */
 function checkSession(req,s,{key}={}){
  if(!s||!s.ua)return false;const a=uaFamily(s.ua),b=uaFamily(req.headers['user-agent']);if(!a||a===b)return false;
  const src=sources.get(key)||sourceOf(req);const drill=drillOf(req);if(drill)src.drill=drill;
  try{revokeSession(s.short)}catch{}
  raise('SESSION_HIJACK',src,{req,status:401,detail:'created in '+a+', used from '+(b||'unknown'),action:'session signed out'});
  score(src,'SESSION_HIJACK',RULE.SESSION_HIJACK.points);return true;
 }
 function setLockdown(on,{reason=null,by=null}={}){
  settings.lockdown=on?{on:true,since:new Date(now()).toISOString(),reason:clip(reason||'Turned on by the owner',160),by:clip(by||'owner',40)}:{on:false,since:null,reason:null,by:null};saveSettings();
  let signedOut=0;if(on){try{signedOut=revokeNonOwner()}catch{}}
  try{persist({id:sha('LD|'+now()).slice(0,16),at:new Date(now()).toISOString(),rule:on?'LOCKDOWN_ON':'LOCKDOWN_OFF',title:on?'Lockdown turned on':'Lockdown ended',severity:'info',source:by||'owner',count:1,action:on?'signed out '+signedOut+' session(s)':'normal use',samples:[],drill:null})}catch{}
  return {...settings.lockdown,signedOut};
 }
 function setSettings({mode,autoLockdown}={}){
  if(mode!=null){if(!['protect','monitor'].includes(mode))throw hold('Mode must be protect or monitor.',400);settings.mode=mode}
  if(autoLockdown!=null)settings.autoLockdown=!!autoLockdown;saveSettings();return publicSettings()}
 const publicSettings=()=>({mode:settings.mode,autoLockdown:settings.autoLockdown});
 /** Program integrity (scheduled): alerts once when the program stops matching the signed manifest. */
 function integrityResult(r){const was=integrity.status;integrity={status:r.status,checkedAt:new Date(now()).toISOString(),modified:(r.modified||[]).slice(0,10),missing:(r.missing||[]).slice(0,10)};
  if(r.status==='CHANGED'&&was!=='CHANGED')raise('PROGRAM_TAMPER',null,{detail:[...(r.modified||[]),...(r.missing||[])].slice(0,3).join(', ')});return integrity}
 function blocks(){const t=now();return [...sources.values()].filter(s=>s.blockedUntil>t).map(s=>({key:s.key,source:s.label,until:new Date(s.blockedUntil).toISOString(),minutes:Math.ceil((s.blockedUntil-t)/60_000),reason:RULE[s.blockedFor]?.title||'',times:s.blocks,drill:s.drill}))}
 function unblock(key){const s=sources.get(String(key));if(!s||s.blockedUntil<=now())throw hold('That source is not blocked.',404);s.blockedUntil=0;s.score=0;return {unblocked:true}}
 function incidents({hours=72}={}){
  const since=now()-hours*3600_000;const list=alerts.filter(a=>!a.drill&&Date.parse(a.last||a.at)>=since&&RULE[a.rule]).sort((a,b)=>Date.parse(a.at)-Date.parse(b.at));
  const by=new Map();for(const a of list){const k=a.key||'this PC';(by.get(k)||by.set(k,[]).get(k)).push(a)}
  const out=[];
  for(const [k,arr] of by){let cur=null;for(const a of arr){if(cur&&Date.parse(a.at)-Date.parse(cur.last)<=30*60_000){cur.alerts.push(a);if(Date.parse(a.last)>Date.parse(cur.last))cur.last=a.last}else{cur={source:a.source,key:k,first:a.at,last:a.last,alerts:[a]};out.push(cur)}}}
  return out.map(i=>{const sev=i.alerts.reduce((m,a)=>SEVERITY_RANK[a.severity]>SEVERITY_RANK[m]?a.severity:m,'info');const rules=[...new Set(i.alerts.map(a=>a.rule))];
   return {id:'SHD-'+sha(i.key+'|'+i.first).slice(0,8).toUpperCase(),source:i.source,first:i.first,last:i.last,severity:sev,stage:rules.length>=3?'multi-stage attack':rules.length===2?'two kinds of attack':'single kind of attack',
    title:(rules.length>1?'Coordinated: ':'')+rules.slice(0,3).map(r=>RULE[r].title).join('; '),rules,techniques:[...new Set(i.alerts.map(a=>a.technique).filter(Boolean))],events:i.alerts.reduce((n,a)=>n+a.count,0),
    blocked:i.alerts.some(a=>a.action==='blocked'),revoked:i.alerts.some(a=>a.action==='session signed out')}})
   .sort((a,b)=>SEVERITY_RANK[b.severity]-SEVERITY_RANK[a.severity]||Date.parse(b.last)-Date.parse(a.last));
 }
 function level(){const t=now();const real=alerts.filter(a=>!a.drill&&RULE[a.rule]);
  if(settings.lockdown.on)return 'lockdown';
  if(real.some(a=>SEVERITY_RANK[a.severity]>=3&&t-Date.parse(a.last||a.at)<3600_000))return 'under-attack';
  if(real.some(a=>t-Date.parse(a.last||a.at)<24*3600_000&&a.severity!=='low'))return 'watching';return 'calm'}
 function status(){
  try{logState=log.verify();if(!logState.ok)raiseLogTamper()}catch{logState={ok:false,reason:'Unreadable'};raiseLogTamper()}
  const t=now();const real=alerts.filter(a=>!a.drill);
  return {level:level(),settings:publicSettings(),lockdown:{...settings.lockdown},integrity,log:{ok:logState.ok,records:logState.count||0,reason:logState.reason||null},
   last24h:real.filter(a=>t-Date.parse(a.last||a.at)<24*3600_000).reduce((n,a)=>n+a.count,0),blocked:blocks().filter(b=>!b.drill).length,
   alerts:real.slice(-40).reverse(),incidents:incidents(),blocks:blocks().filter(b=>!b.drill),rules:SHIELD_RULES.map(r=>({id:r.id,title:r.title,severity:r.severity,technique:r.technique}))};
 }
 // Drills ------------------------------------------------------------------------------------
 function beginDrill(){const id='drill-'+randomBytes(6).toString('hex');const token=randomBytes(24).toString('hex');drills.set(id,{token,expires:now()+10*60_000});return {id,token}}
 function drillAlerts(id){return alerts.filter(a=>a.drill===id)}
 function endDrill(id){drills.delete(id);let n=0;for(const s of sources.values())if(s.drill===id){sources.delete(s.key);n++}return n}
 return {inspect,after,observe,checkSession,setLockdown,lockdown:()=>({...settings.lockdown}),setSettings,settings:publicSettings,integrityResult,blocks,unblock,incidents,level,status,
  beginDrill,drillAlerts,endDrill,raise:(ruleId,detail)=>raise(ruleId,null,{detail}),_sources:sources};
}
