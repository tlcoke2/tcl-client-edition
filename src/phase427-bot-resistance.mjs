/** TCL v0.438.0 — Phases 427–430: Bot-Resistance Center.
 *
 * Grades how hard it is for BOTS — automated scanners, brute-force and credential-stuffing tools,
 * scrapers, mass-signup abuse — to penetrate a system, and gives a real, working guard to close the
 * gaps. It complements the security-header assessment (phase307 assessResponses): that looks at what the
 * responses declare; this looks at how the system BEHAVES under automated abuse.
 *
 * Three pure, tested pieces:
 *  - assessBotResistance(signals): turns observed behaviour into a grade + prioritized findings + fixes.
 *    Signals it could not test are skipped, never counted against the target (no guessing).
 *  - createBotGuard(): the actual defence — a per-source sliding-window rate limiter plus scanner and
 *    path-traversal blocking (reusing Shield's own detection), usable anywhere a request can be inspected.
 *  - botGuardModuleSource(): a self-contained, dependency-free drop-in middleware the owner can add to an
 *    existing app to apply that same defence.
 *
 * The live probing that produces the signals is non-destructive (a handful of ordinary requests) and runs
 * only against the owner's own deployed apps or an ownership-verified target; it is injected so the pure
 * logic here is testable without a live server.
 */
import {SCANNER_UA,TRAVERSAL} from './phase295-shield.mjs';

const RANK={critical:4,high:3,medium:2,low:1,info:0};
const clip=(s,n)=>String(s??'').slice(0,n);

/** A non-destructive probe plan for an origin: a few ordinary requests whose RESPONSES reveal behaviour.
 *  Declarative so the server (and tests) agree on what is sent. Nothing here is an attack — it is the
 *  kind of traffic any crawler already produces. */
export function botProbePlan(origin=''){
 return [
  {id:'home',method:'GET',path:'/',note:'baseline response & headers'},
  {id:'burst',method:'GET',path:'/',repeat:12,note:'rapid repeat — is there rate limiting?'},
  {id:'scanner-ua',method:'GET',path:'/',userAgent:'Nmap Scripting Engine; nikto/2.5',note:'known scanner UA — is it deterred?'},
  {id:'decoy',method:'GET',path:'/.env',note:'common secret-file probe — blocked or served?'},
 ];
}

/** Turn raw probe results into the signals assessBotResistance reads. Pure. Each result:
 *  {id, statuses:[int], tookMs?, headers?}. Missing results leave a signal null (= "could not test"). */
export function interpretProbes(results=[],{headerGrade=null,bannerExposed=null}={}){
 const by=Object.fromEntries((results||[]).map(r=>[r.id,r]));
 const burst=by.burst;
 const rateLimited=burst&&Array.isArray(burst.statuses)
  ? burst.statuses.some(s=>s===429||s===503)||burst.statuses.filter(s=>s===200).length<burst.statuses.length
  : null;
 const scan=by['scanner-ua'];
 const botUaFiltered=scan&&typeof scan.status==='number'?(scan.status===403||scan.status===429||scan.status>=400):null;
 const decoy=by.decoy;
 const decoyBlocked=decoy&&typeof decoy.status==='number'?(decoy.status===404||decoy.status===403):null;
 return {rateLimited,botUaFiltered,decoyBlocked,headerGrade,bannerExposed};
}

/** Grade bot resistance from observed signals. Pure. Null signals are skipped. */
export function assessBotResistance(signals={}){
 const f=[];
 const add=(id,sev,title,detail,fix)=>f.push({id,severity:sev,title,detail,fix});
 if(signals.rateLimited===false)
  add('rate-limit','high','No rate limiting','Rapid repeated requests were all served normally, so a bot can hammer endpoints — brute-force logins, scrape data, or exhaust resources — without being slowed.','Add per-IP rate limiting (the bot-guard in this release does this). Slow or block a source after a burst.');
 if(signals.botUaFiltered===false)
  add('scanner-ua','medium','Scanner tools are not deterred','A request sent with a known vulnerability-scanner user-agent was served a normal response, so automated scanners can map the app freely.','Block or challenge known scanner user-agents (the bot-guard matches a large list).');
 if(signals.decoyBlocked===false)
  add('secret-probe','medium','Secret-file probes are served','A request for a common secret path (e.g. /.env) did not return a clean 404/403, which can leak configuration to bots that probe for it.','Ensure secret paths are never served; return 404 and log the attempt.');
 if(signals.headerGrade&&['C','D','F'].includes(signals.headerGrade))
  add('headers','medium','Weak security headers','The response is missing protections (such as a Content-Security-Policy) that make automated exploitation harder.','Add the missing security headers — see the security-header assessment for the exact list.');
 if(signals.bannerExposed===true)
  add('banner','low','Software versions disclosed','The server reveals exact software versions in its headers, which bots use to pick matching exploits.','Remove or shorten Server and X-Powered-By headers.');
 f.sort((a,b)=>RANK[b.severity]-RANK[a.severity]);
 const worst=f[0]?.severity||null;
 const highs=f.filter(x=>x.severity==='high').length;
 const grade=!f.length?'A':highs>=2?'F':worst==='high'?'D':worst==='medium'?'C':'B';
 const tested=['rateLimited','botUaFiltered','decoyBlocked'].filter(k=>signals[k]!=null).length+(signals.headerGrade?1:0);
 return {grade,findings:f,summary:{issues:f.length,worst,signalsTested:tested},
  headline:!f.length?'This system resists common bot attacks well.':`${f.length} bot-resistance issue${f.length===1?'':'s'} found (worst: ${worst}).`};
}

/** The actual defence: a per-source sliding-window rate limiter + scanner/traversal blocking.
 *  action is 'allow' | 'slow' | 'block'. Pure and deterministic over the injected clock. */
export function createBotGuard({windowMs=60000,max=120,now=()=>Date.now(),maxSources=50000}={}){
 const hits=new Map();
 function inspect({ip='',method='GET',path='/',userAgent=''}={}){
  if(SCANNER_UA.test(String(userAgent)))return {action:'block',reason:'scanner tool',retryAfter:null};
  if(TRAVERSAL.test(String(path)))return {action:'block',reason:'path traversal',retryAfter:null};
  const t=now();
  let arr=(hits.get(ip)||[]).filter(x=>t-x<windowMs);
  arr.push(t);
  if(hits.size>maxSources&&!hits.has(ip)){/* cap memory: drop the oldest-seen source */const k=hits.keys().next().value;if(k!==undefined)hits.delete(k);}
  hits.set(ip,arr);
  if(arr.length>max)return {action:'block',reason:'rate limit',retryAfter:Math.ceil(windowMs/1000)};
  if(arr.length>max*0.8)return {action:'slow',reason:'approaching rate limit',retryAfter:null};
  return {action:'allow',reason:null,retryAfter:null};
 }
 return {inspect,sources:()=>hits.size,reset:()=>hits.clear()};
}

/** Self-contained, dependency-free Express/Connect middleware the owner can drop into an app. */
export function botGuardModuleSource(){
 return `// TCL bot-guard — drop-in request protection (no dependencies).
// Usage (Express/Connect):  const guard=require('./tcl-bot-guard');  app.use(guard());
// Blocks known scanner tools and path traversal, and rate-limits each IP with a sliding window.
'use strict';
const SCANNER=${SCANNER_UA.toString()};
const TRAVERSAL=${TRAVERSAL.toString()};
module.exports=function botGuard(opts){
  opts=opts||{};
  var windowMs=opts.windowMs||60000, max=opts.max||120, hits=new Map();
  return function(req,res,next){
    var ua=String(req.headers['user-agent']||'');
    var path=String(req.originalUrl||req.url||'/');
    var ip=(req.headers['x-forwarded-for']||'').split(',')[0].trim()||req.socket&&req.socket.remoteAddress||'';
    if(SCANNER.test(ua)||TRAVERSAL.test(path)){res.statusCode=403;return res.end('Forbidden');}
    var t=Date.now(), arr=(hits.get(ip)||[]).filter(function(x){return t-x<windowMs;});
    arr.push(t); hits.set(ip,arr);
    if(arr.length>max){res.setHeader('Retry-After',Math.ceil(windowMs/1000));res.statusCode=429;return res.end('Too Many Requests');}
    next();
  };
};
`;
}
