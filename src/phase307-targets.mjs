/** TCL v0.318.0 — Phases 307–310: Authorized Target Registry.
 *
 * Shield's full active attacks never leave the Workbench (the Attack Lab targets 127.0.0.1 on its
 * own port, and app drills run against disposable sandbox copies of apps the Workbench built). This
 * registry lets the owner add ONE OTHER kind of target — a web service or application they run —
 * and have Shield assess it, but only after the Workbench has PROVEN the owner controls it. A
 * self-attestation checkbox is never enough: a one-time token must appear either in a file served
 * by the target or in a DNS record for it. Proof expires and must be renewed. Assessment is
 * read-only (GET of in-scope pages; TLS, security headers, cookie flags and banner observation) —
 * never injection, authentication guessing or floods against a target that is not the Workbench.
 *
 * The registry is owner-only and kept in .private (never sent anywhere). Every target carries a
 * written authorization note and an audit trail of who added, verified and assessed it.
 */
import fs from 'node:fs';
import path from 'node:path';
import dnsp from 'node:dns/promises';
import https from 'node:https';
import http from 'node:http';
import net from 'node:net';
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {isPublicIp} from './phase26-web-platform.mjs';
import {writeFileAtomic} from './phase208-reliability.mjs';

const hold=(m,statusCode=409)=>Object.assign(new Error(m),{statusCode});
const clip=(s,n)=>String(s??'').replace(/[\u0000-\u001f\u007f]/g,' ').slice(0,n);
export const TOKEN_PREFIX='tcl-site-verification=';
export const WELL_KNOWN_PATH='/.well-known/tcl-site-verification.txt';
export const DNS_RECORD_NAME=h=>'_tcl-verification.'+h;
export const AUTHORIZATION_PHRASE='I OWN OR AM AUTHORISED TO TEST THIS TARGET';
export const VERIFY_VALID_DAYS=30;
const PRIVATE_V4=/^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;
/** Never allowed, even with a token: cloud metadata and link-local service endpoints. */
export const FORBIDDEN_HOSTS=new Set(['169.254.169.254','metadata.google.internal','metadata.goog','metadata','100.100.100.200','fd00:ec2::254','::ffff:169.254.169.254']);
const FORBIDDEN_IP=new Set(['169.254.169.254','100.100.100.200','fd00:ec2::254']);

/** Validates a target URL and classifies it (public vs internal). Throws a clear message otherwise. */
export function classifyTarget(raw){
 let url;try{url=new URL(String(raw))}catch{throw hold('Enter a full web address, for example https://staging.yourcompany.com.',400)}
 if(url.protocol!=='https:'&&url.protocol!=='http:')throw hold('Only http:// and https:// targets can be tested.',400);
 if(url.username||url.password)throw hold('Remove the username/password from the address.',400);
 const host=url.hostname.toLowerCase();
 if(!host||host.length>240)throw hold('That host name is not valid.',400);
 if(FORBIDDEN_HOSTS.has(host))throw hold('That address is a cloud/metadata endpoint and can never be a target.',400);
 const isIP=net.isIP(host);
 const loopback=host==='localhost'||host==='::1'||/^127\./.test(host)||/^0+\.0+\.0+\.0+$/.test(host);
 if(loopback)throw hold('The Workbench itself is tested from the Attack Lab, not here.',400);
 const privateHost=isIP?(net.isIP(host)===4?PRIVATE_V4.test(host):/^(?:fc|fd|fe[89ab])/i.test(host)):false;
 if(url.protocol==='http:'&&!privateHost&&!/\.(?:local|internal|lan|intranet|home|corp)$/i.test(host))throw hold('Plain http:// is only accepted for an internal address on your own network. Use https:// for anything public.',400);
 return {origin:url.origin,host,port:url.port||(url.protocol==='https:'?'443':'80'),protocol:url.protocol,
  kind:privateHost||/\.(?:local|internal|lan|intranet|home|corp)$/i.test(host)?'internal':'public',isIP:!!isIP};
}
/** In-scope paths the owner listed: GET-only, same host, no query strings. */
export function normalizePaths(list){
 const out=[];for(const p of (Array.isArray(list)?list:String(list||'').split(/[\n,]/))){let s=clip(p,200).trim();if(!s)continue;
  if(!s.startsWith('/'))s='/'+s;if(s.includes('?')||s.includes('#')||s.includes('..')||/\s/.test(s))continue;out.push(s)}
 return [...new Set(['/',...out])].slice(0,8);
}
const eq=(a,b)=>{const x=Buffer.from(String(a)),y=Buffer.from(String(b));return x.length===y.length&&timingSafeEqual(x,y)};

export function openTargetRegistry({privateDir,now=()=>Date.now(),audit=()=>{},lookupFn=dnsp.lookup,resolveTxtFn=dnsp.resolveTxt,
 fetchText=null,assessFn=null}={}){
 const dir=path.join(privateDir,'shield');fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const file=path.join(dir,'targets.json');
 const read=()=>{try{return JSON.parse(fs.readFileSync(file,'utf8'))}catch{return {targets:[]}}};
 const save=s=>writeFileAtomic(file,JSON.stringify(s,null,2));
 const pub=t=>({id:t.id,label:t.label,origin:t.origin,host:t.host,kind:t.kind,method:t.method,scope:t.scope,paths:t.paths,
  state:verifyState(t),addedAt:t.addedAt,addedBy:t.addedBy,verifiedAt:t.verifiedAt||null,verifyExpiresAt:expiry(t),
  lastAssessedAt:t.lastAssessedAt||null,lastResult:t.lastResult||null,token:t.state==='verified'&&!expired(t)?undefined:t.token,
  recordName:t.method==='dns'?DNS_RECORD_NAME(t.host):undefined,wellKnownUrl:t.method==='file'?t.origin+WELL_KNOWN_PATH:undefined});
 const expiry=t=>t.verifiedAt?new Date(Date.parse(t.verifiedAt)+VERIFY_VALID_DAYS*86400_000).toISOString():null;
 const expired=t=>t.verifiedAt?Date.parse(expiry(t))<now():true;
 const verifyState=t=>t.state==='verified'?(expired(t)?'expired':'verified'):t.state;

 function list(){return read().targets.map(pub)}
 function getRaw(id){const t=read().targets.find(x=>x.id===id);if(!t)throw hold('That target is not in the registry.',404);return t}
 function get(id){return pub(getRaw(id))}

 function add({url,label,scope,method='file',authorization,by='owner'}={}){
  const c=classifyTarget(url);
  if(!['file','dns'].includes(method))throw hold('Choose file or DNS verification.',400);
  if(method==='dns'&&c.isIP)throw hold('DNS verification needs a host name, not an IP address. Use file verification for an IP.',400);
  if(c.kind==='internal'&&method==='dns')throw hold('An internal address is proven with the file method (a file served by that machine), not DNS.',400);
  if(String(authorization||'').trim().toUpperCase()!==AUTHORIZATION_PHRASE)throw hold('Type the exact authorization sentence to confirm you may test this target.',400);
  if(!String(scope||'').trim())throw hold('Describe, in a sentence, what you are authorised to test (kept on file).',400);
  const s=read();if(s.targets.length>=50)throw hold('The registry is full (50 targets). Remove one first.',400);
  if(s.targets.some(t=>t.origin===c.origin))throw hold('That target is already in the registry.',400);
  const t={id:'tgt-'+randomBytes(6).toString('hex'),label:clip(label||c.host,80),origin:c.origin,host:c.host,port:c.port,protocol:c.protocol,kind:c.kind,
   method,scope:clip(scope,400),authorization:clip(authorization,120),token:TOKEN_PREFIX+randomBytes(18).toString('hex'),
   state:'unverified',addedAt:new Date(now()).toISOString(),addedBy:clip(by,40),verifiedAt:null,history:[{at:new Date(now()).toISOString(),by:clip(by,40),what:'added'}]};
  s.targets.unshift(t);save(s);audit('shield.target_added',{id:t.id,host:t.host,kind:t.kind,method});
  return pub(t);
 }
 function remove(id){const s=read();const i=s.targets.findIndex(x=>x.id===id);if(i<0)throw hold('That target is not in the registry.',404);
  const [t]=s.targets.splice(i,1);save(s);audit('shield.target_removed',{id,host:t.host});return {removed:true}}

 /** Proves control: the one-time token must appear in the file OR the DNS record for the host. */
 async function verify(id,{by='owner'}={}){
  const t=getRaw(id);const want=t.token;let proven=false,how='';
  await guardResolves(t);
  if(t.method==='file'){
   const url=t.origin+WELL_KNOWN_PATH;const body=await (fetchText||defaultFetchText)(url,{host:t.host});
   const line=String(body||'').split(/\r?\n/).map(x=>x.trim()).find(Boolean)||'';
   proven=eq(line,want);how='file '+WELL_KNOWN_PATH;
   if(!proven)throw hold('The token was not found at '+url+'. Put a file there containing exactly:\n'+want,400);
  }else{
   let recs=[];try{recs=await resolveTxtFn(DNS_RECORD_NAME(t.host))}catch{recs=[]}
   if(!recs.length)throw hold('No TXT record found at '+DNS_RECORD_NAME(t.host)+'. Add one containing: '+want,400)
   const flat=recs.map(r=>Array.isArray(r)?r.join(''):String(r)).map(x=>x.trim());
   proven=flat.some(x=>eq(x,want));how='DNS '+DNS_RECORD_NAME(t.host);
   if(!proven)throw hold('The TXT record at '+DNS_RECORD_NAME(t.host)+' does not contain the token. It should be exactly: '+want,400);
  }
  const s=read();const live=s.targets.find(x=>x.id===id);live.state='verified';live.verifiedAt=new Date(now()).toISOString();live.verifiedBy=clip(by,40);
  live.history.push({at:live.verifiedAt,by:clip(by,40),what:'verified by '+how});save(s);
  audit('shield.target_verified',{id,host:t.host,method:t.method});
  return {verified:true,how,expiresAt:expiry(live)};
 }
 /** Resolution guard: a verified host must not point at a forbidden/metadata address at assess time. */
 async function guardResolves(t){
  if(net.isIP(t.host)){if(FORBIDDEN_IP.has(t.host.toLowerCase()))throw hold('That address is a metadata endpoint and cannot be tested.',400);return}
  let addrs=[];try{addrs=await lookupFn(t.host,{all:true})}catch{throw hold('That host name does not resolve.',400)}
  const list=(Array.isArray(addrs)?addrs:[addrs]).map(a=>String(a.address||a));
  if(list.some(a=>FORBIDDEN_IP.has(a.toLowerCase())))throw hold('That host resolves to a metadata endpoint and cannot be tested.',400);
  if(t.kind==='public'&&list.some(a=>!isPublicIp(a)))throw hold('That public host now resolves to a private/reserved address and was not tested (possible DNS rebinding).',400);
 }
 /** Read-only assessment of a verified, unexpired target. */
 async function assess(id,{by='owner'}={}){
  const t=getRaw(id);
  if(t.state!=='verified')throw hold('Prove you control this target before testing it.',400);
  if(expired(t))throw hold('Control proof for this target has expired. Verify it again before testing.',400);
  await guardResolves(t);
  const result=await (assessFn||defaultAssess)({origin:t.origin,host:t.host,paths:t.paths||['/']},{fetchText:fetchText||defaultFetchText});
  const s=read();const live=s.targets.find(x=>x.id===id);live.lastAssessedAt=new Date(now()).toISOString();
  live.lastResult={at:live.lastAssessedAt,grade:result.grade,toFix:result.summary.toFix,by:clip(by,40)};
  live.history.push({at:live.lastAssessedAt,by:clip(by,40),what:'assessed: grade '+result.grade});save(s);
  audit('shield.target_assessed',{id,host:t.host,grade:result.grade,toFix:result.summary.toFix});
  return {...result,target:pub(live)};
 }
 /** Owner lists the paths in scope (GET only); re-verification is not required to adjust scope. */
 function setPaths(id,paths){const s=read();const t=s.targets.find(x=>x.id===id);if(!t)throw hold('That target is not in the registry.',404);
  t.paths=normalizePaths(paths);save(s);return pub(t)}
 return {list,get,add,remove,verify,assess,setPaths,AUTHORIZATION_PHRASE};
}

/** Default HTTPS/HTTP GET of a single URL, returning the body text (capped). No payloads, GET only. */
async function defaultFetchText(url,{host,timeout=12000,maxBytes=65536}={}){
 const u=new URL(url);
 return await new Promise((resolve,reject)=>{
  const mod=u.protocol==='https:'?https:http;
  const req=mod.request({hostname:u.hostname,port:u.port||(u.protocol==='https:'?443:80),path:u.pathname,method:'GET',servername:u.hostname,
   headers:{Host:host||u.host,'User-Agent':'TCL-Shield-Authorized-Assessment/1.0 (owner-verified)','Accept':'*/*'},timeout},res=>{
   const chunks=[];let size=0;res.on('data',c=>{size+=c.length;if(size<=maxBytes)chunks.push(c);else res.destroy()});
   res.on('end',()=>resolve(Buffer.concat(chunks).toString('utf8')));res.on('close',()=>resolve(Buffer.concat(chunks).toString('utf8')))});
  req.on('timeout',()=>req.destroy(new Error('Timed out contacting the target.')));
  req.on('error',e=>reject(hold('Could not reach the target: '+clip(e.code||e.message,80),400)));req.end()});
}
async function defaultAssess(target,{fetchText}){
 const captured=[];
 for(const p of target.paths){
  const url=target.origin+p;let status=null,headers={},setCookie=[];
  try{const r=await fetchFull(url,target.host);status=r.status;headers=r.headers;setCookie=r.setCookie;captured.push({path:p,status,headers,setCookie,tls:r.tls})}
  catch(e){captured.push({path:p,error:clip(e.message,80)})}
 }
 return assessResponses(captured,{origin:target.origin});
}
function fetchFull(url,host){const u=new URL(url);const mod=u.protocol==='https:'?https:http;
 return new Promise((resolve,reject)=>{const req=mod.request({hostname:u.hostname,port:u.port||(u.protocol==='https:'?443:80),path:u.pathname,method:'GET',servername:u.hostname,
  headers:{Host:host||u.host,'User-Agent':'TCL-Shield-Authorized-Assessment/1.0 (owner-verified)'},timeout:12000},res=>{res.resume();
  const sc=res.headers['set-cookie'];resolve({status:res.statusCode,headers:res.headers,setCookie:Array.isArray(sc)?sc:sc?[sc]:[],tls:res.socket?.getProtocol?.()?{protocol:res.socket.getProtocol()}:null})});
  req.on('timeout',()=>req.destroy(new Error('timeout')));req.on('error',e=>reject(new Error(clip(e.code||e.message,60))));req.end()})}

/** Pure, non-destructive evaluation of captured GET responses (header/cookie/banner observation). */
export function assessResponses(captured,{origin=''}={}){
 const checks=[];const home=captured.find(c=>c.path==='/')||captured[0]||{};
 const h=Object.fromEntries(Object.entries(home.headers||{}).map(([k,v])=>[k.toLowerCase(),Array.isArray(v)?v.join('; '):String(v??'')]));
 const add=(id,sev,ok,title,plain,fix)=>checks.push({id,status:ok?'ok':'fix',severity:ok?'info':sev,title,plain,fix:ok?null:fix});
 const https=origin.startsWith('https:');
 add('tls',https?'high':'medium',https,'Encrypted connection (HTTPS)',https?'The site is served over HTTPS.':'The site is served over plain HTTP; traffic and cookies can be read on the network.','Serve the site over HTTPS and redirect http to https.');
 if(https)add('hsts','medium',/^max-age\s*=\s*\d+/i.test(h['strict-transport-security']||''),'HSTS (force HTTPS)',/max-age/i.test(h['strict-transport-security']||'')?'Strict-Transport-Security is set.':'No Strict-Transport-Security header; browsers may use http first.','Add Strict-Transport-Security: max-age=31536000; includeSubDomains.');
 add('csp','high',!!h['content-security-policy'],'Content Security Policy',h['content-security-policy']?'A Content-Security-Policy header is present.':'No Content-Security-Policy header; cross-site scripting is easier to exploit.','Add a Content-Security-Policy header suited to the app.');
 add('frame','medium',/frame-ancestors/i.test(h['content-security-policy']||'')||/deny|sameorigin/i.test(h['x-frame-options']||''),'Clickjacking protection',/frame-ancestors|deny|sameorigin/i.test((h['content-security-policy']||'')+(h['x-frame-options']||''))?'Framing is restricted.':'The page can be framed by other sites (clickjacking).','Set frame-ancestors in CSP, or X-Frame-Options: DENY.');
 add('nosniff','low',(h['x-content-type-options']||'').toLowerCase()==='nosniff','MIME-type sniffing','nosniff present or not needed.','Add X-Content-Type-Options: nosniff.');
 add('referrer','low',!!h['referrer-policy'],'Referrer policy',h['referrer-policy']?'A Referrer-Policy is set.':'No Referrer-Policy header.','Add a Referrer-Policy such as strict-origin-when-cross-origin.');
 const banner=[h['server'],h['x-powered-by'],h['x-aspnet-version']].filter(Boolean).join(' · ');
 add('banner','low',!/\d+\.\d+/.test(banner),'Software version disclosure',/\d+\.\d+/.test(banner)?'The server reveals exact software versions ('+clip(banner,80)+'), which helps an attacker pick exploits.':'No exact software versions are revealed in headers.','Remove or shorten Server and X-Powered-By headers.');
 const cookies=home.setCookie||[];
 if(cookies.length){add('cookie-secure','high',cookies.every(x=>/;\s*secure/i.test(x)),'Cookies marked Secure',cookies.every(x=>/;\s*secure/i.test(x))?'Cookies on the homepage use Secure.':'A cookie is sent without Secure; it can leak over plain HTTP.','Add Secure to every cookie.');
  add('cookie-httponly','medium',cookies.every(x=>/;\s*httponly/i.test(x)),'Cookies marked HttpOnly',cookies.every(x=>/;\s*httponly/i.test(x))?'Cookies use HttpOnly.':'A cookie is readable by page scripts (no HttpOnly); XSS can steal it.','Add HttpOnly to session cookies.')}
 const errors=captured.filter(c=>c.error);
 const rank={high:3,medium:2,low:1,info:0};const fix=checks.filter(c=>c.status==='fix').sort((a,b)=>rank[b.severity]-rank[a.severity]);
 const worst=fix[0]?.severity||null;
 return {scope:'OWNER-VERIFIED TARGET · READ-ONLY (GET) · '+captured.length+' page(s)',checkedPaths:captured.map(c=>c.path),errors:errors.map(e=>({path:e.path,error:e.error})),
  checks:checks.sort((a,b)=>({fix:0,ok:1}[a.status]-{fix:0,ok:1}[b.status])||rank[b.severity]-rank[a.severity]),
  summary:{ok:checks.filter(c=>c.status==='ok').length,toFix:fix.length,worst},
  grade:!fix.length?'A':worst==='high'?'D':worst==='medium'?'C':'B'};
}
