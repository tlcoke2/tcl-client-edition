/** TCL v0.198.0 — Phase 188: the only outbound path to deployment providers.
 * - HTTPS only, to an explicit host allow-list (provider APIs + the project's own
 *   staging/production hosts). Redirects are never followed.
 * - Bounded time and response size; bounded, honest retries for 429/5xx.
 * - The token is attached here and only here; it is scrubbed from every error.
 * - Every call is recorded (method, host, path, status, ms) — never bodies.
 */
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
export const PROVIDER_HOSTS=Object.freeze({github:'api.github.com',railway:'backboard.railway.com',cloudflare:'api.cloudflare.com'});
const HOSTNAME=/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
export const validHostname=h=>HOSTNAME.test(String(h||'').toLowerCase());

export function scrub(text,secrets=[]){
 let s=String(text||'');
 for(const t of secrets)if(t&&t.length>=8)s=s.split(t).join('[redacted]');
 return s.replace(/\bgithub_pat_[A-Za-z0-9_]{20,}/g,'[redacted]').replace(/\bgh[pousr]_[A-Za-z0-9]{20,}/g,'[redacted]').replace(/\bBearer\s+[A-Za-z0-9._~+/-]{16,}/gi,'Bearer [redacted]');
}

/**
 * @param {object} o
 * @param {Function} o.fetchFn  injectable fetch (tests use in-memory fakes)
 * @param {Function} o.record   called with {service,method,host,path,status,ms,attempt}
 */
export function createCloudHttp({fetchFn=globalThis.fetch,record=()=>{},sleep=ms=>new Promise(r=>setTimeout(r,ms)),timeoutMs=30_000,maxBytes=8_000_000,allowLoopback=false}={}){
 const appHosts=new Set();
 function allowAppHost(host){const h=String(host||'').toLowerCase();if(!validHostname(h))throw hold('Invalid application hostname: '+String(host).slice(0,80),400);appHosts.add(h);return h}
 function check(url,service){
  let u;try{u=new URL(url)}catch{throw hold('Invalid URL.',400)}
  const loop=allowLoopback&&u.protocol==='http:'&&['127.0.0.1','localhost'].includes(u.hostname);
  if(u.protocol!=='https:'&&!loop)throw hold('Outbound HTTPS only.',400);
  if(u.username||u.password)throw hold('Credentials in URLs are refused.',400);
  if(service==='app'){if(!loop&&!appHosts.has(u.hostname))throw hold('Host '+u.hostname+' is not an approved application host for this project.',403)}
  else if(PROVIDER_HOSTS[service]!==u.hostname)throw hold('Host '+u.hostname+' is not the approved '+service+' API host.',403);
  return u;
 }
 async function request(service,url,{method='GET',headers={},body=null,token=null,retries=2,okStatuses=null,expectJson=true,timeout=timeoutMs}={}){
  const u=check(url,service);const secrets=token?[token]:[];
  for(let attempt=1;;attempt++){
   const ac=new AbortController();const timer=setTimeout(()=>ac.abort(),timeout);const t0=Date.now();
   let res,text='';
   try{
    res=await fetchFn(u.href,{method,redirect:'manual',signal:ac.signal,
     headers:{'User-Agent':'TCL-Engineering-Platform/0.198.0',Accept:'application/json',...(body!=null?{'Content-Type':'application/json'}:{}),...headers,...(token?{Authorization:'Bearer '+token}:{})},
     body:body==null?undefined:typeof body==='string'?body:JSON.stringify(body)});
    const len=Number(res.headers?.get?.('content-length')||0);if(len>maxBytes)throw hold(service+' response too large.');
    text=await res.text();if(text.length>maxBytes)throw hold(service+' response too large.');
   }catch(e){
    clearTimeout(timer);record({service,method,host:u.hostname,path:u.pathname,status:0,ms:Date.now()-t0,attempt});
    if(e.statusCode)throw e;
    if(attempt<=retries&&method==='GET'){await sleep(500*attempt);continue}
    throw hold(service+' unreachable ('+(e.name==='AbortError'?'timed out':scrub(e.message,secrets).slice(0,120))+'). Nothing further was changed.',502);
   }
   clearTimeout(timer);record({service,method,host:u.hostname,path:u.pathname,status:res.status,ms:Date.now()-t0,attempt});
   if(res.status>=300&&res.status<400)throw hold(service+' attempted a redirect; redirects are never followed.',502);
   const retryable=res.status===429||(res.status>=500&&res.status!==501)||(res.status===403&&/rate limit/i.test(text));
   if(retryable&&attempt<=retries&&(method==='GET'||res.status===429)){
    const ra=Number(res.headers?.get?.('retry-after'));await sleep(Math.min(Number.isFinite(ra)&&ra>0?ra*1000:1000*attempt,15_000));continue}
   let json=null;if(expectJson&&text){try{json=JSON.parse(text)}catch{if(res.ok&&service!=='app')throw hold(service+' returned non-JSON.',502)}}
   if(!(okStatuses?okStatuses.includes(res.status):res.ok)){
    const msg=json?.message||json?.errors?.[0]?.message||json?.errors?.[0]?.code||text.slice(0,200);
    throw Object.assign(hold(service+' '+method+' '+u.pathname+' → HTTP '+res.status+': '+scrub(msg,secrets).slice(0,240),res.status===404?404:res.status===401||res.status===403?403:502),{providerStatus:res.status});
   }
   return {status:res.status,json,text,headers:res.headers};
  }
 }
 return {request,allowAppHost,appHosts:()=>[...appHosts]};
}
