/** TCL v0.642.0 — Phases 631–642 (R41): client security scanning.
 *
 * Tier-gated scanning a client runs from the portal on their own paid plan:
 *   1. SITE POSTURE (any URL) — a single, read-only GET that grades TLS + security headers + version
 *      exposure (what securityheaders.com / SSL Labs do). NON-INTRUSIVE by design: one request, no bursts,
 *      no probing of secret paths, no exploitation. The aggressive bot-resistance test (rapid bursts, decoy
 *      and scanner-UA probes) stays owner/ownership-verified only — it is NOT exposed here, because hammering
 *      a site you have not proven you own is unauthorised scanning.
 *   2. CODE (SAST) — the client's own uploaded source, scanned for common vulnerabilities.
 *
 * SSRF is the real hazard of "scan any URL" from a server: the scanner must never be turned inward. Every
 * target host is resolved and every resolved IP checked; private, loopback, link-local, carrier-NAT,
 * cloud-metadata (169.254.169.254) and reserved ranges are refused before any request is made. Pure helpers
 * (validate / blocked-address / entitlement) are unit-tested; the fetch + DNS are injected.
 */
// assessResponses (phase307) and sastScan (phase186) are lazy-imported inside the scan functions, so this
// module stays import-light at server boot (the fixture-staged HTTP servers don't carry those trees).

/** Validate a user-supplied scan URL. Pure. Returns {ok,problems,url,hostname,https}. */
export function validateScanUrl(input){
 const raw=String(input||'').trim();const problems=[];
 let u=null;try{u=new URL(raw)}catch{problems.push('a full web address, e.g. https://example.com')}
 if(u&&u.protocol!=='http:'&&u.protocol!=='https:'){problems.push('an http:// or https:// address');u=null}
 if(u&&!u.hostname){problems.push('a host name');u=null}
 if(problems.length||!u)return {ok:false,problems};
 return {ok:true,url:u.origin+(u.pathname==='/'?'':u.pathname),hostname:u.hostname.toLowerCase().replace(/^\[|\]$/g,''),https:u.protocol==='https:'};
}

const v4=s=>{const m=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);if(!m)return null;const o=m.slice(1).map(Number);return o.every(n=>n>=0&&n<=255)?o:null;};
/** Why an IP is off-limits for a server-initiated scan, or null if it is a normal public address. Pure. */
export function blockedReason(ip){
 const s=String(ip||'').toLowerCase();
 // IPv4-mapped / -compatible IPv6 → judge the embedded v4
 const mapped=/^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(s)||/^::(\d+\.\d+\.\d+\.\d+)$/.exec(s);
 const o=v4(mapped?mapped[1]:s);
 if(o){
  const [a,b]=o;
  if(a===0)return 'unspecified/this-network address';
  if(a===10)return 'private network (10.0.0.0/8)';
  if(a===127)return 'loopback (127.0.0.0/8)';
  if(a===169&&b===254)return 'link-local / cloud metadata (169.254.0.0/16)';
  if(a===172&&b>=16&&b<=31)return 'private network (172.16.0.0/12)';
  if(a===192&&b===168)return 'private network (192.168.0.0/16)';
  if(a===100&&b>=64&&b<=127)return 'carrier-grade NAT (100.64.0.0/10)';
  if(a===192&&b===0&&o[2]===0)return 'IETF protocol assignment (192.0.0.0/24)';
  if(a>=224)return 'multicast/reserved range';
  if(a===255&&b===255&&o[2]===255&&o[3]===255)return 'broadcast address';
  return null;
 }
 // IPv6
 if(s===''||s==='::'||s==='::0')return 'unspecified address';
 if(s==='::1')return 'loopback (::1)';
 if(/^f[cd][0-9a-f]{2}:/.test(s)||/^f[cd]$/.test(s.slice(0,2)))return 'unique local address (fc00::/7)';
 if(/^fe[89ab][0-9a-f]:/.test(s)||/^fe80:/.test(s))return 'link-local (fe80::/10)';
 if(/^ff[0-9a-f]{2}:/.test(s))return 'multicast (ff00::/8)';
 return null;
}

/** Resolve a hostname and refuse if any address is off-limits. resolver injected (dns.promises.lookup-like,
 *  returns [{address},...]). An IP literal is checked directly with no lookup. */
export async function safeResolve(hostname,{resolver}={}){
 const h=String(hostname||'').toLowerCase();
 if(!h||h==='localhost'||h.endsWith('.localhost')||h.endsWith('.local')||h.endsWith('.internal')||h.endsWith('.lan'))
  return {ok:false,reason:'that host is not a public address'};
 const literal=/^\d{1,3}(\.\d{1,3}){3}$/.test(h)||h.includes(':');
 if(literal){const why=blockedReason(h);return why?{ok:false,reason:why}:{ok:true,addresses:[h]};}
 if(typeof resolver!=='function')return {ok:false,reason:'could not resolve that host'};
 let addrs;try{addrs=await resolver(h);}catch{return {ok:false,reason:'that host could not be resolved'};}
 const list=(Array.isArray(addrs)?addrs:[addrs]).map(a=>(a&&a.address)||a).filter(Boolean);
 if(!list.length)return {ok:false,reason:'that host has no address'};
 for(const a of list){const why=blockedReason(a);if(why)return {ok:false,reason:'the host resolves to an internal address ('+why+')'};}
 return {ok:true,addresses:list};
}

/** Non-intrusive site posture scan: ONE read-only GET, graded headers/TLS/exposure. fetch + resolver injected. */
export async function runSiteScan(input,{fetchImpl=null,resolver=null,now=Date.now}={}){
 const v=validateScanUrl(input);
 if(!v.ok)return {ok:false,error:'Please provide '+v.problems.join(' and ')+'.'};
 const safe=await safeResolve(v.hostname,{resolver});
 if(!safe.ok)return {ok:false,error:'This target can\u2019t be scanned — '+safe.reason+'.'};
 const f=fetchImpl||globalThis.fetch;
 let r=null,err=null;
 try{r=await f(v.url,{method:'GET',redirect:'manual',signal:AbortSignal.timeout(8000),headers:{'User-Agent':'TCL-Security-Scan/1.0 (+posture check)'}});}
 catch(e){err=String(e&&e.name==='TimeoutError'?'the site did not respond in time':'the site could not be reached');}
 if(!r)return {ok:false,error:'Scan could not complete — '+(err||'no response')+'.'};
 const headers=Object.fromEntries(r.headers);
 const setCookie=r.headers.getSetCookie?r.headers.getSetCookie():[];
 const captured=[{path:'/',status:r.status,headers,setCookie}];
 const {assessResponses}=await import('./phase307-targets.mjs');
 const assessed=assessResponses(captured,{origin:v.url});
 return {ok:true,url:v.url,scannedAt:new Date(now()).toISOString(),kind:'site',intrusive:false,
  grade:assessed.grade,checks:assessed.checks,summary:assessed.summary,status:r.status};
}

/** Code (SAST) scan over the client's own uploaded files. files: {name: content}. sastScan lazy-imported. */
export async function runCodeScan(files,{profileId='generic',now=Date.now}={}){
 const map=files&&typeof files==='object'?files:{};
 const names=Object.keys(map);
 if(!names.length)return {ok:false,error:'Add at least one source file to scan.'};
 if(names.length>200)return {ok:false,error:'Please scan at most 200 files at a time.'};
 const {sastScan}=await import('./phase186-scan.mjs');
 const findings=sastScan(map,{profileId});
 const rank={critical:4,high:3,medium:2,low:1,info:0};
 const worst=findings.reduce((w,x)=>rank[x.severity]>rank[w]?x.severity:w,'info');
 return {ok:true,scannedAt:new Date(now()).toISOString(),kind:'code',files:names.length,
  findings,summary:{count:findings.length,worst:findings.length?worst:null}};
}

/** Is scanning entitled for this workspace snapshot? Owner sets it per workspace plan; it rides the snapshot. */
export function scanEntitled(snapshot){return !!(snapshot&&snapshot.scanEnabled);}
