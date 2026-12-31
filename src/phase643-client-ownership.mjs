/** TCL v0.690.0 — Phases 679–690 (R45): client domain-ownership verification + an ownership-gated exposure scan.
 *
 * A client proves control of a domain by publishing a DNS TXT record at _tcl-verify.<domain>. Only once a
 * domain is verified may the client run the exposure scan against it — the authorization boundary that keeps
 * this to the client's OWN systems. The exposure scan is read-only (bounded GETs over a fixed sensitive-path
 * list), SSRF-guarded, and non-destructive. Node builtins only; the SSRF guard is reused from phase607.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {validateScanUrl,safeResolve} from './phase607-client-scan.mjs';

const ORG_RE=/^[a-z0-9][a-z0-9-]{0,62}$/i;

/** Normalise + validate a bare domain (not a URL). Returns '' when it isn't a public hostname. */
export function normDomain(input){
 let d=String(input||'').trim().toLowerCase().replace(/^https?:\/\//,'').replace(/[\/?#].*$/,'').replace(/:\d+$/,'').replace(/^www\./,'');
 if(!d||d.length>253)return '';
 if(!/^[a-z0-9.-]+$/.test(d)||!d.includes('.')||d.startsWith('.')||d.endsWith('.')||d.includes('..'))return '';
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(d))return ''; // an IP literal is not a verifiable domain
 if(/(^|\.)localhost$/.test(d)||/\.(local|internal|lan|home|corp|intranet)$/.test(d))return '';
 return d;
}

/** Hosted-side store of per-org domain ownership (token + verification state), persisted as JSON. */
export function createOwnershipStore(dir){
 if(dir)fs.mkdirSync(dir,{recursive:true});
 const file=dir?path.join(dir,'ownership.json'):null;
 let mem={};
 const load=()=>{if(!file)return mem;try{const o=JSON.parse(fs.readFileSync(file,'utf8'));return o&&typeof o==='object'?o:{}}catch{return {}}};
 const save=o=>{if(file){const tmp=file+'.tmp';fs.writeFileSync(tmp,JSON.stringify(o));fs.renameSync(tmp,file);}else mem=o;};
 const orgOf=(all,org)=>{const k=String(org||'default');if(!all[k])all[k]={};return all[k];};
 return {
  issue(org,domain){
   if(!ORG_RE.test(String(org||'')))return {ok:false,error:'Invalid organisation.'};
   const d=normDomain(domain);if(!d)return {ok:false,error:'Enter a valid domain, e.g. example.com.'};
   const all=load(),o=orgOf(all,org);
   if(!o[d])o[d]={token:'tcl-verify='+crypto.randomBytes(16).toString('hex'),verified:false,createdAt:new Date().toISOString()};
   save(all);
   return {ok:true,domain:d,record:'_tcl-verify.'+d,type:'TXT',value:o[d].token,verified:!!o[d].verified};
  },
  async verify(org,domain,{resolver}={}){
   const d=normDomain(domain);if(!d)return {ok:false,error:'Enter a valid domain, e.g. example.com.'};
   const all=load(),o=orgOf(all,org);
   if(!o[d])return {ok:false,error:'Start verification first to get your TXT record.'};
   let recs=null;
   try{recs=resolver?await resolver('_tcl-verify.'+d):await (await import('node:dns')).promises.resolveTxt('_tcl-verify.'+d);}
   catch{return {ok:false,verified:false,error:'No _tcl-verify TXT record found yet — DNS can take a few minutes to propagate.'};}
   const flat=(recs||[]).map(r=>Array.isArray(r)?r.join(''):String(r));
   if(flat.includes(o[d].token)){o[d].verified=true;o[d].verifiedAt=new Date().toISOString();save(all);return {ok:true,verified:true,domain:d};}
   return {ok:false,verified:false,error:'The TXT record does not match yet. Expected '+o[d].token+' at _tcl-verify.'+d+'.'};
  },
  isVerified(org,domain){const d=normDomain(domain);if(!d)return false;const o=orgOf(load(),org);return !!(o[d]&&o[d].verified);},
  list(org){const o=orgOf(load(),org);return Object.entries(o).map(([d,v])=>({domain:d,verified:!!v.verified,verifiedAt:v.verifiedAt||null}));},
  listAllVerified(){const all=load();const out=[];for(const org of Object.keys(all))for(const [d,v] of Object.entries(all[org]||{}))if(v&&v.verified)out.push({org,domain:d});return out;}, // v0.738: for scheduled re-scans
  remove(org,domain){const d=normDomain(domain);const all=load(),o=orgOf(all,org);delete o[d];save(all);return {ok:true};},
 };
}

// A fixed, conservative list of paths that must never be publicly served. Read-only; not fuzzed or expanded.
const SENSITIVE=['/.git/config','/.env','/.env.local','/.env.production','/config.json','/wp-config.php.bak','/.DS_Store','/backup.zip','/backup.sql','/db.sql','/.htpasswd','/server-status','/phpinfo.php','/.svn/entries','/docker-compose.yml','/.aws/credentials'];

async function probe(origin,p,f){
 try{const r=await f(origin+p,{method:'GET',redirect:'manual',signal:AbortSignal.timeout(7000),
  headers:{'User-Agent':'TCL-Security-Scan/1.0 (authorized exposure check)','Range':'bytes=0-64'}});return {p,status:r.status};}
 catch{return {p,status:0};}
}

/** Ownership-gated, read-only exposure scan over the fixed sensitive-path list. SSRF-guarded on the host. */
export async function runExposureScan(input,{isVerified,fetchImpl=null,resolver=null,now=Date.now}={}){
 const v=validateScanUrl(input);
 if(!v.ok)return {ok:false,error:'Please provide '+v.problems.join(' and ')+'.'};
 if(typeof isVerified==='function'&&!isVerified(v.hostname))
  return {ok:false,error:'Verify you own '+normDomain(v.hostname)+' (add the DNS TXT record) before running an exposure scan.',needsOwnership:true};
 const safe=await safeResolve(v.hostname,{resolver});
 if(!safe.ok)return {ok:false,error:'This target can\u2019t be scanned — '+safe.reason+'.'};
 const f=fetchImpl||globalThis.fetch;
 const origin=new URL(v.url).origin;
 const results=[];for(const p of SENSITIVE){results.push(await probe(origin,p,f));}
 const exposed=results.filter(r=>r.status===200||r.status===206);
 const checks=exposed.length
  ? exposed.map(r=>({id:'exposed'+r.p,title:'Exposed: '+r.p,status:'fail',severity:'high',plain:'Your site serves '+r.p+' (HTTP '+r.status+') — this should never be publicly reachable.',fix:'Block this path at your web server/CDN and remove the file from the web root.'}))
  : [{id:'exposure',title:'Sensitive-file exposure',status:'ok',severity:'info',plain:'None of the '+SENSITIVE.length+' checked sensitive paths are publicly served.',fix:null}];
 return {ok:true,url:origin,scannedAt:new Date(now()).toISOString(),kind:'exposure',intrusive:false,exposed:exposed.map(r=>r.p),checked:SENSITIVE.length,checks};
}
