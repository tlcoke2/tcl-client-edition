/** TCL v0.186.0 — Phase 179: software supply-chain verification and CycloneDX SBOM.
 *
 * Works from the pinned dependency record the vetted install stage produced (lockfile, resolved
 * packages, audit). No network access. Checks: every package carries a strong integrity hash, every
 * package came from the approved registry, install scripts were not run, known vulnerabilities, and
 * licence policy. Produces a CycloneDX 1.5 JSON SBOM with purls, hashes, licences and the
 * dependency graph.
 */
import {createHash,randomUUID} from 'node:crypto';
import {finding,dedupe} from './phase186-findings.mjs';
import {ASVS} from './phase186-scan.mjs';

export const PERMISSIVE=new Set(['MIT','MIT-0','ISC','BSD-2-Clause','BSD-3-Clause','0BSD','Apache-2.0','Unlicense','CC0-1.0','BlueOak-1.0.0','Python-2.0','PSF-2.0','Zlib','CC-BY-4.0','WTFPL','BSD-3-Clause-Clear','HPND']);
export const WEAK_COPYLEFT=/^(MPL-2\.0|LGPL-[\d.]+(-only|-or-later)?|EPL-[\d.]+|CDDL-[\d.]+)$/;
export const STRONG_COPYLEFT=/^(A?GPL-[\d.]+(-only|-or-later)?|SSPL-1\.0|EUPL-[\d.]+|OSL-3\.0|CPAL-1\.0)$/;
const host=u=>{try{return new URL(u).host.toLowerCase()}catch{return null}};

/** Normalises the dependency record into a package list. */
export function packagesOf(dep,profileId){
 if(!dep)return [];
 const list=[];
 if(String(profileId).includes('node')||/"lockfileVersion"/.test(dep.lock||'')){
  let lock={};try{lock=JSON.parse(dep.lock||'{}')}catch{}
  const pk=lock.packages||{};const root=pk['']||{};
  for(const [k,v] of Object.entries(pk)){if(!k.startsWith('node_modules/')||v.link)continue;
   const name=k.replace(/^.*node_modules\//,'');
   list.push({ecosystem:'npm',name,version:v.version||'',integrity:v.integrity||null,resolved:v.resolved||null,license:typeof v.license==='string'?v.license:v.license?.type||null,
    dev:!!v.dev,optional:!!v.optional,installScript:!!v.hasInstallScript,deps:Object.keys({...(v.dependencies||{}),...(v.optionalDependencies||{})}),direct:Object.hasOwn({...(root.dependencies||{}),...(root.optionalDependencies||{})},name)});
  }
  if(!list.length)for(const r of dep.resolved||[])list.push({ecosystem:'npm',name:r.name,version:r.version,integrity:r.integrity,resolved:null,license:null,installScript:!!r.installScript,deps:[],direct:false});
 }else for(const r of dep.resolved||[])list.push({ecosystem:'pypi',name:String(r.name||'').toLowerCase(),version:r.version||'',integrity:r.integrity||null,resolved:null,license:r.license||null,installScript:false,deps:[],direct:false});
 return list.sort((a,b)=>a.name.localeCompare(b.name)||a.version.localeCompare(b.version));
}
export function purl(p){
 if(p.ecosystem==='npm'){const [scope,n]=p.name.startsWith('@')?p.name.split('/'):[null,p.name];return 'pkg:npm/'+(scope?encodeURIComponent(scope)+'/':'')+encodeURIComponent(n)+'@'+encodeURIComponent(p.version)}
 return 'pkg:pypi/'+encodeURIComponent(p.name.replace(/[._]+/g,'-'))+'@'+encodeURIComponent(p.version);
}
function hashesOf(integrity){
 const out=[];for(const part of String(integrity||'').split(/\s+/).filter(Boolean)){const m=part.match(/^(sha512|sha384|sha256|sha1)-(.+)$/);if(!m)continue;
  const hexLen={sha1:40,sha256:64,sha384:96,sha512:128}[m[1]];const hex=/^[a-f0-9]+$/i.test(m[2])&&m[2].length===hexLen?m[2].toLowerCase():Buffer.from(m[2],'base64').toString('hex');out.push({alg:{sha512:'SHA-512',sha384:'SHA-384',sha256:'SHA-256',sha1:'SHA-1'}[m[1]],content:hex})}
 return out;
}
function licenseIds(expr){return String(expr||'').replace(/\s+WITH\s+[\w.+-]+/g,'').replace(/[()]/g,' ').split(/\s+(?:OR|AND|WITH)\s+|\s+/).map(s=>s.trim()).filter(Boolean)}
/** Licence class: permissive | weak-copyleft | strong-copyleft | unknown. "A OR B" takes the most permissive option. */
export function licenseClass(expr){
 if(!expr)return 'unknown';const ids=licenseIds(expr);const or=/\sOR\s/.test(expr);
 const cls=ids.map(id=>PERMISSIVE.has(id)?'permissive':WEAK_COPYLEFT.test(id)?'weak-copyleft':STRONG_COPYLEFT.test(id)?'strong-copyleft':'unknown');
 const order=['permissive','weak-copyleft','unknown','strong-copyleft'];
 return or?cls.sort((a,b)=>order.indexOf(a)-order.indexOf(b))[0]:cls.sort((a,b)=>order.indexOf(b)-order.indexOf(a))[0];
}

/** Supply-chain findings for one revision. */
export function supplyChainScan(dep,{profileId,approvedRegistry=null}={}){
 const out=[];if(!dep)return out;const pk=packagesOf(dep,profileId);
 const approved=new Set([host(approvedRegistry||dep.registry?.npm||dep.registry||'https://registry.npmjs.org/'),'registry.npmjs.org'].filter(Boolean));
 for(const p of pk){
  const id=p.name+'@'+p.version;
  if(!p.integrity)out.push(finding({source:'supply',rule:'SC-NO-INTEGRITY',severity:'high',cwe:'CWE-494',owasp:'A08:2021 Software and Data Integrity Failures',asvs:ASVS.V15,
   title:'Package pinned without an integrity hash: '+id,evidence:id,key:p.name,fix:'Reinstall from the approved registry so the lockfile records a SHA-512 hash.'}));
  else if(!/\bsha(512|384|256)-/.test(p.integrity))out.push(finding({source:'supply',rule:'SC-WEAK-INTEGRITY',severity:'medium',cwe:'CWE-328',owasp:'A08:2021 Software and Data Integrity Failures',asvs:ASVS.V15,
   title:'Package integrity uses a weak hash: '+id,evidence:p.integrity.slice(0,20),key:p.name,fix:'Re-resolve the dependency to get a SHA-512 integrity hash.'}));
  if(p.resolved&&!approved.has(host(p.resolved)))out.push(finding({source:'supply',rule:'SC-UNAPPROVED-SOURCE',severity:'high',cwe:'CWE-829',owasp:'A08:2021 Software and Data Integrity Failures',asvs:ASVS.V15,
   title:'Package downloaded from an unapproved location: '+id,evidence:String(p.resolved).replace(/[?#].*$/,''),key:p.name+'|'+host(p.resolved),fix:'Install only from the approved registry or mirror.'}));
  if(p.resolved&&!/^https:\/\//.test(p.resolved)&&!/^http:\/\/(127\.0\.0\.1|localhost|172\.17\.0\.1)(:\d+)?\//.test(p.resolved))out.push(finding({source:'supply',rule:'SC-INSECURE-TRANSPORT',severity:'medium',cwe:'CWE-319',owasp:'A08:2021 Software and Data Integrity Failures',asvs:ASVS.V12,
   title:'Package resolved over plain HTTP: '+id,evidence:host(p.resolved)||'',key:p.name,fix:'Use an HTTPS registry.'}));
  if(!p.dev){const c=licenseClass(p.license);
   if(c==='strong-copyleft')out.push(finding({source:'supply',rule:'SC-LICENSE-COPYLEFT',severity:'medium',cwe:null,owasp:null,asvs:null,
    title:'Strong copyleft licence ('+p.license+') on '+id+' — review obligations before distributing',evidence:p.license,key:p.name+'|'+p.license,fix:'Replace the package or confirm the licence obligations are acceptable.'}));}
 }
 const unknown=pk.filter(p=>!p.dev&&licenseClass(p.license)==='unknown');
 if(unknown.length)out.push(finding({source:'supply',rule:'SC-LICENSE-UNKNOWN',severity:'low',title:unknown.length+' package(s) without recognised licence metadata',evidence:unknown.slice(0,12).map(p=>p.name+(p.license?' ('+p.license+')':'')).join(', '),key:'unknown-licences',fix:'Check these licences manually.'}));
 const scripts=pk.filter(p=>p.installScript);
 if(scripts.length)out.push(finding({source:'supply',rule:'SC-INSTALL-SCRIPTS-SKIPPED',severity:'info',title:'Install scripts were declared but NOT run: '+scripts.map(p=>p.name).join(', '),evidence:scripts.map(p=>p.name).join(', '),key:'scripts',fix:'Nothing to do; verify the app works without them (tests passed).'}));
 const a=dep.audit||{};
 if(a.status==='RUN'){const c=a.counts||{};
  if((c.moderate||0)>0)out.push(finding({source:'supply',rule:'SC-VULN-MODERATE',severity:'medium',cwe:'CWE-1395',owasp:'A06:2021 Vulnerable and Outdated Components',asvs:ASVS.V15,title:c.moderate+' known moderate vulnerability(ies) in dependencies',evidence:JSON.stringify(c),key:'moderate',fix:'Update the affected packages or accept with a justification.'}));
  if((c.low||0)>0)out.push(finding({source:'supply',rule:'SC-VULN-LOW',severity:'low',cwe:'CWE-1395',owasp:'A06:2021 Vulnerable and Outdated Components',title:c.low+' known low-severity vulnerability(ies)',evidence:JSON.stringify(c),key:'low'}));
 }else out.push(finding({source:'supply',rule:'SC-AUDIT-UNAVAILABLE',severity:'low',owasp:'A06:2021 Vulnerable and Outdated Components',title:'Vulnerability audit was not available for this install ('+(a.status||'not run')+')',evidence:(a.details||[]).join(' ').slice(0,200),key:'audit',fix:'Use a registry that supports npm audit, or run an OSV scan.'}));
 return dedupe(out);
}

/** CycloneDX 1.5 JSON SBOM. Deterministic except for serialNumber/timestamp (pass them for reproducibility). */
export function cycloneDx(dep,{profileId,app={name:'app',version:'0.0.0'},toolVersion='0.186.0',serialNumber=null,timestamp=null}={}){
 const pk=packagesOf(dep,profileId);const ref=new Map(pk.map(p=>[p.name,purl(p)]));
 const appRef='app:'+app.name+'@'+app.version;
 const components=pk.map(p=>{const c={type:'library','bom-ref':purl(p),name:p.name.startsWith('@')?p.name.split('/')[1]:p.name,version:p.version,purl:purl(p),scope:p.dev?'excluded':p.optional?'optional':'required'};
  if(p.name.startsWith('@'))c.group=p.name.split('/')[0];
  const h=hashesOf(p.integrity);if(h.length)c.hashes=h;
  if(p.license)c.licenses=/\s(OR|AND|WITH)\s|[()]/.test(p.license)?[{expression:p.license}]:[{license:{id:p.license}}];
  if(p.resolved)c.externalReferences=[{type:'distribution',url:String(p.resolved).replace(/[?#].*$/,'')}];
  return c});
 const direct=pk.filter(p=>p.direct).map(purl);
 const dependencies=[{ref:appRef,dependsOn:(direct.length?direct:pk.map(purl)).sort()},...pk.map(p=>({ref:purl(p),dependsOn:p.deps.map(d=>ref.get(d)).filter(Boolean).sort()}))];
 return {bomFormat:'CycloneDX',specVersion:'1.5',serialNumber:'urn:uuid:'+(serialNumber||randomUUID()),version:1,
  metadata:{timestamp:timestamp||new Date().toISOString(),tools:{components:[{type:'application',name:'TCL Engineering Platform',version:toolVersion}]},
   component:{type:'application','bom-ref':appRef,name:app.name,version:app.version}},
  components,dependencies};
}
export const sbomSha256=sbom=>createHash('sha256').update(JSON.stringify({...sbom,serialNumber:'',metadata:{...sbom.metadata,timestamp:''}})).digest('hex');
