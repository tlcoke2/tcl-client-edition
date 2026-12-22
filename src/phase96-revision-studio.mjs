/** TCL v0.96.0 — protected multi-file revision studio.
 * Source is an immutable, mission-bound review candidate. Edits never touch
 * the host project, original mission, Git worktrees, or application deployment.
 * Docker validation is optional, independently consented and delegated to the
 * existing sandbox verifier. Never executes generated code on the Node host.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash,createCipheriv,createDecipheriv} from 'node:crypto';
import {zipWebsite} from './phase26-web-platform.mjs';
import {openSandboxVerifier} from './phase81-sandbox.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const err=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const ID=/^[a-f0-9]{24}$/;
const SHA=/^[a-f0-9]{64}$/;
const SAFE=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.(?:py|js|mjs|cjs|jsx|ts|tsx|go|rs|html|css|json|md|txt|toml|yaml|yml|mod)$/;
const DENIED=/^(?:\.?(?:env|git|npmrc|pypirc)|.*(?:secret|credential|private[_-]?key|\.pem|\.p12|\.key|id_rsa))/i;
const MAX_FILE=64_000, MAX_TOTAL=150_000, MAX_FILES=16;
const now=()=>new Date().toISOString();
export const REVIEW_LIMITATIONS=Object.freeze(['Original source and deployment unchanged','No generated code executed on host','Static review is not compilation or proof of application behaviour','Docker verification requires separate explicit consent and local image','Security, UI, integration and production readiness NOT_CERTIFIED']);
export function allowedSourcePath(name){return typeof name==='string'&&name.length<=160&&SAFE.test(name)&&!name.split('/').some(part=>DENIED.test(part)||part.startsWith('.'));}
function filesDigest(files){return sha(JSON.stringify(files))}
function cleanFiles(value){
 if(!value||typeof value!=='object'||Array.isArray(value))throw err('Invalid source-file map.',400);
 const entries=Object.entries(value);if(!entries.length||entries.length>MAX_FILES)throw err('Source must contain between 1 and 16 files.');
 const output={};let bytes=0;
 for(const [name,content] of entries){
  if(!allowedSourcePath(name)||typeof content!=='string'||content.includes('\0'))throw err('Unsupported source name or binary content: '+name,400);
  const size=Buffer.byteLength(content,'utf8');bytes+=size;
  if(size>MAX_FILE||bytes>MAX_TOTAL)throw err('Source exceeds safe review limits.');
  output[name]=content;
 }
 return output;
}
function typeOf(filename){const ext=filename.split('.').pop().toLowerCase();return ({py:'Python',js:'JavaScript',mjs:'JavaScript',cjs:'JavaScript',jsx:'React JSX',ts:'TypeScript',tsx:'React TSX',go:'Go',rs:'Rust',html:'HTML',css:'CSS',json:'JSON',md:'Markdown',txt:'Text',toml:'TOML',mod:'Go module',yaml:'YAML',yml:'YAML'})[ext]||'Other';}
export function inspectSource(files){
 const clean=cleanFiles(files);const paths=Object.keys(clean);let totalBytes=0;const warnings=[],details=[];
 for(const [name,content] of Object.entries(clean)){
  const bytes=Buffer.byteLength(content);totalBytes+=bytes;
  if(name.endsWith('.json'))try{JSON.parse(content)}catch{warnings.push(`${name}: invalid JSON syntax`)}
  const imports=[];
  if(/\.(?:m?js|jsx|ts|tsx)$/.test(name)){
   for(const m of content.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*)['"](\.{1,2}\/[^'"\r\n]+)['"]/g)){
    const spec=m[1];const base=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
    imports.push(spec);
    if(base.startsWith('../')||base==='..'||!(paths.includes(base)||['.js','.mjs','.ts','.tsx','.jsx','/index.js','/index.ts'].some(ext=>paths.includes(base+ext))))warnings.push(`${name}: unresolved relative import ${spec}`);
   }
  }
  details.push({path:name,language:typeOf(name),sha256:sha(content),bytes,lines:content.split(/\r?\n/).length,imports});
 }
 return {status:warnings.length?'REVIEW_WARNINGS':'STATIC_SCOPE_OK',sourceSha256:filesDigest(clean),files:details,totalBytes,warnings:warnings.slice(0,25),limitations:[...REVIEW_LIMITATIONS]};
}
function safeEncryptedStore(privateDir){
 const dir=path.join(privateDir,'phase96-revisions');
 if(fs.existsSync(dir)&&fs.lstatSync(dir).isSymbolicLink())throw err('Symlinked revision storage HOLD.');
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyPath=path.join(dir,'key.bin'),filePath=path.join(dir,'revisions.enc');
 for(const p of [keyPath,filePath])if(fs.existsSync(p)&&fs.lstatSync(p).isSymbolicLink())throw err('Symlinked private revision file HOLD.');
 if(!fs.existsSync(keyPath)){
  if(fs.existsSync(filePath))throw err('Existing revisions cannot be decrypted: encryption key missing. HOLD; no reset.');
  fs.writeFileSync(keyPath,randomBytes(32),{flag:'wx',mode:0o600});
 }
 const key=fs.readFileSync(keyPath);if(key.length!==32)throw err('Invalid revision key.');
 let prior=fs.existsSync(filePath)?sha(fs.readFileSync(filePath)):null,records=[];
 if(prior)try{
  const raw=fs.readFileSync(filePath);if(raw.length<29||raw.length>2_000_000)throw Error('Invalid encrypted size.');
  const d=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));d.setAuthTag(raw.subarray(12,28));
  records=JSON.parse(Buffer.concat([d.update(raw.subarray(28)),d.final()]).toString());
  if(!Array.isArray(records)||records.length>32)throw Error('Revision count invalid.');
  for(const r of records)if(!ID.test(r.id)||!SHA.test(r.sourceSha256)||filesDigest(cleanFiles(r.files))!==r.sourceSha256)throw Error('Invalid revision source digest.');
 }catch{throw err('Encrypted revisions failed integrity verification. HOLD; originals untouched.');}
 const check=()=>{if((fs.existsSync(filePath)?sha(fs.readFileSync(filePath)):null)!==prior)throw err('Encrypted revision file changed externally. HOLD.');};
 const save=()=>{
  check();const plaintext=Buffer.from(JSON.stringify(records));if(plaintext.length>1_400_000)throw err('Revision storage capacity reached. Preserve and export existing reviews.');
  const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv),encoded=Buffer.concat([c.update(plaintext),c.final()]);
  const raw=Buffer.concat([iv,c.getAuthTag(),encoded]),temp=filePath+'.'+randomBytes(6).toString('hex')+'.tmp';
  fs.writeFileSync(temp,raw,{flag:'wx',mode:0o600});
  try{fs.renameSync(temp,filePath)}catch(e){fs.rmSync(temp,{force:true});throw e}
  prior=sha(raw);
 };
 const find=id=>{check();if(!ID.test(id||''))throw err('Invalid revision identifier.',400);const r=records.find(x=>x.id===id);if(!r)throw err('Revision not found.',404);if(filesDigest(cleanFiles(r.files))!==r.sourceSha256)throw err('Revision source integrity HOLD.');return r;};
 return {records,save,find,check};
}
const publicRevision=r=>({id:r.id,missionId:r.missionId,parentRevisionId:r.parentRevisionId,parentSha256:r.parentSha256,sourceSha256:r.sourceSha256,createdAt:r.createdAt,changed:r.changed,inspection:r.inspection,status:'REVIEW_ONLY',limitations:[...REVIEW_LIMITATIONS]});
export function openRevisionStudio(privateDir,{autopilot,clock=Date.now,sandboxFactory=null,audit=()=>{}}={}){
 if(!autopilot||typeof autopilot.source!=='function'||typeof autopilot.get!=='function')throw err('Bound local mission provider missing.');
 const store=safeEncryptedStore(privateDir),drafts=new Map(),qaPlans=new Map();let sandbox=null;
 // No arbitrary application path is mounted into Docker. Only verified review
 // source maps are staged by the existing fixed-profile sandbox implementation.
 const adapter={source:id=>{
  const r=store.find(id);if(!r.stack)throw err('No fixed offline execution profile for this revision.');
  return {files:{...r.files},candidate:{id:r.id,stack:r.stack,status:'REVIEW_READY',sha256:r.sourceSha256,checks:[]}};
 }};
 const verifier=()=>sandbox??=(sandboxFactory?sandboxFactory(adapter):openSandboxVerifier(path.join(privateDir,'phase96-verification'),{builder:adapter,onFinish:info=>audit('revision.docker_complete',info)}));
 async function parent(missionId,parentRevisionId=null){
  if(!ID.test(missionId||''))throw err('Select an approved completed mission.',400);
  if(parentRevisionId){const r=store.find(parentRevisionId);if(r.missionId!==missionId)throw err('Revision belongs to another mission.',403);return {files:r.files,sha256:r.sourceSha256,stack:r.stack};}
  const m=autopilot.get(missionId);if(m.status!=='REVIEW_READY')throw err('Mission has no completed candidate.');
  const s=await autopilot.source(missionId);const files=cleanFiles(s.files);
  if(!SHA.test(s.sha256))throw err('Original mission digest invalid.');
  return {files,sha256:s.sha256,stack:m.output?.kind==='starter'?m.output.stack:null};
 }
 async function prepare({missionId,parentRevisionId=null,edits=[]}={}){
  store.check();if(!Array.isArray(edits)||!edits.length||edits.length>8)throw err('Provide 1–8 complete replacement files.',400);
  const p=await parent(missionId,parentRevisionId),next={...p.files},changed=[],seen=new Set();
  for(const change of edits){
   if(!change||!allowedSourcePath(change.path)||seen.has(change.path)||typeof change.content!=='string')throw err('Duplicate or unsafe revision file.',400);
   seen.add(change.path);
   if(!SHA.test(change.baseSha256||''))throw err('Expected source SHA-256 required (use SHA-256 of empty string for new files).',400);
   const old=Object.hasOwn(next,change.path)?next[change.path]:'';
   if(change.baseSha256!==sha(old))throw err('Expected source revision has changed for '+change.path+'. HOLD.',409);
   if(change.content===old)throw err('No source change detected for '+change.path,400);
   next[change.path]=change.content;
   changed.push({path:change.path,beforeSha256:sha(old),afterSha256:sha(change.content),oldLines:old?old.split(/\r?\n/).length:0,newLines:change.content.split(/\r?\n/).length});
  }
  const inspection=inspectSource(next),id=randomBytes(12).toString('hex'),expires=clock()+600_000;
  const digest=sha(JSON.stringify({id,missionId,parentRevisionId,pSha:p.sha256,sourceSha256:inspection.sourceSha256,changed,expires}));
  drafts.set(id,{id,digest,expires,missionId,parentRevisionId,parentSha256:p.sha256,files:next,changed,inspection,stack:p.stack});
  return {id,digest,expiresAt:new Date(expires).toISOString(),parentSha256:p.sha256,sourceSha256:inspection.sourceSha256,changed,inspection,status:'AWAITING_APPROVAL',gate:'Source-review only; no original source change, execution or deployment.'};
 }
 async function approve({id,digest,consent,confirmation}={}){
  if(consent!==true||confirmation!=='CREATE SEPARATE REVIEW REVISION')throw err('Explicit separate revision approval required.',403);
  store.check();const plan=drafts.get(id);if(!plan||plan.digest!==digest||clock()>=plan.expires)throw err('Revision plan expired, modified or reused.',409);
  const p=await parent(plan.missionId,plan.parentRevisionId);
  if(p.sha256!==plan.parentSha256)throw err('Parent revision changed since approval. HOLD.');
  if(store.records.length>=32)throw err('Revision history full. Export review packages before proceeding.');
  if(filesDigest(plan.files)!==plan.inspection.sourceSha256)throw err('Prepared source changed. HOLD.');
  drafts.delete(id);
  const record={id,missionId:plan.missionId,parentRevisionId:plan.parentRevisionId,parentSha256:plan.parentSha256,sourceSha256:plan.inspection.sourceSha256,createdAt:now(),changed:plan.changed,inspection:plan.inspection,stack:plan.stack,files:plan.files};
  store.records.unshift(record);try{store.save()}catch(e){store.records.shift();throw e}
  audit('revision.created',{id,missionId:plan.missionId,sourceSha256:record.sourceSha256});return publicRevision(record);
 }
 function list(){store.check();return store.records.map(publicRevision)}
 function get(id){return publicRevision(store.find(id))}
 function source(id){const r=store.find(id);return {files:{...r.files},sha256:r.sourceSha256,inspection:r.inspection,status:'REVIEW_ONLY'}}
 function archive(id){const r=store.find(id);const manifest={kind:'TCL_REVIEW_ONLY_SOURCE_REVISION',release:'0.96.0',missionId:r.missionId,revisionId:id,parentSha256:r.parentSha256,sourceSha256:r.sourceSha256,changed:r.changed,inspection:r.inspection,limitations:REVIEW_LIMITATIONS};
  const buffer=zipWebsite({...r.files,'TCL-REVISION-EVIDENCE.json':JSON.stringify(manifest,null,2)+'\n'});
  return {buffer,sha256:sha(buffer),filename:'TCL-Revision-'+id+'-REVIEW-ONLY.zip'};
 }
 function readiness(id){const r=store.find(id);if(!r.stack)throw err('Only fixed-profile starter revisions are eligible for isolated Docker testing.');
  const p=verifier().prepare(id);if(p.status==='READY')qaPlans.set(id,p);return p;
 }
 function startTest(id,{planId,digest,consent,confirmation}={}){
  if(consent!==true||confirmation!=='RUN OFFLINE REVISION TESTS')throw err('Independent Docker execution approval required.',403);
  store.find(id);const p=qaPlans.get(id);if(!p||p.id!==planId||p.digest!==digest)throw err('Prepared Docker plan missing or changed.',409);
  qaPlans.delete(id);return verifier().start({id:p.id,digest:p.digest,consent:true,confirmation:'RUN OFFLINE SANDBOX TESTS'});
 }
 function job(jobId){return verifier().getJob(jobId)}
 function repairBrief(jobId){const j=job(jobId);if(j.status!=='HOLD')throw err('Repair planning requires actual failed verification evidence.');
  const code=String(j.reasonCode||'CONTAINER_TEST_FAILED');
  const output=String(j.stderr||j.stdout||'').replace(/\bsk-[A-Za-z0-9_-]{12,}\b/g,'[REDACTED_KEY]').slice(-650);
  return {status:'PROPOSAL_ONLY',jobId,reasonCode:code,requirements:`Review the source and propose a MINIMAL multi-file correction as a new revision. Do not modify the original project or bypass tests. Verified local Docker failure: ${code}. ${String(j.nextAction||'').slice(0,230)}. Limited diagnostic: ${output}`.slice(0,1150),nextAction:'Review the failure, edit files as a separate revision, then run a new owner-approved Docker verification. No auto-promotion.'};
 }
 return {prepare,approve,list,get,source,archive,readiness,startTest,job,repairBrief};
}
