/** TCL v0.126.0 — Phases 121–126, bounded local AI repair sprint.
 * One real runtime HOLD -> one approved LOCAL Ollama proposal -> separate
 * revision approval -> separate Docker re-test -> source-bound comparison.
 * No automatic writes, hidden test changes, dependency installs, remote calls,
 * provider credentials or deployment. Never interpret static review as PASS.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';

const sha=b=>createHash('sha256').update(b).digest('hex');
const err=(s,statusCode=409)=>Object.assign(new Error(s),{statusCode});
const ID=/^[a-f0-9]{24}$/;const HASH=/^[a-f0-9]{64}$/;
const VALID_STATES=new Set(['RUNNING','REVIEW_READY','HOLD','STAGED','REVISION_APPROVED','IMPROVED_PROFILE_ONLY','STILL_HOLD','INTERRUPTED']);
const CLEAN=/^[A-Z][A-Z0-9_]{2,75}$/;
const MAX_RECORDS=30;
const limits=Object.freeze({attemptsPerFailure:2,approvalSeconds:300,automaticModelRetries:0,automaticDockerRetests:0,
 applicationSourceWrites:0,productionDeployment:false,cloudCalls:false,securityCertification:'NOT_CERTIFIED'});

function encryptedStore(privateDir){
 const dir=path.join(privateDir,'phase126-repair-sprints');
 if(fs.existsSync(dir)&&fs.lstatSync(dir).isSymbolicLink())throw err('Repair sprint private folder is a symlink. HOLD.');
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyPath=path.join(dir,'key.bin'),filePath=path.join(dir,'sprints.enc');
 for(const f of [keyPath,filePath])if(fs.existsSync(f)&&(!fs.lstatSync(f).isFile()||fs.lstatSync(f).isSymbolicLink()))throw err('Unsafe repair sprint storage path. HOLD.');
 if(!fs.existsSync(keyPath)){
  if(fs.existsSync(filePath))throw err('Repair sprint history key is missing; restore from backup, do not reset.');
  fs.writeFileSync(keyPath,randomBytes(32),{flag:'wx',mode:0o600});
 }
 const key=fs.readFileSync(keyPath);if(key.length!==32)throw err('Invalid repair sprint encryption key. HOLD.');
 let previous=fs.existsSync(filePath)?sha(fs.readFileSync(filePath)):null;
 let records=[];
 if(previous){try{
  const raw=fs.readFileSync(filePath);if(raw.length<29||raw.length>180_000)throw Error('Invalid encrypted length');
  const dec=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));dec.setAuthTag(raw.subarray(12,28));
  const data=JSON.parse(Buffer.concat([dec.update(raw.subarray(28)),dec.final()]).toString('utf8'));
  if(!Array.isArray(data)||data.length>MAX_RECORDS||data.some(r=>!ID.test(r.id)||!ID.test(r.runtimeId)||!ID.test(r.revisionId)||!HASH.test(r.sourceSha256)||!VALID_STATES.has(r.status)))throw Error('Invalid repair sprint history schema');
  records=data;
 }catch{throw err('Encrypted repair sprint history failed integrity verification. Restore encrypted backup; HOLD.')}}
 const check=()=>{if((fs.existsSync(filePath)?sha(fs.readFileSync(filePath)):null)!==previous)throw err('Repair sprint history changed outside current process. HOLD.');};
 const save=()=>{
  check();const payload=Buffer.from(JSON.stringify(records));if(payload.length>160_000)throw err('Repair sprint history limit reached. Export before continuing.');
  const iv=randomBytes(12),enc=createCipheriv('aes-256-gcm',key,iv);
  // GCM tag must be retrieved only AFTER c.final() has completed.
  const encrypted=Buffer.concat([enc.update(payload),enc.final()]);
  const output=Buffer.concat([iv,enc.getAuthTag(),encrypted]);
  const tmp=filePath+'.'+randomBytes(5).toString('hex')+'.tmp';fs.writeFileSync(tmp,output,{flag:'wx',mode:0o600});
  try{fs.renameSync(tmp,filePath)}catch(e){fs.rmSync(tmp,{force:true});throw e}
  previous=sha(output);
 };
 return {records,check,save};
}

export function openRepairSprints(privateDir,{studio,runtime,repair,clock=Date.now,audit=()=>{}}={}){
 if(!studio||!runtime||!repair||typeof runtime.get!=='function'||typeof repair.prepare!=='function'||typeof repair.start!=='function'||typeof studio.source!=='function')throw err('Protected source, runtime and local repair services are required.');
 const store=encryptedStore(privateDir),plans=new Map(),previewed=new Set();
 let activeId=null;
 // Local inference proposals do not survive server restarts. Preserve evidence
 // but downgrade unfinished work to INTERRUPTED, NEVER invent a recovered PASS.
 let interrupted=false;for(const r of store.records)if(['RUNNING','REVIEW_READY','STAGED'].includes(r.status)){
  r.status='INTERRUPTED';r.reasonCode='RESTART_REQUIRES_NEW_APPROVAL';r.updatedAt=new Date(clock()).toISOString();interrupted=true;
 }if(interrupted)store.save();
 const pub=r=>structuredClone(r);
 function currentRevision(revisionId,expected){
  const meta=studio.get(revisionId),source=studio.source(revisionId);
  if(!HASH.test(source.sha256)||source.sha256!==meta.sourceSha256||source.sha256!==expected)throw err('Source revision digest changed. HOLD.');
  return meta;
 }
 function failure(runtimeId){
  if(!ID.test(runtimeId||''))throw err('Valid original runtime failure ID required.',400);
  const original=runtime.get(runtimeId);
  if(original.status!=='HOLD'||!ID.test(original.revisionId)||!HASH.test(original.sourceSha256))throw err('Repair requires a genuine completed, source-bound runtime HOLD.');
  currentRevision(original.revisionId,original.sourceSha256);
  if(!CLEAN.test(String(original.result?.reasonCode||'')))throw err('Runtime diagnostic reason is not trusted. HOLD.');
  return original;
 }
 function lookup(id){store.check();if(!ID.test(id||''))throw err('Invalid repair sprint identifier.',400);
  const r=store.records.find(x=>x.id===id);if(!r)throw err('Repair sprint not found.',404);
  currentRevision(r.revisionId,r.sourceSha256);return r;
 }
 const summary=r=>{const {repairJobId,...rest}=r;return pub(rest)};
 const list=()=>{store.check();return store.records.map(summary)};
 function prepare({runtimeId,model,instruction}={}){
  store.check();const original=failure(runtimeId),count=store.records.filter(r=>r.runtimeId===runtimeId).length;
  if(count>=limits.attemptsPerFailure)throw err('Maximum two independent local proposals per failed runtime reached. Human investigation required.');
  if(typeof instruction!=='string'||instruction.trim().length<20||instruction.length>900)throw err('Provide 20–900 characters of specific repair instructions.',400);
  const reason=String(original.result.reasonCode);
  const scoped=`Investigate verified ${original.profile} runtime HOLD (${reason}). ${instruction.trim()} Keep existing tests and security checks unchanged. Propose only minimal source changes for review.`;
  if(scoped.length>1200)throw err('Repair instruction is too long. Narrow its scope.',400);
  return Promise.resolve(repair.prepare({revisionId:original.revisionId,model,instruction:scoped})).then(p=>{
   // The existing repair service independently checks local Ollama model registry,
   // secrets, source scope, and uses a SHA-256 bound, one-time consent.
   const id=randomBytes(12).toString('hex'),expires=clock()+limits.approvalSeconds*1000;
   const digest=sha(JSON.stringify({id,runtimeId,revisionId:original.revisionId,sourceSha256:original.sourceSha256,model,pDigest:p.digest,expires}));
   plans.set(id,{id,digest,expires,runtimeId,revisionId:original.revisionId,sourceSha256:original.sourceSha256,
    profile:original.profile,reasonCode:reason,model,repairId:p.id,repairDigest:p.digest});
   return {id,digest,expiresAt:new Date(expires).toISOString(),runtimeId,revisionId:original.revisionId,sourceSha256:original.sourceSha256,
    profile:original.profile,reasonCode:reason,model,attempt:count+1,scope:p.scope,limits,
    nextAction:'Review the exact scope. Approve one local Ollama proposal. Source changes, revision approval and Docker re-testing remain separate.'};
  });
 }
 function start({id,digest,consent,confirmation}={}){
  store.check();if(consent!==true||confirmation!=='RUN ONE BOUNDED LOCAL REPAIR SPRINT')throw err('Explicit owner approval required for one local repair proposal.',403);
  const p=plans.get(id);if(!p||p.digest!==digest||p.expires<=clock())throw err('Sprint plan expired, modified or consumed.');
  if(activeId)sync(activeId);
  if(activeId)throw err('A local repair sprint is already running.');
  const original=failure(p.runtimeId);if(original.sourceSha256!==p.sourceSha256)throw err('Approved source differs from plan. HOLD.');
  if(store.records.length>=MAX_RECORDS)throw err('Encrypted repair sprint evidence capacity reached.');
  if(store.records.filter(r=>r.runtimeId===p.runtimeId).length>=2)throw err('Repair attempt limit reached.');
  // Start action can only be requested after a persisted, audit-bound record.
  const rec={id:p.id,runtimeId:p.runtimeId,revisionId:p.revisionId,sourceSha256:p.sourceSha256,profile:p.profile,
   reasonCode:p.reasonCode,model:p.model,status:'RUNNING',attempt:1+store.records.filter(r=>r.runtimeId===p.runtimeId).length,
   createdAt:new Date(clock()).toISOString(),updatedAt:new Date(clock()).toISOString(),repairJobId:p.repairId,
   nextAction:'Local Ollama preparing review-only source replacements; no application source modified.'};
  store.records.unshift(rec);try{store.save()}catch(e){store.records.shift();throw e}
  plans.delete(id);activeId=id;
  try{const job=repair.start({id:p.repairId,digest:p.repairDigest,consent:true,confirmation:'RUN ONE LOCAL REPAIR PROPOSAL'});
   rec.repairJobId=job.id;store.save();audit('sprint.local_inference_approved',{id,revisionId:p.revisionId,profile:p.profile});return summary(rec);
  }catch(e){rec.status='HOLD';rec.reasonCode='LOCAL_PROPOSAL_START_HOLD';rec.nextAction='Review local model and test evidence; no source modified.';rec.updatedAt=new Date(clock()).toISOString();
   activeId=null;store.save();throw e;}
 }
 function sync(id){const rec=lookup(id);
  if(rec.status==='RUNNING'){
   let job;try{job=repair.get(rec.repairJobId)}catch{rec.status='HOLD';rec.reasonCode='LOCAL_JOB_MISSING';}
   if(job&&job.status!=='RUNNING'){
    rec.status=job.status==='REVIEW_READY'?'REVIEW_READY':'HOLD';
    rec.reasonCode=job.reasonCode||'LOCAL_PROPOSAL_HOLD';
    rec.changes=job.changes||[];
   }
   if(rec.status!=='RUNNING'){
    activeId=null;rec.updatedAt=new Date(clock()).toISOString();rec.nextAction=rec.status==='REVIEW_READY'?'Inspect complete proposed edits, then independently approve staging.':'No revisions or original files were modified.';store.save();
   }
  }
  return summary(rec);
 }
 function preview(id){const rec=lookup(id);sync(id);
  if(rec.status!=='REVIEW_READY')throw err('No reviewable local repair proposal exists.');
  const job=repair.preview(rec.repairJobId);if(job.originalSha256!==rec.sourceSha256)throw err('Local proposal no longer matches original source. HOLD.');
  previewed.add(id);return {sprint:summary(rec),proposal:job,notice:'AI source changes have not been applied. Inspect every replacement before staging.'};
 }
 async function stage({id,consent,confirmation}={}){
  const rec=lookup(id);if(consent!==true||confirmation!=='STAGE SOURCE FOR SEPARATE REVISION APPROVAL')throw err('Independent source-staging approval required.',403);
  if(rec.status!=='REVIEW_READY'||!previewed.has(id))throw err('Review the complete source proposal before preparing a revision.');
  const plan=await repair.stage({id:rec.repairJobId,consent:true,confirmation:'PREPARE REVIEW REVISION FROM LOCAL REPAIR'});
  if(plan.parentSha256!==rec.sourceSha256)throw err('Staged source parent digest differs. HOLD.');
  rec.status='STAGED';rec.expectedSourceSha256=plan.sourceSha256;rec.nextAction='Separately approve the immutable source revision in Revision Studio.';
  rec.updatedAt=new Date(clock()).toISOString();store.save();previewed.delete(id);audit('sprint.staged',{id,planId:plan.id});return {sprint:summary(rec),plan};
 }
 function bindRevision({id,revisionId}={}){
  const rec=lookup(id);if(rec.status!=='STAGED'||!ID.test(revisionId||''))throw err('An approved immutable replacement revision is required.');
  const newRev=studio.get(revisionId);
  if(newRev.parentRevisionId!==rec.revisionId||newRev.parentSha256!==rec.sourceSha256||newRev.sourceSha256!==rec.expectedSourceSha256)
   throw err('Approved revision does not match the original SHA-256 and proposed source. HOLD.');
  rec.newRevisionId=revisionId;rec.status='REVISION_APPROVED';rec.nextAction='Independently approve a NEW runtime test for this revised source, then compare evidence.';
  rec.updatedAt=new Date(clock()).toISOString();store.save();audit('sprint.approved_revision_bound',{id,newRevisionId:revisionId});return summary(rec);
 }
 function compare({id,newRuntimeId}={}){
  const rec=lookup(id);if(rec.status!=='REVISION_APPROVED'||!ID.test(newRuntimeId||''))throw err('A separately approved new source revision and completed Docker result are required.');
  if(newRuntimeId===rec.runtimeId)throw err('Cannot reuse original failed verification evidence.');
  const after=runtime.get(newRuntimeId),review=studio.get(rec.newRevisionId);
  if(after.revisionId!==review.id||after.sourceSha256!==review.sourceSha256||after.profile!==rec.profile||!['PASS','HOLD'].includes(after.status))
   throw err('Follow-up Docker evidence is unfinished, from a different profile or source, or not authentic. HOLD.');
  // PASS is scoped to one fixed runtime profile, NEVER a release/security PASS.
  rec.followupRuntimeId=newRuntimeId;rec.followupStatus=after.status;
  rec.status=after.status==='PASS'?'IMPROVED_PROFILE_ONLY':'STILL_HOLD';
  rec.nextAction=after.status==='PASS'?'One fixed runtime test passed. Security, E2E, deployment and compliance NOT_CERTIFIED.':'Corrective review remains necessary; fixed runtime profile still HOLD.';
  rec.updatedAt=new Date(clock()).toISOString();store.save();audit('sprint.verified_comparison',{id,followupRuntimeId:newRuntimeId,status:rec.status});return summary(rec);
 }
 function evidence(id){const rec=lookup(id),report={kind:'TCL_LOCAL_SOURCE_BOUND_REPAIR_SPRINT',schema:1,release:'0.126.0',sprint:summary(rec),
  guarantees:{originalProjectUnchanged:true,sourceBound:true,localOnlyProposal:true,manualRevisionApproval:true,manualRuntimeReTest:true,
   completeApplication:'NOT_CERTIFIED',production:'NOT_CERTIFIED',security:'NOT_CERTIFIED'}};
  const body=Buffer.from(JSON.stringify(report,null,2)+'\n');return {buffer:body,sha256:sha(body),filename:`TCL-Repair-Sprint-${id}.json`};
 }
 return {prepare,start,sync,preview,stage,bindRevision,compare,list,evidence,limits};
}
