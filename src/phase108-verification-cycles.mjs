/** TCL v0.108.0 — phases 103–108, protected verification-cycle history.
 * Connects existing immutable revisions, independent offline Docker test gates
 * and local Ollama repair planning. NO automatic model calls, code execution,
 * source promotion, host writes, dependency downloads, browser automation or deployment.
 * Only minimal bounded status/evidence metadata is retained, encrypted at rest.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash,createCipheriv,createDecipheriv} from 'node:crypto';
const sha=x=>createHash('sha256').update(x).digest('hex');
const deny=(msg,statusCode=409)=>Object.assign(new Error(msg),{statusCode});
const ID=/^[a-f0-9]{24}$/,HASH=/^[a-f0-9]{64}$/;
const MAX_CYCLES=30;
const LIMITATIONS=Object.freeze([
 'Review-only: not a release or security certification',
 'Offline Docker profile does not run full-stack HTTP or Playwright browser acceptance',
 'Independent owner approval required for every container execution',
 'Local Ollama proposal requires separate explicit approval; no automatic source application',
 'No original repository writes, dependency downloads or cloud deployment'
]);
const cleanText=(s,n=160)=>String(s??'').replace(/\bsk-[A-Za-z0-9_-]{12,}\b/g,'[REDACTED]')
 .replace(/(?:token|password|authorization|api[_ -]?key)\s*[:=]\s*[^\s,;]+/gi,'credential=[REDACTED]')
 .replace(/[\r\n\0]/g,' ').slice(0,n);
const clone=x=>structuredClone(x);
function encryptedStore(root){
 const dir=path.join(root,'phase108-cycles');
 if(fs.existsSync(dir)&&fs.lstatSync(dir).isSymbolicLink())throw deny('Symlinked verification-cycle storage denied.');
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyFile=path.join(dir,'key.bin'),bodyFile=path.join(dir,'cycles.enc');
 for(const f of [keyFile,bodyFile])if(fs.existsSync(f)&&(!fs.lstatSync(f).isFile()||fs.lstatSync(f).isSymbolicLink()))throw deny('Unsafe verification-cycle storage file.');
 if(!fs.existsSync(keyFile)){
  if(fs.existsSync(bodyFile))throw deny('Missing verification-cycle encryption key. Restore it; no reset permitted.');
  fs.writeFileSync(keyFile,randomBytes(32),{flag:'wx',mode:0o600});
 }
 const key=fs.readFileSync(keyFile);if(key.length!==32)throw deny('Invalid verification-cycle encryption key.');
 let initialHash=fs.existsSync(bodyFile)?sha(fs.readFileSync(bodyFile)):null;
 let records=[];
 if(initialHash)try{
  const raw=fs.readFileSync(bodyFile);if(raw.length<29||raw.length>400_000)throw Error('Invalid encrypted length.');
  const d=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));d.setAuthTag(raw.subarray(12,28));
  records=JSON.parse(Buffer.concat([d.update(raw.subarray(28)),d.final()]).toString('utf8'));
  if(!Array.isArray(records)||records.length>MAX_CYCLES||records.some(x=>!ID.test(x.id)||!ID.test(x.revisionId)||!HASH.test(x.sourceSha256)||!Array.isArray(x.events)))throw Error('Invalid cycle schema.');
 }catch{throw deny('Encrypted verification-cycle history failed integrity validation. HOLD; no reset.');}
 const check=()=>{
  if((fs.existsSync(bodyFile)?sha(fs.readFileSync(bodyFile)):null)!==initialHash)throw deny('Verification-cycle history changed outside this process. HOLD.');
 };
 const save=()=>{
  check();const payload=Buffer.from(JSON.stringify(records));if(payload.length>300_000)throw deny('Verification-cycle evidence capacity exceeded; export or archive history.');
  const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv),buf=Buffer.concat([cipher.update(payload),cipher.final()]);
  const raw=Buffer.concat([iv,cipher.getAuthTag(),buf]),temp=bodyFile+'.'+randomBytes(5).toString('hex')+'.tmp';
  fs.writeFileSync(temp,raw,{flag:'wx',mode:0o600});
  try{fs.renameSync(temp,bodyFile)}catch(e){fs.rmSync(temp,{force:true});throw e}
  initialHash=sha(raw);
 };
 const find=id=>{check();if(!ID.test(id||''))throw deny('Invalid verification cycle identifier.',400);
  const entry=records.find(x=>x.id===id);if(!entry)throw deny('Verification cycle not found.',404);return entry;};
 return {records,save,check,find};
}
export function openVerificationCycles(privateDir,{studio,repair,audit=()=>{},clock=Date.now}={}){
 if(!studio||typeof studio.get!=='function'||typeof studio.source!=='function'||typeof studio.readiness!=='function'||typeof studio.startTest!=='function'||typeof studio.job!=='function')throw deny('Immutable revision and Docker verifier dependency missing.');
 if(!repair||typeof repair.prepare!=='function')throw deny('Local repair-plan service missing.');
 const store=encryptedStore(privateDir),plans=new Map();
 const timestamp=()=>new Date(clock()).toISOString();
 const append=(r,kind,detail='')=>{r.events.push({at:timestamp(),kind,detail:cleanText(detail)});if(r.events.length>16)r.events=r.events.slice(-16)};
 const publicRecord=r=>({id:r.id,revisionId:r.revisionId,missionId:r.missionId,parentCycleId:r.parentCycleId||null,sourceSha256:r.sourceSha256,createdAt:r.createdAt,updatedAt:r.updatedAt,status:r.status,
  comparison:r.parentCycleId?(()=>{const prior=store.records.find(x=>x.id===r.parentCycleId);return prior?{previousSourceSha256:prior.sourceSha256,previousTestStatus:prior.test?.status||'NOT_TESTED',currentSourceSha256:r.sourceSha256,sourceChanged:prior.sourceSha256!==r.sourceSha256}:null})():null,
  testJobId:r.testJobId||null,test:{status:r.test?.status||'NOT_TESTED',reasonCode:r.test?.reasonCode||null,profile:r.test?.profile||null,scope:r.test?.scope||null,finishedAt:r.test?.finishedAt||null},
  browserAcceptance:'NOT_TESTED',productionReadiness:'NOT_CERTIFIED',events:clone(r.events),limitations:[...LIMITATIONS]});
 const bound=(r)=>{
  const v=studio.get(r.revisionId),s=studio.source(r.revisionId);
  if(v.sourceSha256!==r.sourceSha256||s.sha256!==r.sourceSha256||!HASH.test(s.sha256))throw deny('Immutable source mismatch. Verification cycle HOLD.');
  return v;
 };
 const sync=r=>{
  if(!r.testJobId)return;
  try{
   const j=studio.job(r.testJobId);
   if(j.candidateId!==r.revisionId||j.sourceSha256!==r.sourceSha256)throw deny('Docker verification evidence does not match revision.',409);
   // Docker has a 70-second bounded execution window; after three minutes,
   // an orphaned persisted RUNNING result must never appear live indefinitely.
   const stale=j.status==='RUNNING'&&r.test?.startedAt&&clock()-Date.parse(r.test.startedAt)>180_000;
   const status=stale?'INTERRUPTED':j.status==='PASS'?'PASS':j.status==='HOLD'?'HOLD':j.status==='RUNNING'?'RUNNING':'HOLD';
   if(r.test?.status!==status||r.test?.reasonCode!==j.reasonCode){
    r.test={status,reasonCode:stale?'INTERRUPTED_ORPHANED_DOCKER_JOB':cleanText(j.reasonCode,70),profile:cleanText(j.profile,90),scope:cleanText(j.scope,240),finishedAt:j.finishedAt||null,startedAt:r.test?.startedAt||j.startedAt||null};
    r.status=status==='PASS'?'OFFLINE_TEST_PASS':status==='HOLD'?'OFFLINE_TEST_HOLD':status==='INTERRUPTED'?'INTERRUPTED':'TEST_RUNNING';
    r.updatedAt=timestamp();append(r,'DOCKER_'+status,r.test.reasonCode);store.save();audit('cycle.test_status',{cycleId:r.id,status,jobId:r.testJobId});
   }
  }catch(e){
   if(/does not match|integrity|changed externally/i.test(String(e.message)))throw e;
   // Engine evidence is not available (for example an interrupted execution
   // after restart). Never convert absence into passing tests.
   if(r.status==='TEST_RUNNING'){
    r.status='INTERRUPTED';r.test={...r.test,status:'INTERRUPTED',reasonCode:'TEST_EVIDENCE_UNAVAILABLE'};
    r.updatedAt=timestamp();append(r,'TEST_INTERRUPTED','Independent test evidence unavailable');store.save();
   }else throw e;
  }
 };
 function create({revisionId,parentCycleId=null}={}){
  store.check();if(!ID.test(revisionId||''))throw deny('Choose an approved immutable source revision.',400);
  const rev=studio.get(revisionId),source=studio.source(revisionId);
  if(source.sha256!==rev.sourceSha256||!HASH.test(source.sha256))throw deny('Source-integrity mismatch; cannot begin verification.');
  let parent=null;
  if(parentCycleId!==null){parent=store.find(parentCycleId);const prior=bound(parent);
   if(rev.parentRevisionId!==parent.revisionId||rev.missionId!==parent.missionId||rev.sourceSha256===parent.sourceSha256)throw deny('Follow-up must be a new child revision in the same mission with changed source.');
   if(!['OFFLINE_TEST_HOLD','OFFLINE_TEST_PASS','INTERRUPTED'].includes(parent.status))throw deny('Previous cycle has no completed or interrupted verification evidence.');
  }
  if(store.records.length>=MAX_CYCLES)throw deny('Encrypted cycle-history capacity reached. Export history and preserve a backup.');
  const id=randomBytes(12).toString('hex'),r={id,revisionId,missionId:rev.missionId,parentCycleId,sourceSha256:source.sha256,createdAt:timestamp(),updatedAt:timestamp(),status:'NOT_TESTED',testJobId:null,test:{status:'NOT_TESTED'},events:[]};
  append(r,'REVISION_BOUND','Immutable source SHA-256 verified');store.records.unshift(r);try{store.save()}catch(e){store.records.shift();throw e}
  audit('cycle.created',{cycleId:id,revisionId,sourceSha256:source.sha256});return publicRecord(r);
 }
 function get(id){const r=store.find(id);bound(r);sync(r);return publicRecord(r)}
 function list(){store.check();return store.records.map(x=>{bound(x);sync(x);return publicRecord(x)});}
 function prepareTest(id){const r=store.find(id);bound(r);if(r.testJobId)throw deny('Cycle already has a Docker test; start a new cycle for re-verification.');
  const p=studio.readiness(r.revisionId);
  if(p.status!=='READY'){
   // HOLD is not a failed source test. Do not manufacture failure evidence.
   r.status='READINESS_HOLD';r.updatedAt=timestamp();append(r,'DOCKER_READINESS_HOLD',p.reasonCode||p.reason||'Readiness incomplete');store.save();
   return {status:'HOLD',reasonCode:p.reasonCode||'DOCKER_NOT_READY',reason:cleanText(p.reason,300),profile:p.profile,scope:p.scope};
  }
  const exp=clock()+240_000,digest=sha(JSON.stringify({cycleId:id,planId:p.id,planDigest:p.digest,sourceSha256:r.sourceSha256,expires:exp}));
  plans.set(id,{planId:p.id,planDigest:p.digest,digest,expires:exp});
  r.status='AWAITING_TEST_APPROVAL';r.updatedAt=timestamp();append(r,'DOCKER_TEST_PLANNED',p.profile||'Fixed local profile');store.save();
  return {status:'READY',cycleId:id,digest,expiresAt:new Date(exp).toISOString(),profile:p.profile,scope:p.scope,image:p.image,sourceSha256:r.sourceSha256,notice:'Independent approval required. The fixed-profile local Docker verifier is the only code execution path.'};
 }
 function startTest(id,{digest,consent,confirmation}={}){
  if(consent!==true||confirmation!=='RUN ONE OFFLINE VERIFICATION')throw deny('Independent owner approval required for offline Docker execution.',403);
  const r=store.find(id);bound(r);if(r.testJobId)throw deny('This verification cycle has already run.');
  const p=plans.get(id);if(!p||p.digest!==digest||clock()>p.expires)throw deny('Docker readiness plan missing, expired or changed. Prepare again.');
  plans.delete(id);
  const job=studio.startTest(r.revisionId,{planId:p.planId,digest:p.planDigest,consent:true,confirmation:'RUN OFFLINE REVISION TESTS'});
  if(!ID.test(job.id||'')||job.candidateId!==r.revisionId||job.sourceSha256!==r.sourceSha256)throw deny('Docker verifier returned unrelated evidence; HOLD.');
  r.testJobId=job.id;r.status='TEST_RUNNING';r.test={status:'RUNNING',reasonCode:'STARTED',profile:cleanText(job.profile,90),scope:cleanText(job.scope,240),finishedAt:null,startedAt:job.startedAt||timestamp()};r.updatedAt=timestamp();append(r,'DOCKER_RUN_APPROVED',job.id);store.save();
  audit('cycle.docker_started',{cycleId:id,jobId:job.id,revisionId:r.revisionId});return publicRecord(r);
 }
 async function prepareRepair(id,{model,instruction}={}){
  const r=store.find(id);bound(r);sync(r);
  if(r.status!=='OFFLINE_TEST_HOLD'||r.test?.status!=='HOLD'||!r.testJobId)throw deny('A genuine failed Docker test for this immutable revision is required.');
  if(typeof instruction!=='string'||instruction.trim().length<20||instruction.length>1200)throw deny('Provide a bounded corrective instruction (20–1200 characters).',400);
  const plan=await repair.prepare({revisionId:r.revisionId,jobId:r.testJobId,model,instruction});
  if(plan.revisionId!==r.revisionId||plan.originalSha256!==r.sourceSha256||!plan.diagnostic)throw deny('Repair proposal is not bound to verified failing evidence.');
  append(r,'LOCAL_REPAIR_PLAN_READY','Local-only model approval still required');r.updatedAt=timestamp();store.save();
  return plan;
 }
 function evidence(id){const r=store.find(id);bound(r);sync(r);
  const report={kind:'TCL_LOCAL_VERIFICATION_CYCLE_EVIDENCE',schema:1,release:'0.108.0',generatedAt:timestamp(),cycle:publicRecord(r)};
  const json=JSON.stringify(report,null,2)+'\n';return {report,buffer:Buffer.from(json),sha256:sha(json),filename:'TCL-Verification-Cycle-'+r.id+'.json'};
 }
 return {create,get,list,prepareTest,startTest,prepareRepair,evidence};
}
