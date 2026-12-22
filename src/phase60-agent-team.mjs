/** TCL Phases 58–60: bounded multi-agent coordinator for isolated local candidates.
 * Agents are named, independent workflow roles with real, explicit tool handoffs;
 * this is NOT autonomous arbitrary coding/shell/deployment or multi-user identity.
 * Only existing vetted website and synthetic Full-Stack Lab generators may write.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash,createCipheriv,createDecipheriv} from 'node:crypto';

const sha=x=>createHash('sha256').update(x).digest('hex');
const iso=()=>new Date().toISOString();
const idRegex=/^[a-f0-9]{24}$/;
const roles=Object.freeze([
 {id:'supervisor',name:'Supervisor',task:'Scope, sequence and approval-gate the mission',uses:'Local policy engine'},
 {id:'architect',name:'Solution Architect',task:'Define a bounded design from the submitted requirements',uses:'Validated templates and optionally local Ollama'},
 {id:'builder',name:'Implementation Agent',task:'Generate an independent local application candidate',uses:'Existing Website Factory or Full-Stack Lab'},
 {id:'qa',name:'QA Engineer',task:'Execute available deterministic tests and verify generated contracts',uses:'Existing local QA validators'},
 {id:'security',name:'Security Reviewer',task:'Check integrity and explicitly record unverified production gates',uses:'Static safety checks and SHA-256'},
 {id:'release',name:'Release Coordinator',task:'Prepare an offline evidence packet; never deploy',uses:'Review-only JSON export'}
]);
export function agentCatalog(){return roles.map(x=>({...x}));}
function error(message,code='INVALID_INPUT'){const e=Error(message);e.code=code;return e;}
function clean(text,max){if(typeof text!=='string')throw error('A plain-text requirement is required.');return text.replace(/[\u0000-\u001f\u007f]/g,' ').replace(/\s+/g,' ').trim().slice(0,max);}
const modes=new Set(['website','fullstack']);
const sectors=new Set(['technology','healthcare','professional','education','community','hospitality']);
export function validateMissionInput(input){
 if(!input||typeof input!=='object'||Array.isArray(input))throw error('Mission request must be a JSON object.');
 const title=clean(input.title,80),objective=clean(input.objective,2200);
 if(title.length<3||objective.length<28)throw error('Title must be at least three characters; requirements must have 28 meaningful characters.');
 if(!modes.has(input.kind))throw error('Only offline website or synthetic full-stack missions are supported.');
 const mode=input.mode==='local-ai'?'local-ai':input.mode==='offline'?'offline':null;
 if(!mode)throw error('Choose explicit offline template or installed local AI mode.');
 const model=mode==='offline'?'':clean(input.model||'',120);
 if(mode==='local-ai'&&(!/^[A-Za-z0-9_.:/-]{2,120}$/.test(model)||/:cloud$/i.test(model)))throw error('Select a registered, installed local Ollama model, not a cloud model.');
 if(input.model && mode==='offline')throw error('Offline mode must not include a model.');
 if(input.sector && !sectors.has(input.sector))throw error('Unsupported website category.');
 return {title,objective,kind:input.kind,mode,model,sector:input.sector||'professional'};
}
export function missionPlan(data){
 const spec=validateMissionInput(data);
 const sequence=roles.map((r,i)=>({role:r.id,name:r.name,order:i+1,status:'NOT_STARTED',detail:r.task}));
 const gates=['OWNER_APPROVAL_BEFORE_BUILD','LOCAL_ONLY','NO_ORIGINAL_PROJECT_OVERWRITE','NO_CLOUD_API_OR_DEPLOYMENT','NO_UNBOUNDED_CODE_EXECUTION','INDEPENDENT_RELEASE_ACCEPTANCE'];
 const plan={schema:'TCL_AGENT_PLAN_V1',...spec,sequence,gates,limitations:['No autonomous arbitrary source edits, npm installs, git pushes, database migrations or remote deployments','Local login is not enterprise SSO, MFA or multi-user RBAC','Healthcare or personal data must never be entered; generated apps are synthetic/prototype only'],createdAt:iso()};
 return {...plan,digest:sha(JSON.stringify(plan))};
}
function atomic(f,data){const tmp=f+'.'+randomBytes(5).toString('hex')+'.tmp';fs.writeFileSync(tmp,data,{mode:0o600,flag:'wx'});try{fs.renameSync(tmp,f)}catch(e){fs.rmSync(tmp,{force:true});throw e;}}
export function openAgentTeam(privateRoot){
 const directory=path.join(privateRoot,'agent-team');fs.mkdirSync(directory,{recursive:true,mode:0o700});
 const keyFile=path.join(directory,'key.bin'),dbFile=path.join(directory,'missions.enc');
 if(!fs.existsSync(keyFile)){
  if(fs.existsSync(dbFile))throw error('Agent encryption key missing; refusing silent mission reset.','HOLD');
  fs.writeFileSync(keyFile,randomBytes(32),{mode:0o600,flag:'wx'});
 }
 if(fs.lstatSync(keyFile).isSymbolicLink()||(fs.existsSync(dbFile)&&fs.lstatSync(dbFile).isSymbolicLink()))throw error('Symlinked encrypted agent store is not allowed.','HOLD');
 const key=fs.readFileSync(keyFile);if(key.length!==32)throw error('Agent AES-256-GCM key corrupt.','HOLD');
 let expectedCipherDigest=fs.existsSync(dbFile)?sha(fs.readFileSync(dbFile)):null;
 const verifyCipher=()=>{const found=fs.existsSync(dbFile);
  if((expectedCipherDigest===null&&found)||(expectedCipherDigest!==null&&!found))throw error('Agent state changed outside the workbench. Integrity HOLD.','HOLD');
  if(found&&sha(fs.readFileSync(dbFile))!==expectedCipherDigest)throw error('Agent state modified outside the workbench. Integrity HOLD.','HOLD');
 };
 const load=()=>{
  verifyCipher();
  if(!fs.existsSync(dbFile))return [];
  const enc=fs.readFileSync(dbFile);if(enc.length<29||enc.length>2_500_000)throw error('Agent encrypted store invalid or oversized.','HOLD');
  try{
   const decipher=createDecipheriv('aes-256-gcm',key,enc.subarray(0,12));decipher.setAuthTag(enc.subarray(12,28));
   const entries=JSON.parse(Buffer.concat([decipher.update(enc.subarray(28)),decipher.final()]).toString('utf8'));
   if(!Array.isArray(entries)||entries.length>24)throw Error('Invalid mission list');
   return entries;
  }catch{throw error('Agent mission store integrity HOLD: decryption failed. No data discarded.','HOLD')}
 };
 const save=entries=>{
  verifyCipher();
  const data=Buffer.from(JSON.stringify(entries));if(data.length>1_800_000)throw error('Mission history limit reached; no changes saved.','HOLD');
  const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv),ct=Buffer.concat([cipher.update(data),cipher.final()]);
  const bytes=Buffer.concat([iv,cipher.getAuthTag(),ct]);atomic(dbFile,bytes);expectedCipherDigest=sha(bytes);
 };
 // A restart never invents a pass; interrupted work becomes a HOLD requiring review.
 const entries=load();let corrected=false;
 for(const item of entries){if(item.status==='RUNNING'){
   item.status='INTERRUPTED';item.updatedAt=iso();item.note='Workbench restarted during the mission. Inspect generated candidates before preparing another mission.';
   for(const step of item.steps)if(step.status==='RUNNING')step.status='INTERRUPTED';corrected=true;
 }}
 if(corrected)save(entries);
 const summary=m=>({id:m.id,kind:m.kind,title:m.title,mode:m.mode,model:m.model,sector:m.sector,status:m.status,updatedAt:m.updatedAt,planDigest:m.planDigest,output:m.output||null,proof:m.proof||null,note:m.note||''});
 function find(id){verifyCipher();if(!idRegex.test(id||''))throw error('Invalid mission identifier.');const m=entries.find(x=>x.id===id);if(!m)throw error('Mission does not exist.');return m;}
 function persist(m){m.updatedAt=iso();save(entries);return get(m.id);}
 function list(){verifyCipher();return entries.map(summary);}
 function get(id){const m=find(id);return {...summary(m),objective:m.objective,steps:m.steps.map(x=>({...x})),gates:[...m.gates],limitations:[...m.limitations],createdAt:m.createdAt,finishedAt:m.finishedAt||null};}
 function create(data){
  if(entries.length>=24)throw error('Mission history capacity reached. Export and archive before creating another mission.','HOLD');
  const plan=missionPlan(data),id=randomBytes(12).toString('hex');
  const m={id,title:plan.title,objective:plan.objective,kind:plan.kind,mode:plan.mode,model:plan.model,sector:plan.sector,createdAt:iso(),updatedAt:iso(),status:'AWAITING_APPROVAL',steps:plan.sequence,gates:plan.gates,limitations:plan.limitations,planDigest:plan.digest,note:'Review the typed approval. No generated source exists yet.',output:null,proof:null};
  entries.unshift(m);save(entries);return get(id);
 }
 function begin(id,digest){const m=find(id);
  if(m.status!=='AWAITING_APPROVAL')throw error('This mission is already used or held; create a fresh mission for a new attempt.','HOLD');
  if(typeof digest!=='string'||!(/^[a-f0-9]{64}$/).test(digest)||digest!==m.planDigest)throw error('Mission plan digest mismatch. No build started.','HOLD');
  m.status='RUNNING';m.note='Supervisor confirmed an approved, bounded local build.';
  m.steps[0].status='PASS';m.steps[0].detail='Bounded mission and digest matched owner approval.';
  return persist(m);
 }
 function advance(id,role,detail){const m=find(id);if(m.status!=='RUNNING')throw error('Mission no longer executing.','HOLD');
  const index=m.steps.findIndex(x=>x.role===role);
  if(index<1)throw error('Unknown agent workflow step.');
  if(m.steps.slice(1,index).some(x=>x.status!=='PASS'))throw error('An earlier agent has not passed.','HOLD');
  m.steps[index].status='PASS';m.steps[index].detail=clean(String(detail||'Completed'),200);
  m.note=m.steps[index].name+' complete';return persist(m);
 }
 function recordCandidate(id,output){const m=find(id);
  if(m.status!=='RUNNING'||m.steps[2].status!=='PASS')throw error('Cannot record unverified candidate.','HOLD');
  if(!output||!idRegex.test(output.id)||!['WEBSITE_FACTORY','FULLSTACK_LAB'].includes(output.source)||!Number.isInteger(output.version))throw error('Unrecognised local candidate.','HOLD');
  m.output={source:output.source,id:output.id,version:output.version,reviewOnly:true};return persist(m);
 }
 function complete(id,evidence){const m=find(id);
  if(m.status!=='RUNNING'||m.steps.some(x=>x.status!=='PASS')||!m.output)throw error('Agent gates incomplete: offline evidence not authorised.','HOLD');
  if(evidence?.qa!=='PASS')throw error('QA HOLD: agent cannot claim a verified candidate.','HOLD');
  const proof={scope:'LOCAL_REVIEW_ONLY',qa:evidence.qa,qaScope:clean(evidence.qaScope||'BOUNDED_LOCAL_QA',130),securityReview:evidence.securityReview||'LIMITED_STATIC_CHECKS',pending:['Independent Windows/browser acceptance','Dependency vulnerability and licence review','Identity/MFA/RBAC and production data protection','Explicit provider credentials and staging approval','Independent production security review'],automaticDeployment:false,originalRepositoryChanged:false,at:iso()};
  m.proof={...proof,sha256:sha(JSON.stringify({missionId:m.id,planDigest:m.planDigest,output:m.output,proof}))};
  m.status='COMPLETE_REVIEW_ONLY';m.finishedAt=iso();m.note='Local candidate generated and passed limited automated checks. Manual release gates remain HOLD.';
  return persist(m);
 }
 function hold(id,reason){const m=find(id);if(m.status!=='RUNNING')return get(id);
  m.status='HOLD';m.note=clean(String(reason||'Unspecified failure'),240);
  const running=m.steps.find(x=>x.status==='RUNNING')||m.steps.find(x=>x.status==='NOT_STARTED');if(running){running.status='HOLD';running.detail=m.note;}
  return persist(m);
 }
 function running(id,role){const m=find(id);if(m.status!=='RUNNING')throw error('Mission is not running.','HOLD');const step=m.steps.find(x=>x.role===role);if(!step)throw error('Invalid agent step.');step.status='RUNNING';m.note=step.name+' working';return persist(m)}
 function exportPacket(id){const m=find(id);if(m.status!=='COMPLETE_REVIEW_ONLY'||!m.proof)throw error('Only completed verified local missions may export review evidence.','HOLD');
  const packet={schema:'TCL_OFFLINE_AGENT_REVIEW_V1',mission:get(id),notice:'This is offline review evidence, not publisher signature, clinical certification or deployment approval.'};
  return {packet,sha256:sha(JSON.stringify(packet))};
 }
 return {list,get,create,begin,advance,recordCandidate,complete,hold,running,exportPacket};
}
