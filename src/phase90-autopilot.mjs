/** TCL v0.90.0 - single-screen local engineering autopilot.
 * No shell execution, arbitrary repository writes, package downloads, remote
 * inference or cloud deployment. Delegates to existing private coding/polyglot
 * stores and the separately approved Docker verifier.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash,createCipheriv,createDecipheriv} from 'node:crypto';
import {generateLocalCode} from './phase63-coding-agent.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const ID=/^[0-9a-f]{24}$/;
const err=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const now=()=>new Date().toISOString();
export const UNVERIFIED=Object.freeze(['Full application compilation','Real API and database integration tests','Dependency and vulnerability review','Browser and accessibility acceptance','Authentication and authorisation review','Deployment approval']);
const MODES=new Set(['auto','ai','starter']);
const STACKS=new Set(['python-fastapi','python-cli','go-http','rust-cli','node-typescript']);
export function chooseLocalRoute(instruction,mode='auto'){
 if(!MODES.has(mode))throw err('Unsupported development workflow.',400);
 if(mode!=='auto')return mode;
 // A deliberately conservative router: explicit language + starter/CLI/API
 // wording only. Bespoke application requirements default to the coding agent.
 const text=String(instruction).toLowerCase();
 return /\b(scaffold|starter|skeleton|boilerplate)\b/.test(text)&&/\b(python|fastapi|go|rust|node)\b/.test(text)?'starter':'ai';
}
export function recommendStack(instruction){
 const text=String(instruction).toLowerCase();
 if(/\b(rust|cargo)\b/.test(text))return 'rust-cli';
 if(/\b(golang|go language|go http)\b/.test(text))return 'go-http';
 if(/\b(python|fastapi|sqlite)\b/.test(text))return /\b(cli|command.line|automation script)\b/.test(text)?'python-cli':'python-fastapi';
 return 'node-typescript';
}
function validate(input,models){
 if(!input||typeof input!=='object'||Array.isArray(input))throw err('Invalid engineering request.',400);
 const {title,instruction}=input;
 if(typeof title!=='string'||title.trim().length<3||title.length>70||/[\u0000-\u001f]/.test(title))throw err('Project title must be 3–70 characters.',400);
 if(typeof instruction!=='string'||instruction.trim().length<20||instruction.length>2800||/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(instruction))throw err('Enter a development instruction of 20–2800 characters.',400);
 const mode=chooseLocalRoute(instruction,input.mode||'auto');let model=null,stack=null;
 if(mode==='ai'){
  if(typeof input.model!=='string'||!Array.isArray(models)||!models.includes(input.model)||/:cloud$/i.test(input.model))throw err('Choose an installed local Ollama model. No remote fallback.',409);
  model=input.model;
 }else{
  stack=input.stack||recommendStack(instruction);
  if(!STACKS.has(stack))throw err('Unsupported offline language starter.',400);
 }
 let baseProjectId=null;
 if(input.baseProjectId!==undefined&&input.baseProjectId!==null&&input.baseProjectId!==''){
  if(mode!=='ai'||!ID.test(input.baseProjectId))throw err('Only an existing coding-agent project can be refined.',400);
  baseProjectId=input.baseProjectId;
 }
 return {title:title.trim(),instruction:instruction.trim(),mode,model,stack,baseProjectId};
}
function safeDir(dir){
 if(fs.existsSync(dir)&&fs.lstatSync(dir).isSymbolicLink())throw err('Symlinked mission directory denied.');
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
}
function writeAtomic(file,data){
 const temporary=file+'.'+randomBytes(5).toString('hex')+'.tmp';
 fs.writeFileSync(temporary,data,{flag:'wx',mode:0o600});
 try{fs.renameSync(temporary,file)}catch(e){fs.rmSync(temporary,{force:true});throw e;}
}
function createEncryptedStore(privateDir){
 const dir=path.join(privateDir,'phase90-autopilot');safeDir(dir);
 const keyFile=path.join(dir,'private.key'),dataFile=path.join(dir,'missions.enc');
 if(!fs.existsSync(keyFile)){
  if(fs.existsSync(dataFile))throw err('Mission encryption key missing. Existing evidence will not be reset.');
  fs.writeFileSync(keyFile,randomBytes(32),{flag:'wx',mode:0o600});
 }
 if(fs.lstatSync(keyFile).isSymbolicLink()||(fs.existsSync(dataFile)&&fs.lstatSync(dataFile).isSymbolicLink()))throw err('Symlinked mission encryption data refused.');
 const key=fs.readFileSync(keyFile);if(key.length!==32)throw err('Invalid mission key.');
 let lastDigest=fs.existsSync(dataFile)?sha(fs.readFileSync(dataFile)):null;
 const verify=()=>{if((fs.existsSync(dataFile)?sha(fs.readFileSync(dataFile)):null)!==lastDigest)throw err('Encrypted mission record changed externally. HOLD; no overwrite.');};
 let records=[];
 if(fs.existsSync(dataFile)){
  const data=fs.readFileSync(dataFile);
  try{
   if(data.length<29||data.length>2_000_000)throw Error();
   const d=createDecipheriv('aes-256-gcm',key,data.subarray(0,12));d.setAuthTag(data.subarray(12,28));
   records=JSON.parse(Buffer.concat([d.update(data.subarray(28)),d.final()]).toString('utf8'));
   if(!Array.isArray(records)||records.length>75)throw Error();
   for(const m of records){if(!ID.test(m.id)||!Array.isArray(m.timeline)||m.timeline.length>20)throw Error();}
  }catch{throw err('Encrypted mission decryption failed. No data was erased.');}
 }
 const save=()=>{verify();const clear=Buffer.from(JSON.stringify(records));if(clear.length>1_300_000)throw err('Mission history full. Export evidence before creating new missions.');
  const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);const out=Buffer.concat([c.update(clear),c.final()]);
  const encoded=Buffer.concat([iv,c.getAuthTag(),out]);writeAtomic(dataFile,encoded);lastDigest=sha(encoded);};
 const get=id=>{verify();if(!ID.test(id||''))throw err('Invalid mission identifier.',400);const value=records.find(m=>m.id===id);if(!value)throw err('Mission not found.',404);return value;};
 return {records,save,get,verify};
}
function publicMission(m){const {instruction,...rest}=m;return structuredClone({...rest,requirementsDigest:sha(instruction),unverified:[...UNVERIFIED]});}

export function openLocalAutopilot(privateDir,{codingStore,polyglotBuilder,localModels,sandboxVerifier,audit=()=>{},generate=generateLocalCode,clock=Date.now}={}){
 if(typeof codingStore!=='function'||typeof polyglotBuilder!=='function'||typeof localModels!=='function')throw err('Autopilot dependencies missing.');
 const store=createEncryptedStore(privateDir),plans=new Map(),qaPlans=new Map();let running=false;
 for(const mission of store.records)if(mission.status==='RUNNING'){mission.status='INTERRUPTED';mission.nextAction='Review the previous result. Prepare a new mission; interrupted tasks do not silently resume.';mission.timeline.push({step:'Interrupted after restart',state:'HOLD',at:now()});store.save();}
 async function prepare(input){
  const models=(await localModels().catch(()=>[])).filter(m=>typeof m==='string'&&!/:cloud$/i.test(m));
  const spec=validate(input,models);
  if(spec.baseProjectId)(await codingStore()).get(spec.baseProjectId);
  if(spec.mode==='starter'&&!(await polyglotBuilder()).stacks().some(x=>x.id===spec.stack))throw err('Requested starter profile unavailable.');
  const id=randomBytes(12).toString('hex'),expiresAt=clock()+600_000;
  const digest=sha(JSON.stringify({id,spec,expiresAt,kind:'TCL90_LOCAL_PLAN'}));
  plans.set(id,{spec,id,expiresAt,digest});
  return {id,digest,expiresAt:new Date(expiresAt).toISOString(),route:spec.mode,model:spec.model,stack:spec.stack,requirementsDigest:sha(spec.instruction),actions:['Generate separate candidate','Validate supported source','Display source and safe preview','Prepare offline test readiness where supported'],gates:['Owner approves this exact plan once','Container execution needs separate approval','No cloud requests, source overwrite or deployment']};
 }
 function append(m,step,state='PASS',detail=''){m.timeline.push({step,state,at:now(),detail:String(detail).slice(0,220)});store.save();}
 async function run(m){
  try{
   append(m,'Local generation initiated','RUNNING');
   let output;
   if(m.route==='ai'){
    const coding=await codingStore(),models=(await localModels().catch(()=>[])).filter(s=>!/:cloud$/i.test(s));
    if(!models.includes(m.model))throw err('Selected Ollama model no longer registered. No fallback.');
    const project=coding.prepare({title:m.title,instruction:m.instruction,model:m.model,projectId:m.baseProjectId||undefined});
    m.projectId=project.id;store.save();
    const request=coding.begin(project.id,project.planDigest);
    try{const candidate=await generate(request,{modelsFn:localModels});output=coding.complete(project.id,candidate);}
    catch(e){coding.fail(project.id,'Local coding failed; no verified source was committed.');throw e;}
    m.output={kind:'ai',projectId:project.id,digest:output.digest,version:output.version};
   }else{
    const poly=await polyglotBuilder(),plan=poly.prepare({title:m.title,instruction:m.instruction,stack:m.stack});
    const candidate=poly.create({id:plan.id,digest:plan.digest,consent:true,confirmation:'GENERATE LOCAL POLYGLOT STARTER'});
    m.output={kind:'starter',projectId:candidate.id,digest:candidate.sha256,stack:candidate.stack};
   }
   append(m,'Source generation and existing static gates','PASS',m.output.digest);
   m.status='REVIEW_READY';m.nextAction=m.output.kind==='starter'?'Review source and Docker readiness. Container execution needs a second approval.':'Review source and available static preview. Runtime, dependency and browser tests remain NOT_TESTED.';
   append(m,'Release evidence classified','REVIEW_ONLY','Generated source is not a production release.');
   audit('autopilot.review_candidate',{id:m.id,route:m.route,output:m.output.kind});
  }catch(e){m.status='HOLD';m.nextAction='Generation stopped. Review the failure and create a new approved plan; original projects remain unchanged.';m.holdCode='GENERATION_HOLD';
   append(m,'Generation stopped','HOLD',String(e.message||e).slice(0,180));audit('autopilot.generation_hold',{id:m.id});
  }finally{store.save();running=false;}
 }
 async function start(input,{otherBusy=()=>false}={}){
  if(input?.consent!==true||input.confirmation!=='APPROVE ONE LOCAL ENGINEERING MISSION')throw err('Explicit owner approval is required.',403);
  if(running||otherBusy())throw err('An engineering task is active. Wait for its final result.',409);
  const p=plans.get(input.id);if(!p||p.digest!==input.digest||p.expiresAt<clock())throw err('Plan missing, expired, changed or already used. No execution.',409);
  if(store.records.length>=75)throw err('Mission storage limit reached. Preserve previous history.');
  plans.delete(p.id);
  const m={id:p.id,title:p.spec.title,instruction:p.spec.instruction,route:p.spec.mode,model:p.spec.model,stack:p.spec.stack,baseProjectId:p.spec.baseProjectId,planDigest:p.digest,createdAt:now(),status:'RUNNING',output:null,timeline:[{step:'Exact development plan approved',state:'PASS',at:now()}],nextAction:'Generating a separate local review candidate.'};
  store.records.unshift(m);store.save();running=true;
  setImmediate(()=>run(m).catch(()=>{running=false;}));
  return publicMission(m);
 }
 function get(id){return publicMission(store.get(id));}
 function list(){store.verify();return store.records.map(m=>({id:m.id,title:m.title,route:m.route,status:m.status,createdAt:m.createdAt,output:m.output?{...m.output}:null}));}
 async function source(id){const m=store.get(id);if(m.status!=='REVIEW_READY'||!m.output)throw err('No verified review candidate exists.');
  const result=m.output.kind==='ai'?(await codingStore()).source(m.output.projectId,m.output.version):(await polyglotBuilder()).source(m.output.projectId);
  const currentDigest=m.output.kind==='ai'?result.digest:result.candidate.sha256;
  if(currentDigest!==m.output.digest)throw err('Candidate digest changed. Refusing stale source.',409);
  return {files:result.files,kind:m.output.kind,sha256:currentDigest,checks:result.checks||result.candidate.checks||[],scope:'SOURCE_REVIEW_ONLY'};
 }
 async function preview(id){const m=store.get(id);if(m.status!=='REVIEW_READY'||!m.output)throw err('No completed candidate.');
  await source(id);
  return m.output.kind==='ai'?(await codingStore()).preview(m.output.projectId,m.output.version):{available:false,reason:'Backend and CLI starter previews require independent runtime tests; no fabricated website was produced.'};
 }
 async function readiness(id){const m=store.get(id);if(m.status!=='REVIEW_READY'||m.output?.kind!=='starter')throw err('Only approved offline starter candidates have fixed Docker verification profiles.');
  await source(id);const verify=await sandboxVerifier();const ready=verify.prepare(m.output.projectId);qaPlans.set(id,ready);return ready;
 }
 async function testApproved(id,input){if(input?.consent!==true||input.confirmation!=='RUN OFFLINE SANDBOX TESTS')throw err('Separate Docker execution approval is required.',403);
  const plan=qaPlans.get(id);if(!plan||plan.status!=='READY')throw err('Offline container verification is not ready.',409);
  if(input.planId!==plan.id||input.digest!==plan.digest)throw err('Prepared Docker plan changed; approve current exact digest.',409);
  qaPlans.delete(id);await source(id);const verify=await sandboxVerifier();return verify.start({id:plan.id,digest:plan.digest,consent:true,confirmation:'RUN OFFLINE SANDBOX TESTS'});
 }
 async function archive(id){const m=store.get(id);await source(id);if(m.output.kind==='ai'&&(await codingStore()).get(m.output.projectId).version!==m.output.version)throw err('A newer revision exists. Export the current project directly or restore its version.');const item=m.output.kind==='ai'?(await codingStore()).archive(m.output.projectId):(await polyglotBuilder()).archive(m.output.projectId);return item;}
 return {prepare,start,list,get,source,preview,readiness,testApproved,archive};
}
