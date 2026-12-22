/** TCL 73–75: authorised read-only source context → local Ollama review candidate.
 * No original source writes, generated source execution, package install or cloud API.
 * Trust boundary: repository files and model output are untrusted data.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {validateCandidate,generateLocalCode} from './phase63-coding-agent.mjs';
const sha=value=>createHash('sha256').update(value).digest('hex');
const hold=(message,statusCode=409)=>Object.assign(Error(message),{statusCode});
const hex24=/^[a-f0-9]{24}$/;
const sourceExt=/\.(?:js|jsx|mjs|cjs|ts|tsx|css|html|json|md|py|sql)$/i;
const excludedDirs=new Set(['.git','.private','.github','.next','.cache','.vscode','node_modules','dist','build','coverage','vendor','venv','.venv','uploads','data','logs','backups','secrets','certs','keys']);
const excludedFiles=/(?:^|\/)(?:\.env(?:\..*)?|\.npmrc|\.pypirc|\.gitignore|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|credentials?\.[^.\/]+|settings\.json|id_[^\/]+|.*\.(?:pem|key|p12|pfx|crt|db|sqlite))$/i;
const knownSecret=/(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:sk-(?:proj-)?|ghp_|gho_|github_pat_|AKIA)[A-Za-z0-9_-]{10,}|\bBearer\s+\S+|(?:password|secret|api[_ -]?key|access[_ -]?token|client[_ -]?secret)\s*[:=]\s*\S+|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})/i;
const forbiddenInstruction=/(?:\b(?:delete|destroy|wipe)\s+(?:all|production|database|patient)|disable\s+(?:audit|security|authentication)|steal\s+(?:tokens?|passwords?)|exfiltrat(?:e|ion)|deploy\s+(?:to\s+)?production)/i;
function isWithin(directory,root){const r=path.relative(root,directory);return r===''||(!r.startsWith('..'+path.sep)&&r!=='..'&&!path.isAbsolute(r));}
export function inspectProjectSource(project,roots,{maxFiles=12,maxBytes=26000}={}){
 if(!project||typeof project.path!=='string'||!path.isAbsolute(project.path))throw hold('Choose an authorised registered local project.',400);
 const pathname=path.resolve(project.path);
 const accepted=roots.some(x=>{try{return isWithin(fs.realpathSync(pathname),fs.realpathSync(x))}catch{return false}});
 if(!accepted)throw hold('Project is outside registered trusted roots.',403);
 if(fs.lstatSync(pathname).isSymbolicLink()||!fs.statSync(pathname).isDirectory())throw hold('Symlinked/invalid project root denied.',403);
 // Read-only bounded inventory. Secret-bearing content is never forwarded to Ollama.
 const found=[],omitted={large:0,protected:0,secret:0,limit:0,symlink:0};let size=0;
 const walk=(folder,depth)=>{
  if(depth>4)return;
  for(const ent of fs.readdirSync(folder,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){
   if(found.length>=maxFiles||size>=maxBytes){omitted.limit++;continue;}
   const full=path.join(folder,ent.name),rel=path.relative(pathname,full).split(path.sep).join('/');
   if(ent.isSymbolicLink()){omitted.symlink++;continue;}
   if(ent.isDirectory()) {if(excludedDirs.has(ent.name.toLowerCase())||ent.name.startsWith('.')){omitted.protected++;continue;}walk(full,depth+1);continue;}
   if(!ent.isFile()||excludedFiles.test(rel)||!sourceExt.test(rel)||ent.name.startsWith('.')){omitted.protected++;continue;}
   if(!/^[a-zA-Z0-9_.@+/-]{1,115}$/.test(rel)||rel.split('/').some(x=>x==='..'||x==='.'||x.startsWith('.'))){omitted.protected++;continue;}
   const info=fs.lstatSync(full);
   if(!info.isFile()||info.size>9000||info.size===0){omitted.large++;continue;}
   const buf=fs.readFileSync(full);if(buf.includes(0)||buf.toString('utf8').includes('\ufffd')){omitted.protected++;continue;}
   const body=buf.toString('utf8');if(knownSecret.test(body)){omitted.secret++;continue;}
   if(size+buf.length>maxBytes){omitted.limit++;continue;}
   found.push({path:rel,sha256:sha(buf),bytes:buf.length,content:body});size+=buf.length;
  }
 };
 walk(pathname,0);
 if(found.length===0)throw hold('No eligible non-sensitive source files. Choose another registered project or start a new project.',409);
 const digest=sha(JSON.stringify({root:pathname,files:found.map(x=>[x.path,x.sha256])}));
 return {digest,root:pathname,files:found,omitted,bytes:size,scope:'ALLOWLISTED_READ_ONLY_SOURCE_CONTEXT'};
}
export function validateAutoInstruction(input){
 if(!input||typeof input!=='object'||Array.isArray(input))throw hold('Invalid engineering request.',400);
 const {title,instruction,model}=input;
 if(typeof title!=='string'||title.trim().length<3||title.length>80||/[\x00-\x1f]/.test(title))throw hold('Enter a project title (3–80 characters).',400);
 if(typeof instruction!=='string'||instruction.trim().length<25||instruction.length>3200||/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(instruction)||forbiddenInstruction.test(instruction))throw hold('Provide a bounded, non-destructive plain-English engineering instruction.',400);
 if(typeof model!=='string'||!(/^[A-Za-z0-9_.:/-]{2,120}$/.test(model))||/:cloud$/i.test(model))throw hold('Select an installed local Ollama coding model, never a cloud model.',400);
 if(input.projectId!==null&&input.projectId!==undefined&&!(/^[0-9a-f]{16}$/i.test(input.projectId)))throw hold('Invalid registered project ID.',400);
 return {title:title.trim(),instruction:instruction.trim(),model,projectId:input.projectId||null};
}
export function openAutonomousEngineer({getProjects,roots,modelsFn,codingStore,generateFn=generateLocalCode,auditFn=()=>{},canStart=()=>true,onStarted=()=>{},onFinished=()=>{},now=()=>Date.now()}){
 const plans=new Map(),jobs=new Map();let busy=false;
 function snapshot(spec){
  if(!spec.projectId)return {digest:'NEW_PROJECT',files:[],omitted:{},bytes:0,scope:'NEW_PROJECT_NO_EXISTING_SOURCE'};
  const project=getProjects().find(p=>p.id===spec.projectId);
  if(!project)throw hold('Registered project no longer available. Refresh projects.',409);
  return inspectProjectSource(project,roots);
 }
 function plan(input){
  const spec=validateAutoInstruction(input);const snap=snapshot(spec);
  const id=randomBytes(12).toString('hex'),expiresAt=now()+5*60_000;
  const digest=sha(JSON.stringify({id,spec,snapshot:snap.digest,expiresAt}));
  const p={id,digest,spec,snapshotDigest:snap.digest,expiresAt};plans.set(id,p);
  if(plans.size>30)for(const [k,v] of plans)if(v.expiresAt<now())plans.delete(k);
  return {id,digest,expiresAt:new Date(expiresAt).toISOString(),title:spec.title,model:spec.model,projectId:spec.projectId,
   snapshot:{digest:snap.digest,files:snap.files.map(({path,bytes,sha256})=>({path,bytes,sha256})),omitted:snap.omitted,bytes:snap.bytes},
   agents:['Supervisor','Solution Architect','Local Coding Agent','QA Syntax & Integrity','Security Gate','Release Review'],
   boundaries:['One approval for local-only generation and a maximum of two attempts','Only non-sensitive allowlisted source is read and passed to local Ollama','Original registered project is never modified','No dependencies are installed and no generated source is executed','Runtime, browser, security and deployment approval remain NOT_TESTED']};
 }
 function inspectJob(id){if(!hex24.test(id||''))throw hold('Invalid local engineering job ID.',400);
  const j=jobs.get(id);if(!j)throw hold('Job not found. If restarted, inspect encrypted Coding Agent projects.',404);
  return {...j,stages:j.stages.map(x=>({...x}))};
 }
 async function run(j,p,snap){
  const update=(name,status,details)=>{j.stages.push({name,status,details});j.updatedAt=new Date(now()).toISOString();};
  let codingId=null;
  try{
   update('Architect','PASS','Bounded source context and owner-approved instructions verified.');
   const available=(await modelsFn()).filter(x=>typeof x==='string'&&!/:cloud$/i.test(x));
   if(!available.includes(p.spec.model))throw hold('Selected model is not registered locally. No cloud fallback.');
   const prepared=codingStore.prepare({title:p.spec.title,instruction:p.spec.instruction,model:p.spec.model});codingId=prepared.id;
   const jobSpec=codingStore.begin(codingId,prepared.planDigest);
   const context=Object.fromEntries(snap.files.map(x=>[x.path,x.content]));
   let output=null,attempt=0,lastError=null;
   while(attempt<2&&!output){
    attempt++;
    const instruction=attempt===1?p.spec.instruction:p.spec.instruction+'\nReturn correctly structured JSON and valid JavaScript syntax. Previous local attempt failed structural/syntax validation; correct these errors without changing scope.';
    try{
     const raw=await generateFn({...jobSpec,instruction,context:Object.keys(context).length?context:null},{modelsFn});
     const candidate=raw.files?raw:validateCandidate(raw);
     output=validateCandidate({files:Object.entries(candidate.files).map(([path,content])=>({path,content}))});
    }catch(e){lastError=e;if(attempt===2||!/(?:syntax|source JSON|invalid source|candidate|truncat|return valid)/i.test(String(e.message)))throw e;}
   }
   if(!output)throw lastError||hold('No validated source produced.');
   update('Coding Agent','PASS','Local Ollama generated '+Object.keys(output.files).length+' bounded files after '+attempt+' attempt(s).');
   update('QA Engineer','PASS','Generated-file integrity and Node JavaScript syntax checks passed. No compilation/runtime test was performed.');
   update('Security Reviewer','HOLD','Dependency scanning, runtime isolation, project-specific security and browser QA remain unverified.');
   const saved=codingStore.complete(codingId,output);
   j.codingProjectId=codingId;j.candidateDigest=saved.digest;j.checks=output.checks;j.attempts=attempt;
   j.status='REVIEW_READY';
   update('Release Coordinator','REVIEW_READY','Encrypted versioned source available through Coding Agent; original repository unchanged. No deployment.');
   auditFn('autocoder.candidate_review_ready',{jobId:j.id,codingProjectId:codingId,fileCount:Object.keys(output.files).length});
  }catch(e){
   if(codingId)try{codingStore.fail(codingId,'Local candidate HOLD: '+e.message)}catch{}
   j.status='HOLD';j.reason=String(e.message||'Local generation failed').slice(0,350);
   update('Supervisor','HOLD',j.reason);
   auditFn('autocoder.job_hold',{jobId:j.id,reasonCode:'LOCAL_GENERATION_OR_CONTRACT_HOLD'});
  }finally{busy=false;onFinished();j.updatedAt=new Date(now()).toISOString();}
 }
 function execute({id,digest,consent,confirmation}){
  if(consent!==true||confirmation!=='APPROVE LOCAL ENGINEERING CANDIDATE')throw hold('Explicit owner approval is required.',403);
  const p=plans.get(id);
  if(!p||p.expiresAt<now()||p.digest!==digest)throw hold('Plan expired, was changed or was already executed. Prepare a fresh plan.');
  if(busy||!canStart())throw hold('Another local engineering job is running.');
  const current=snapshot(p.spec);if(current.digest!==p.snapshotDigest)throw hold('Registered source changed since approval. Re-inspect and approve a new plan.');
  plans.delete(id);
  auditFn('autocoder.local_run_approved',{planId:p.id,sourceDigest:current.digest});
  busy=true;onStarted();
  const j={id:randomBytes(12).toString('hex'),planId:p.id,status:'RUNNING',title:p.spec.title,sourceDigest:current.digest,model:p.spec.model,projectId:p.spec.projectId,
   createdAt:new Date(now()).toISOString(),updatedAt:new Date(now()).toISOString(),stages:[{name:'Supervisor',status:'PASS',details:'One digest-bound, local-only instruction approved.'}],codingProjectId:null};
  jobs.set(j.id,j);if(jobs.size>20){for(const [k,v] of jobs)if(k!==j.id&&v.status!=='RUNNING'){jobs.delete(k);break;}}
  // Job runs after HTTP response; results remain local. Original project is never written.
  setImmediate(()=>{run(j,p,current).catch(()=>{j.status='HOLD';j.reason='Internal local-engineering failure; no source was applied.';j.updatedAt=new Date(now()).toISOString();busy=false;onFinished();})});return inspectJob(j.id);
 }
 return {plan,execute,inspectJob,jobs:()=>[...jobs.keys()].map(inspectJob)};
}
