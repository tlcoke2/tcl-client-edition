/** TCL Workbench v0.102.0 — phases 97–102: bounded local repair candidate coordinator.
 * Ollama inference ONLY on 127.0.0.1. No direct filesystem, host execution,
 * dependency changes, cloud provider, test modification or automatic promotion.
 * Proposed source exists in memory until owner stages & separately approves an
 * immutable Phase96 review revision. Interrupted proposals require reapproval.
 */
import {createHash,randomBytes} from 'node:crypto';
import {inspectSource,allowedSourcePath} from './phase96-revision-studio.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');
const err=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const ID=/^[a-f0-9]{24}$/;
const SHA=/^[a-f0-9]{64}$/;
const MODEL=/^[A-Za-z0-9_.:/-]{2,120}$/;
const SECRET=/(?:\bsk-[a-z0-9_-]{12,}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|(?:api[_ -]?key|access[_ -]?token|client[_ -]?secret|password)\s*[:=]\s*["']?[^\s"']{12,})/i;
const CLEANUP_MS=20*60_000;
const PLAN_MS=10*60_000;
const MAX_PROMPT=1200;
const OUTPUT_LIMIT=135_000;
const MAX_CONTEXT=24_000;
const MAX_CHANGES=4;
const MAX_CHANGE_BYTES=32_000;
const MAX_CHANGE_TOTAL=70_000;
// Automated repair never changes assertions, dependency manifests, CI or test fixtures.
const FROZEN=/^(?:test|tests|__tests__|fixtures|\.github|\.git|config|node_modules|\.private)\/|(?:^|\/)(?:conftest\.py|Dockerfile|package\.json|package-lock\.json|pyproject\.toml|requirements(?:-dev)?\.txt|Cargo\.toml|go\.mod|go\.sum|Pipfile|poetry\.lock|uv\.lock)$/i;
const redact=s=>String(s??'').replace(SECRET,'[REDACTED]')
 .replace(/(?:api[_ -]?key|authorization|token|password)\s*[:=]\s*[^\s,;]+/gi,'credential=[REDACTED]');
const publicJob=j=>({id:j.id,status:j.status,revisionId:j.revisionId,model:j.model,startedAt:j.startedAt,finishedAt:j.finishedAt,reasonCode:j.reasonCode,message:j.message,
  originalSha256:j.originalSha256,proposalSha256:j.proposalSha256||null,changes:j.changes||[],inspection:j.inspection?{status:j.inspection.status,warnings:j.inspection.warnings,totalBytes:j.inspection.totalBytes}:null,
  nextAction:j.nextAction});
function candidateEligible(path){return allowedSourcePath(path)&&!FROZEN.test(path)&&!/(?:^|\/)(?:\.env|credentials?|secrets?)(?:\.|$)/i.test(path);}
function selectContext(files,instruction){
 const words=new Set(instruction.toLowerCase().match(/[a-z][a-z0-9_]{2,}/g)||[]);
 const candidates=Object.entries(files).filter(([name,content])=>candidateEligible(name)&&typeof content==='string');
 candidates.sort((a,b)=>{
  const score=([p,src])=>{const target=p.toLowerCase();let points=0;
   for(const w of words){if(target.includes(w))points+=6;else if(src.slice(0,1000).toLowerCase().includes(w))points+=1;}
   return points;};return score(b)-score(a);
 });
 const included=[];let total=0;
 for(const [name,content] of candidates){const bytes=Buffer.byteLength(content);if(bytes>12_000||bytes+total>MAX_CONTEXT)continue;included.push([name,content]);total+=bytes;if(included.length>=6)break;}
 if(!included.length)throw err('No suitable application source fits the local AI repair context limit. Select a smaller source review.',409);
 return included;
}
function validatedEdits(raw,files,included){
 if(!raw||typeof raw!=='object'||Array.isArray(raw)||!Array.isArray(raw.edits)||raw.edits.length<1||raw.edits.length>MAX_CHANGES)
  throw err('Local model returned invalid repair JSON; expected 1–4 replacement files. No revision created.');
 const scope=new Set(included.map(([n])=>n)),seen=new Set(),edits=[];let total=0;
 for(const entry of raw.edits){
  const p=entry?.path,c=entry?.content;
  if(typeof p!=='string'||!candidateEligible(p)||!scope.has(p)||seen.has(p)||!Object.hasOwn(files,p))throw err('Model proposed an unapproved, duplicate or protected source path. No revision created.');
  if(typeof c!=='string'||!c||c.includes('\0')||SECRET.test(c)||Buffer.byteLength(c)>MAX_CHANGE_BYTES)throw err('Model returned unsafe, secret-bearing or oversize replacement content.');
  if(c===files[p])throw err('Model did not change the source. No revision necessary.');
  total+=Buffer.byteLength(c);if(total>MAX_CHANGE_TOTAL)throw err('Model proposal exceeds bounded review size.');
  seen.add(p);edits.push({path:p,baseSha256:sha(files[p]),content:c});
 }
 return edits;
}
async function consultLocalModel({model,instruction,context,diagnostic,fetchFn,signal}){
 const files=context.map(([path,content])=>({path,content}));
 const system='You are a local offline source repair assistant. Reply with exactly one JSON object {"edits":[{"path":"existing/path.py","content":"COMPLETE REPLACEMENT TEXT"}]}. Return 1-4 existing application source files only. NEVER edit tests, dependencies, credential files, security policies, CI, or Dockerfiles; never remove checks or bypass assertions. Do not run code, execute shell commands or contact external services. If impossible, use {"edits":[]}. No markdown, no explanatory wrapper.';
 const user=JSON.stringify({task:instruction,failure:diagnostic,allowedPaths:files.map(f=>f.path),source:files});
 let response;
 try{response=await fetchFn('http://127.0.0.1:11434/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({model,stream:false,format:'json',messages:[{role:'system',content:system},{role:'user',content:user}],options:{temperature:0.1,num_ctx:8192,num_predict:6500}}),signal});}
 catch{throw err('Local Ollama request failed or timed out; no source was changed. Check the local model and retry after review.');}
 if(!response||!response.ok)throw err('Local Ollama did not accept the repair request. No cloud fallback.');
 const reply=await response.text();if(Buffer.byteLength(reply)>OUTPUT_LIMIT)throw err('Local Ollama response exceeded the safe output limit.');
 let body;try{body=JSON.parse(reply)}catch{throw err('Local Ollama returned malformed response JSON.');}
 if(body.done_reason==='length')throw err('Local Ollama response was truncated; narrow repair scope.');
 const text=body?.message?.content;
 if(typeof text!=='string'||Buffer.byteLength(text)>OUTPUT_LIMIT)throw err('Local Ollama returned no bounded source proposal.');
 try{return JSON.parse(text)}catch{throw err('Local Ollama did not provide valid source replacement JSON.');}
}
export function openLocalRepairCoordinator({studio,modelsFn,fetchFn=fetch,clock=Date.now,audit=()=>{}}={}){
 if(!studio||typeof studio.source!=='function'||typeof studio.prepare!=='function'||typeof studio.get!=='function'||typeof modelsFn!=='function')throw err('Repair coordinator requires verified revision and local model dependencies.');
 const plans=new Map(),jobs=new Map();let active=null;
 function gc(){for(const [id,p] of plans)if(p.expires<clock())plans.delete(id);
  for(const [id,j] of jobs)if(j.finishedAtMs&&j.finishedAtMs+CLEANUP_MS<clock())jobs.delete(id);
  if(jobs.size>12)for(const [id,j] of jobs)if(j.status!=='RUNNING'&&jobs.size>12)jobs.delete(id);
 }
 async function prepare({revisionId,model,instruction,jobId=null}={}){
  gc();if(!ID.test(revisionId||'')||!MODEL.test(model||'')||/:cloud$/i.test(model))throw err('Select one immutable revision and a registered local-only model.',400);
  if(typeof instruction!=='string'||instruction.trim().length<20||instruction.length>MAX_PROMPT||SECRET.test(instruction))throw err('Provide a safe engineering instruction of 20–1200 characters; do not include credentials.',400);
  let installed;try{installed=await modelsFn()}catch{throw err('Local Ollama model registry unavailable. Start Ollama before planning a repair; no cloud fallback.',409)}
  if(!Array.isArray(installed)||!installed.includes(model))throw err('Selected local Ollama model is not currently registered; no cloud fallback.',409);
  const rev=studio.get(revisionId),source=studio.source(revisionId);if(source.sha256!==rev.sourceSha256||!SHA.test(source.sha256))throw err('Immutable source SHA-256 differs; HOLD.');
  if(Object.entries(source.files).some(([p,c])=>!allowedSourcePath(p)||typeof c!=='string'||SECRET.test(c)))throw err('Source includes credential-like material or forbidden files. No model consultation.',409);
  const context=selectContext(source.files,instruction),id=randomBytes(12).toString('hex');
  let diagnostic=null;if(jobId!==null){
   if(!ID.test(jobId))throw err('Malformed verifier job ID.',400);
   const job=studio.job(jobId);
   if(job.status!=='HOLD'||job.candidateId!==revisionId||job.sourceSha256!==source.sha256)throw err('Repair evidence does not match a failed test for this exact immutable revision.');
   diagnostic={reasonCode:String(job.reasonCode||'TEST_HOLD').slice(0,60),details:redact(String(job.stderr||job.stdout||'')).slice(-900)};
  }
  const expires=clock()+PLAN_MS,scope=context.map(([p,c])=>({path:p,sha256:sha(c)}));
  const digest=sha(JSON.stringify({id,revisionId,originalSha256:source.sha256,model,instruction:instruction.trim(),jobId,diagnostic,scope,expires}));
  plans.set(id,{id,revisionId,missionId:rev.missionId,originalSha256:source.sha256,model,instruction:instruction.trim(),jobId,diagnostic,context,scope,digest,expires});
  audit('repair.plan_prepared',{revisionId,jobId,scope:scope.map(x=>x.path)});
  return {id,digest,revisionId,model,originalSha256:source.sha256,expiresAt:new Date(expires).toISOString(),scope,diagnostic,steps:['Owner approval for one local Ollama proposal','Validate replacement-file scope and hashes','Owner review of exact proposed content','Separate approval creates encrypted immutable revision','Separate consent required for Docker test'],limits:['No automatic original-source edits','No changing tests, dependencies or credentials','No external AI endpoint or automatic deployment']};
 }
 function start({id,digest,consent,confirmation}={}){
  gc();if(consent!==true||confirmation!=='RUN ONE LOCAL REPAIR PROPOSAL')throw err('Explicit one-time local inference approval required.',403);
  if(active)throw err('A repair proposal is already running.');
  const p=plans.get(id);if(!p||p.digest!==digest||p.expires<=clock())throw err('Repair plan expired, changed or already used.');
  const source=studio.source(p.revisionId);if(source.sha256!==p.originalSha256)throw err('Original revision changed since plan creation. No inference.');
  for(const entry of p.scope)if(sha(source.files[entry.path]||'')!==entry.sha256)throw err('Source context changed; no inference.');
  plans.delete(id);
  const j={id:p.id,revisionId:p.revisionId,model:p.model,status:'RUNNING',startedAt:new Date(clock()).toISOString(),finishedAt:null,reasonCode:'LOCAL_INFERENCE',message:'Generating bounded replacement proposal on localhost.',nextAction:'Review proposed files before staging.',originalSha256:p.originalSha256};
  jobs.set(id,j);active=id;audit('repair.local_run_approved',{revisionId:p.revisionId,jobId:id});
  setImmediate(async()=>{
   try{
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),135_000);
    let raw;
    try{raw=await consultLocalModel({...p,fetchFn,signal:controller.signal});}finally{clearTimeout(timer)}
    const actual=studio.source(p.revisionId);
    if(actual.sha256!==p.originalSha256)throw err('Parent revision changed while generating. Proposal refused.');
    const edits=validatedEdits(raw,actual.files,p.context);
    const next={...actual.files};for(const e of edits)next[e.path]=e.content;
    const inspected=inspectSource(next);
    if(inspected.status==='REVIEW_WARNINGS')throw err('Generated repair contains unresolved imports or invalid JSON; refusing automatic staging.');
    j.status='REVIEW_READY';j.reasonCode='PROPOSAL_VALIDATED';j.message='Review the complete source replacements before staging; no files have been changed.';
    j.edits=edits;j.inspection=inspected;j.changes=edits.map(e=>({path:e.path,beforeSha256:e.baseSha256,afterSha256:sha(e.content),bytes:Buffer.byteLength(e.content)}));
    j.proposalSha256=sha(JSON.stringify(j.changes));j.nextAction='Review proposed source, then stage an immutable source revision for separate approval.';
    audit('repair.proposal_validated',{jobId:j.id,revisionId:j.revisionId,changed:j.changes.map(x=>x.path)});
   }catch(e){j.status='HOLD';j.reasonCode='LOCAL_PROPOSAL_HOLD';j.message=redact(String(e.message||e)).slice(0,250);j.nextAction='Review the model and source scope. No source was modified.';audit('repair.proposal_hold',{jobId:j.id});}
   finally{j.finishedAt=new Date(clock()).toISOString();j.finishedAtMs=clock();active=null;}
  });
  return publicJob(j);
 }
 function get(id){gc();if(!ID.test(id||''))throw err('Invalid repair job ID.',400);const j=jobs.get(id);if(!j)throw err('Repair job no longer available. Plan again.',404);return publicJob(j);}
 function preview(id){const j=jobs.get(id);if(!j||j.status!=='REVIEW_READY'||!j.edits)throw err('No validated local repair proposal is ready.');
  if(studio.source(j.revisionId).sha256!==j.originalSha256)throw err('Parent revision changed. Repair proposal HOLD.');
  return {...publicJob(j),edits:j.edits.map(e=>({...e})),notice:'Review only. Generated source has not been executed, written to original project or deployed.'};
 }
 async function stage({id,consent,confirmation}={}){
  if(consent!==true||confirmation!=='PREPARE REVIEW REVISION FROM LOCAL REPAIR')throw err('Explicit owner approval required before staging.',403);
  const j=jobs.get(id);if(!j||j.status!=='REVIEW_READY'||!j.edits)throw err('Repair proposal missing, invalid or already staged.');
  const src=studio.source(j.revisionId);if(src.sha256!==j.originalSha256)throw err('Source changed since model proposal.');
  for(const e of j.edits)if(sha(src.files[e.path]||'')!==e.baseSha256)throw err('Proposed replacement no longer matches original file.');
  const rev=studio.get(j.revisionId);
  const plan=await studio.prepare({missionId:rev.missionId,parentRevisionId:j.revisionId,edits:j.edits});
  j.edits=null;j.status='STAGED';j.message='Prepared immutable revision plan. Separate approval required to save it.';j.nextAction='Review the source digests and approve immutable revision using the existing Revision Studio control.';
  audit('repair.revision_staged',{jobId:id,revisionId:j.revisionId,planId:plan.id});return plan;
 }
 return {prepare,start,get,preview,stage};
}
