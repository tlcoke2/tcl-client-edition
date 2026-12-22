/** Phase 17: encrypted local conversation and bounded workflow state.
 * No source bodies, auth tokens, Docker output or credentials in the journal.
 * A restart makes RUNNING missions INTERRUPTED, never PASS.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
const idRe=/^[a-f0-9]{24}$/;
const now=()=>new Date().toISOString();
function fail(msg){throw Error(msg)}
function bounded(value,max){return String(value||'').trim().slice(0,max)}
function atomic(file,bytes){const tmp=file+'.'+randomBytes(5).toString('hex')+'.tmp';fs.writeFileSync(tmp,bytes,{flag:'wx',mode:0o600});try{fs.renameSync(tmp,file)}catch(e){fs.rmSync(tmp,{force:true});throw e}}
export function openMissionStore(privateDir){
 const dir=path.join(privateDir,'missions');fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyPath=path.join(dir,'key.bin'),dataPath=path.join(dir,'journal.enc');
 if(!fs.existsSync(keyPath)){
  if(fs.existsSync(dataPath))fail('Mission encryption key missing. History cannot be reset automatically.');
  fs.writeFileSync(keyPath,randomBytes(32),{flag:'wx',mode:0o600});
 }
 const key=fs.readFileSync(keyPath);if(key.length!==32)fail('Mission encryption key is invalid.');
 const seal=value=>{const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv),bytes=Buffer.concat([c.update(JSON.stringify(value)),c.final()]);return Buffer.concat([iv,c.getAuthTag(),bytes])};
 const unseal=bytes=>{if(bytes.length<29)fail('Truncated encrypted mission journal.');const d=createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12));d.setAuthTag(bytes.subarray(12,28));const value=JSON.parse(Buffer.concat([d.update(bytes.subarray(28)),d.final()]).toString());if(!Array.isArray(value))fail('Mission journal has invalid structure.');return value};
 let missions=fs.existsSync(dataPath)?unseal(fs.readFileSync(dataPath)):[];
 const save=()=>{if(Buffer.byteLength(JSON.stringify(missions))>650_000)fail('Mission journal at capacity; archive previous records securely.');atomic(dataPath,seal(missions))};
 let recovered=false;
 for(const m of missions){if(m.status==='RUNNING'){m.status='INTERRUPTED';m.nextAction='Previous mission interrupted by a workbench restart. Inspect source and evidence before starting a new mission.';m.finishedAt=now();m.events.push({at:now(),status:'INTERRUPTED',text:m.nextAction});recovered=true}}
 if(recovered)save();
 const getRaw=id=>{if(!idRe.test(id||''))fail('Invalid mission ID.');const m=missions.find(x=>x.id===id);if(!m)fail('Mission not found.');return m};
 const expose=m=>structuredClone(m);
 function start({projectId,projectName,objective,model,parentId=null,planId,taskCount}){
  if(!/^[a-f0-9]{16}$/.test(projectId||'')||!idRe.test(planId||'')||!/^[-\w.:/]{2,120}$/.test(model||'')||/:cloud$/i.test(model)||typeof objective!=='string'||objective.trim().length<12||objective.length>1700)fail('Invalid mission parameters.');
  if(parentId&&(!idRe.test(parentId)||!missions.some(m=>m.id===parentId&&m.projectId===projectId)))fail('Follow-up must refer to a saved mission in the same project.');
  if(missions.length>=45)fail('Mission history is full (45); no records were deleted.');
  const m={id:randomBytes(12).toString('hex'),projectId,projectName:bounded(projectName,100),objective:objective.trim(),model,parentId,planId,taskCount:Math.min(4,Math.max(1,Number(taskCount)||1)),status:'RUNNING',stage:'Project plan created. Preparing first task.',events:[],outcomes:[],startedAt:now(),finishedAt:null,nextAction:'Local code generation and offline verification have not yet completed.',integration:null};
  missions.unshift(m);save();return expose(m);
 }
 function step(id,{status='RUNNING',text='',taskId=null,reviewId=null,code=null}={}){
  const m=getRaw(id);if(m.status!=='RUNNING')fail('Mission not active.');
  const message=bounded(text,320);m.stage=message||m.stage;
  const event={at:now(),status:bounded(status,40),text:message};if(Number.isInteger(taskId)&&taskId>=1&&taskId<=4)event.taskId=taskId;
  if(idRe.test(reviewId||''))event.reviewId=reviewId;
  if(code)event.code=bounded(code,70);
  m.events.push(event);m.events=m.events.slice(-75);save();return expose(m);
 }
 function outcome(id,task){const m=getRaw(id);if(m.status!=='RUNNING')fail('Mission not active.');
  if(!Number.isInteger(task.id)||task.id<1||task.id>4||!['VERIFIED','NO_CHANGE_BASELINE_PASS','NO_CHANGE_BASELINE_HOLD','HOLD'].includes(task.status))fail('Invalid mission task outcome.');
  if(m.outcomes.some(x=>x.id===task.id))fail('Mission task already recorded.');
  m.outcomes.push({id:task.id,sourcePath:bounded(task.sourcePath,220),status:task.status,reviewId:idRe.test(task.reviewId||'')?task.reviewId:null,disposition:bounded(task.disposition,100)});save();return expose(m);
 }
 function finish(id,{status,nextAction,integration=null}={}){
  const m=getRaw(id);if(m.status!=='RUNNING')fail('Mission not active.');
  if(!['READY_FOR_REVIEW','NO_CHANGE_ONLY','HOLD','INTEGRATION_HOLD','INTEGRATION_PASS'].includes(status))fail('Invalid mission terminal state.');
  m.status=status;m.stage=bounded(nextAction,320);m.nextAction=m.stage;m.integration=integration?{reviewId:idRe.test(integration.reviewId||'')?integration.reviewId:null,status:bounded(integration.status,30),disposition:bounded(integration.disposition,120)}:null;m.finishedAt=now();
  m.events.push({at:now(),status,text:m.nextAction});m.events=m.events.slice(-75);save();return expose(m);
 }
 function get(id){return expose(getRaw(id))}
 function list(projectId=null){return missions.filter(x=>!projectId||x.projectId===projectId).map(x=>({id:x.id,projectId:x.projectId,projectName:x.projectName,parentId:x.parentId,startedAt:x.startedAt,finishedAt:x.finishedAt,status:x.status,stage:x.stage,objective:x.objective,planId:x.planId,taskCount:x.taskCount,completed:x.outcomes.length,nextAction:x.nextAction}));}
 return {start,step,outcome,finish,get,list};
}
