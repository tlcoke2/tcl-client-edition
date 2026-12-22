/** Crash-aware, persistent, bounded activity timeline for local AI engineering work.
 * Stores stage/status summaries only: never full generated code, prompt, credentials,
 * HTTP tokens, Docker stderr, or clinical/patient data.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
const valid=/^[a-f0-9]{24}$/;
const time=()=>new Date().toISOString();
function write(file,body){const temp=file+'.tmp-'+process.pid;fs.writeFileSync(temp,JSON.stringify(body,null,2),{mode:0o600});try{fs.renameSync(temp,file)}catch(e){try{fs.rmSync(temp,{force:true})}catch{}throw e}}
function clean(x,max=240){return String(x||'').replace(/[\r\n\t]+/g,' ').replace(/Bearer\s+[A-Za-z0-9._-]+/gi,'Bearer [REDACTED]').slice(0,max)}
export function openEngineeringActivity(dir){
  fs.mkdirSync(dir,{recursive:true,mode:0o700});
  const jobs=new Map();
  for(const file of fs.readdirSync(dir).filter(n=>/^[a-f0-9]{24}\.json$/.test(n))){
    try{
      const job=JSON.parse(fs.readFileSync(path.join(dir,file),'utf8'));
      if(job.id!==file.slice(0,-5)||!Array.isArray(job.events))continue;
      if(job.status==='RUNNING'){job.status='INTERRUPTED';job.stage='Workbench restarted before task completion. No automatic retry or deployment.';job.finishedAt=time();job.events.push({at:time(),level:'warning',message:job.stage});write(path.join(dir,file),job)}
      jobs.set(job.id,job);
    }catch{}
  }
  const save=j=>write(path.join(dir,j.id+'.json'),j);
  function start({id=randomBytes(12).toString('hex'),type='ai_workflow',projectName='',chatId=null}={}){
    if(!valid.test(id)||jobs.has(id))throw new Error('Invalid or reused activity ID.');
    const j={id,type:clean(type,50),projectName:clean(projectName,100),chatId:valid.test(chatId||'')?chatId:null,
      status:'RUNNING',stage:'Accepted engineering task',startedAt:time(),lastActivityAt:time(),finishedAt:null,events:[],result:null};
    jobs.set(id,j);note(id,'Accepted request. Preparing isolated engineering workflow.');return get(id);
  }
  function requireJob(id){if(!valid.test(id||'')||!jobs.has(id))throw new Error('Engineering task not found.');return jobs.get(id)}
  function note(id,message,level='info'){
    const j=requireJob(id),msg=clean(message,320);if(j.status!=='RUNNING')return get(id);
    j.stage=msg;j.lastActivityAt=time();j.events.push({at:j.lastActivityAt,level:clean(level,15),message:msg});j.events=j.events.slice(-160);save(j);return get(id);
  }
  function finish(id,status,info={}){
    const j=requireJob(id);
    if(!['PASS','NO_CHANGE','HOLD','ERROR','INTERRUPTED'].includes(status))throw new Error('Invalid task outcome.');
    j.status=status;j.stage=clean(info.message||status,320);j.finishedAt=time();j.lastActivityAt=j.finishedAt;
    j.result={proposalId:valid.test(info.proposalId||'')?info.proposalId:null,
      previewStatus:clean(info.previewStatus,45),disposition:clean(info.disposition,65),message:clean(info.message,400)};
    j.events.push({at:j.finishedAt,level:status==='PASS'?'success':status==='NO_CHANGE'?'info':'warning',message:j.stage});j.events=j.events.slice(-160);save(j);return get(id);
  }
  function get(id){return structuredClone(requireJob(id))}
  function list(limit=35){return [...jobs.values()].sort((a,b)=>b.startedAt.localeCompare(a.startedAt)).slice(0,Math.min(100,Math.max(1,limit))).map(getter=>structuredClone(getter));}
  return {start,note,finish,get,list};
}
