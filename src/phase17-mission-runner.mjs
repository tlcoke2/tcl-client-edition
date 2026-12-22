/** Phase 17: one approved local mission orchestrates existing scoped engineering gates.
 * At most four independent source-file tasks; each requires actual offline evidence.
 * No writes to registered source, tests, GitHub, or production systems.
 */
import {executeUnifiedTask} from './phase16-unified-workflow.mjs';
import {evaluateCoordinatedPlan,createCoordinatedCandidate} from './phase15-coordinator.mjs';
export async function runLocalMission({missionId,plan,project,roots,model,missions,intelligence,repoReview,repoLab,activity,audit,runUnified=executeUnifiedTask}){
 const progress=(text,props={})=>missions.step(missionId,{text,...props});
 let task=null;
 try{
  for(const next of plan.tasks){
   task=next;
   progress(`Task ${task.id}/${plan.tasks.length}: preparing ${task.sourcePath}.`,{taskId:task.id});
   const handoff=intelligence.handoff(plan.id,task.id,project.path,roots);
   if(!/\.(js|mjs|cjs)$/i.test(handoff.sourcePath))throw Error('Unsupported source file for offline Node verification. No code was modified.');
   const {review}=repoReview.intake({projectId:project.id,projectName:project.name,projectPath:project.path,rootFolders:roots,paths:[handoff.sourcePath],objective:handoff.instruction,model,changeMode:'snippet'});
   intelligence.recordAttempt(plan.id,task.id,review.id,project.path,roots);
   const job=activity.start({type:'mission_develop_verify',projectName:project.name});
   progress(`Task ${task.id}: local source proposal and offline Docker verification started.`,{taskId:task.id,reviewId:review.id});
   const result=await runUnified({planId:plan.id,taskId:task.id,reviewId:review.id,projectPath:project.path,roots,intelligence,repoReview,repoLab,activity,jobId:job.id,audit});
   const state=result.state==='VERIFIED'?'VERIFIED':result.state==='NO_CHANGE_BASELINE_PASS'?'NO_CHANGE_BASELINE_PASS':result.state==='NO_CHANGE_BASELINE_HOLD'?'NO_CHANGE_BASELINE_HOLD':'HOLD';
   missions.outcome(missionId,{id:task.id,sourcePath:task.sourcePath,status:state,reviewId:review.id,disposition:result.disposition||state});
   progress(`Task ${task.id}: ${state}. ${state==='NO_CHANGE_BASELINE_PASS'?'Original baseline tests passed, but no new feature was implemented.':state==='VERIFIED'?'A changed-code review has passing isolated evidence.':'Workflow is held; inspect the report.'}`,{taskId:task.id,reviewId:review.id,status:state});
   if(['HOLD','NO_CHANGE_BASELINE_HOLD'].includes(state))return missions.finish(missionId,{status:'HOLD',nextAction:`Task ${task.id} requires attention. Review the test report and diagnostics for review ${review.id}; nothing was deployed or applied.`});
  }
  const current=intelligence.get(plan.id);
  const changed=current.tasks.filter(t=>t.state==='VERIFIED');
  if(!changed.length)return missions.finish(missionId,{status:'NO_CHANGE_ONLY',nextAction:'No source change proposed. Original baseline tests may have passed, but no new functionality was proved. Supply a measurable new requirement in this Mission Desk.'});
  const ready=evaluateCoordinatedPlan({plan:current,projectPath:project.path,roots,readReview:id=>repoReview.forVerification(id),readLab:id=>repoLab.get(id),readIntegration:id=>repoLab.get(id)});
  if(!ready.ready)return missions.finish(missionId,{status:'READY_FOR_REVIEW',nextAction:`Individual source checks completed, but plan-wide integration is ${ready.state}. Inspect tasks and reports; no original source changed.`});
  progress(`All ${current.tasks.length} task(s) resolved; verifying ${changed.length} changed source module(s) together inside a separate offline lab.`);
  const candidate=createCoordinatedCandidate({plan:current,projectPath:project.path,roots,readReview:id=>repoReview.forVerification(id),readLab:id=>repoLab.get(id)});
  intelligence.beginIntegration(plan.id,candidate);
  try{
   const report=await repoLab.verify(candidate,{onProgress:t=>progress('Integration: '+String(t).slice(0,200))});
   const updated=intelligence.finishIntegration(plan.id,candidate.id,report,project.path,roots);
   const passed=updated.integration.status==='PASS';
   audit.record('mission.integration_finished',{missionId,planId:plan.id,reviewId:candidate.id,status:updated.integration.status});
   return missions.finish(missionId,{status:passed?'INTEGRATION_PASS':'INTEGRATION_HOLD',nextAction:passed?'All eligible changed modules passed the independent combined Node tests. Review proposed source and the HMAC-protected local lab report before any separate approval to apply. No original repository changed.':'Combined isolated Node tests did not pass. Inspect the integration report; the original repository was not modified.',integration:{reviewId:candidate.id,status:updated.integration.status,disposition:updated.integration.disposition}});
  }catch(e){
   const updated=intelligence.abortIntegration(plan.id,candidate.id,e.message);
   return missions.finish(missionId,{status:'INTEGRATION_HOLD',nextAction:'Integration stopped: '+String(e.message||e).slice(0,220),integration:{reviewId:candidate.id,status:'HOLD',disposition:updated.integration.disposition}});
  }
 }catch(e){
  try{audit.record('mission.hold',{missionId,planId:plan.id,taskId:task?.id||null})}catch{}
  return missions.finish(missionId,{status:'HOLD',nextAction:`Task ${task?.id||'planning'} HOLD: ${String(e.message||e).slice(0,245)}. No original source or tests changed.`});
 }
}
