/** TCL v0.16.0 — one human-approved sequence for a single scoped plan task.
 * Effects are limited to encrypted plan/review history and independent lab copies.
 * No original repository edits, Git commands, production requests, or test changes.
 * Explicitly distinguish NO_CHANGE (unverified AI advisory) from signed test PASS.
 */
export async function executeUnifiedTask({planId,taskId,reviewId,projectPath,roots,intelligence,repoReview,repoLab,activity,jobId,audit}){
  const note=message=>activity.note(jobId,message);
  try{
    note('One approved local workflow: generate a bounded edit, validate source, and if changed run offline Docker tests. Original repository stays read-only.');
    const result=await repoReview.generate({id:reviewId,onProgress:note});
    if(result.status==='NO_CHANGE'){
      // The model has not changed source; the advisory is NOT implementation verification.
      intelligence.recordNoChange(planId,taskId,result,projectPath,roots);
      note('AI reported NO_CHANGE. Running original, unchanged Node source and unit tests inside offline Docker as BASELINE-ONLY evidence. This does not establish that the requested functionality is complete.');
      const baseline=repoReview.baselineForLab(reviewId,roots);
      const report=await repoLab.verify(baseline,{onProgress:note});
      const pass=report.status==='PASS';
      activity.finish(jobId,pass?'NO_CHANGE':'HOLD',{
        disposition:pass?'BASELINE_TEST_PASS_NO_CHANGE':'BASELINE_TEST_HOLD_NO_CHANGE',proposalId:reviewId,
        message:pass?`AI NO_CHANGE; existing original Node tests PASS in an isolated baseline copy, NOT a verified feature change. Signed baseline report ${reviewId}.`:
          `AI NO_CHANGE but original baseline tests HOLD (${report.disposition}). No implementation was verified; inspect report ${reviewId}.`
      });
      audit.record('intelligence.unified_no_change',{planId,taskId:Number(taskId),reviewId,jobId,baselineStatus:report.status});
      return {state:pass?'NO_CHANGE_BASELINE_PASS':'NO_CHANGE_BASELINE_HOLD',reviewId,verified:false,tested:true,baselineOnly:true};
    }
    if(result.status!=='REVIEW_REQUIRED')throw Error('Local AI did not produce an eligible changed-code proposal.');
    const candidate=repoReview.candidateForLab(reviewId,roots);
    note('Valid source proposal generated. Running unchanged original unit tests inside restricted offline Docker; the original source is not executed.');
    const report=await repoLab.verify(candidate,{onProgress:note});
    if(report.status!=='PASS'){
      activity.finish(jobId,'HOLD',{
        disposition:report.disposition||'HOLD_TEST_FAILED',proposalId:reviewId,
        message:`Proposed source did NOT pass isolated checks (${report.disposition||'HOLD'}). Inspect report under review ${reviewId}. Original source unchanged.`
      });
      audit.record('intelligence.unified_test_hold',{planId,reviewId,disposition:report.disposition,jobId});
      return {state:'HOLD_TEST_FAILED',reviewId,verified:false,tested:true,disposition:report.disposition};
    }
    // Never trust just the executor return: read the independently HMAC-signed
    // report, then require the existing plan's full evidence/scope checks.
    const checked=repoLab.get(reviewId);
    intelligence.link(planId,taskId,repoReview.get(reviewId),checked,projectPath,roots);
    activity.finish(jobId,'PASS',{
      disposition:'SIGNED_ISOLATED_TEST_PASS',proposalId:reviewId,
      message:`Signed isolated test evidence PASS, task ${taskId} linked automatically; inspect review ${reviewId}. Combined plan verification remains separate.`
    });
    audit.record('intelligence.unified_verified',{planId,taskId:Number(taskId),reviewId,jobId});
    return {state:'VERIFIED',reviewId,verified:true,tested:true};
  }catch(e){
    activity.finish(jobId,'HOLD',{disposition:'HOLD_UNIFIED_WORKFLOW',proposalId:reviewId,message:'Unified workflow HOLD: '+String(e.message||e).slice(0,230)});
    try{audit.record('intelligence.unified_hold',{planId,reviewId,jobId})}catch{}
    return {state:'HOLD_UNIFIED_WORKFLOW',reviewId,verified:false,tested:false,reason:String(e.message||e).slice(0,230)};
  }
}
