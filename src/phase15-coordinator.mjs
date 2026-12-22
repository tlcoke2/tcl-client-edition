/** Phase 15: plan-wide source review coordination, never a write to the original project.
 * Each participating task must have its own signed passing offline lab report.
 * Combine only non-overlapping replacements whose *original* SHA-256 matches the plan.
 * Overlapping same-file changes cannot safely be composed: return HOLD, never guess.
 */
import {randomBytes,createHash} from 'node:crypto';
import {mapLocalProject} from './project-intelligence.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const allowed=/^[a-f0-9]{24}$/;
const fail=(code,details)=>{const error=new Error(details);error.code=code;throw error;};
function inspect(plan,projectPath,roots,readReview,readLab){
 if(!plan||!Array.isArray(plan.tasks)||!plan.tasks.length||plan.tasks.length>4||!plan.projectId)fail('HOLD_INVALID_PLAN','This plan cannot be verified as a bounded multi-step plan.');
 const current=mapLocalProject(projectPath,roots,{objective:plan.objective});
 if(current.sourceHash!==plan.sourceHash)fail('HOLD_PROJECT_DRIFT','Project source map changed since planning. Create a new plan; the original files have not been modified.');
 if(plan.truncated)fail('HOLD_PARTIAL_INVENTORY','The plan was generated from a truncated source inventory; cumulative integration requires a complete bounded inventory.');
 const byPath=new Map(current.inventory.map(x=>[x.path,x]));
 const counts=new Map();for(const task of plan.tasks)counts.set(task.sourcePath,(counts.get(task.sourcePath)||0)+1);
 const overlap=[...counts.entries()].filter(([,count])=>count>1).map(([sourcePath])=>sourcePath);
 if(overlap.length)fail('HOLD_OVERLAPPING_EDITS',`This plan assigns more than one task to ${overlap.join(', ')}. Independent full-file replacements cannot be combined. For an unverified plan, choose Consolidate overlapping tasks to create one source change and preserve the original plan.`);
 const changed=new Set(),items=[],reviews=[],advisoryNoChanges=[];
 for(const task of plan.tasks){
  if(task.state==='NO_CHANGE_REVIEWED'){
   if(!allowed.test(task.noChangeReviewId||''))fail('HOLD_NO_CHANGE_EVIDENCE',`Task ${task.id} has no recorded NO_CHANGE advisory.`);
   let advisory;try{advisory=readReview(task.noChangeReviewId)}catch(e){fail('HOLD_NO_CHANGE_EVIDENCE',`Task ${task.id} AI advisory cannot be read.`)}
   if(!advisory||advisory.id!==task.noChangeReviewId||advisory.status!=='NO_CHANGE'||advisory.projectId!==plan.projectId||!Array.isArray(advisory.files)||advisory.files.length!==1||advisory.files[0]!==task.sourcePath||!Array.isArray(advisory.changes)||advisory.changes.length||new Date(advisory.createdAt)<new Date(plan.createdAt))fail('HOLD_NO_CHANGE_EVIDENCE',`Task ${task.id} advisory does not match its plan.`);
   advisoryNoChanges.push(task.id);continue;
  }
  if(task.state!=='VERIFIED'||!allowed.test(task.reviewId||''))fail('HOLD_UNVERIFIED_TASK',`Task ${task.id} has no linked, passing isolated verification.`);
  if(task.dependsOn&&plan.tasks.some(x=>x.id===task.dependsOn&&!['VERIFIED','NO_CHANGE_REVIEWED'].includes(x.state)))fail('HOLD_DEPENDENCY',`Task ${task.id} depends on an unverified task.`);
  if(changed.has(task.sourcePath))fail('HOLD_OVERLAPPING_EDITS',`Multiple tasks modify ${task.sourcePath}. Independent full-file replacements cannot be merged safely. Re-plan as one combined source task or create a manual cumulative review; no automatic merge performed.`);
  changed.add(task.sourcePath);
  const source=byPath.get(task.sourcePath);
  if(!source||source.sha256!==task.sourceSha256)fail('HOLD_SOURCE_DRIFT',`Source for Task ${task.id} changed since planning.`);
  let review,lab;
  try{review=readReview(task.reviewId);lab=readLab(task.reviewId)}catch(e){fail('HOLD_REPORT_INTEGRITY',`Signed evidence for Task ${task.id} cannot be trusted: ${String(e.message||e).slice(0,120)}`)}
  if(!review||review.projectId!==plan.projectId||review.id!==task.reviewId||!['REVIEW_REQUIRED','EXPORTED_COPY'].includes(review.status)||!Array.isArray(review.files)||review.files.length!==1||review.files[0]!==task.sourcePath||new Date(review.createdAt)<new Date(plan.createdAt))fail('HOLD_REVIEW_SCOPE',`Task ${task.id} has no qualifying post-plan code review.`);
  if(!Array.isArray(review.changes)||review.changes.length!==1)fail('HOLD_REVIEW_SCOPE',`Task ${task.id} review must change one source file.`);
  const change=review.changes[0];
  if(change.path!==task.sourcePath||change.beforeSha256!==task.sourceSha256||typeof change.after!=='string'||hash(change.after)!==change.afterSha256)fail('HOLD_REVIEW_DRIFT',`Task ${task.id} proposed change no longer matches the original source and review hash.`);
  if(!lab||lab.reviewId!==review.id||lab.status!=='PASS'||lab.workspaceIntact!==true||lab.testsPreserved!==true||!Array.isArray(lab.changes)||lab.changes.length!==1||lab.changes[0].path!==change.path||lab.changes[0].beforeSha256!==change.beforeSha256||lab.changes[0].afterSha256!==change.afterSha256)fail('HOLD_SIGNED_TEST_EVIDENCE',`Task ${task.id} lacks a matching signed passing offline verification report.`);
  items.push({taskId:task.id,path:task.sourcePath,reviewId:review.id,beforeSha256:change.beforeSha256,afterSha256:change.afterSha256});reviews.push(change);
 }
 return {items,changes:reviews,advisoryNoChanges,sourceHash:current.sourceHash};
}
export function evaluateCoordinatedPlan({plan,projectPath,roots,readReview,readLab,readIntegration}={}){
 try{
  const checked=inspect(plan,projectPath,roots,readReview,readLab);
  let disposition=checked.items.length?'READY_FOR_INTEGRATION':'NO_CHANGE_REVIEWED',report=null;
  if(plan.integration){
   if(plan.integration.status==='RUNNING')disposition='RUNNING';
   else if(plan.integration.status==='INTERRUPTED')disposition='INTERRUPTED';
   else if(plan.integration.status==='HOLD')disposition='INTEGRATION_HOLD';
   else if(plan.integration.status==='PASS'){
    try{report=readIntegration?.(plan.integration.reviewId);if(!report||report.status!=='PASS'||report.reviewId!==plan.integration.reviewId||report.workspaceIntact!==true||report.testsPreserved!==true||JSON.stringify(report.changes)!==JSON.stringify(checked.items.map(x=>({path:x.path,beforeSha256:x.beforeSha256,afterSha256:x.afterSha256}))))fail('HOLD_REPORT_INTEGRITY','Coordinated test report no longer matches the plan or its signed evidence.');
     disposition='INTEGRATION_PASS';}
    catch(e){fail('HOLD_REPORT_INTEGRITY','Coordinated integration report failed validation: '+String(e.message||e).slice(0,130))}
   }
  }
  return {state:disposition,advisoryNoChanges:checked.advisoryNoChanges,ready:disposition==='READY_FOR_INTEGRATION'||disposition==='INTERRUPTED'||disposition==='INTEGRATION_HOLD',tasks:checked.items.length,files:checked.items.map(x=>x.path),reports:checked.items.map(x=>x.reviewId),integrationReviewId:plan.integration?.reviewId||null,integrationDisposition:report?.disposition||plan.integration?.disposition||null,warning:'Only offline Node syntax and existing unit tests can be verified; successful checks do not imply deployable or clinically validated code. Original project remains read-only.'};
 }catch(error){return {state:error.code||'HOLD_COORDINATION',ready:false,tasks:plan?.tasks?.length||0,files:[],reports:[],reason:String(error.message||error).slice(0,450),integrationReviewId:plan?.integration?.reviewId||null};}
}
export function createCoordinatedCandidate({plan,projectPath,roots,readReview,readLab}={}){
 const checked=inspect(plan,projectPath,roots,readReview,readLab);
 if(!checked.items.length)fail('NO_CHANGE_REVIEWED','No changed code exists to integration-test; the model advisory is not a test result.');
 return {id:randomBytes(12).toString('hex'),projectPath,projectName:'Phase15 isolated plan '+plan.id.slice(0,10),projectId:plan.projectId,changes:checked.changes,scope:{planId:plan.id,sourceHash:checked.sourceHash,items:checked.items}};
}
