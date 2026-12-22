/** Phase 19: human-facing verified-code review and explicit OFFLINE export only.
 * No write to registered project, Git, external service or release channel.
 * Every claim of integration PASS is revalidated against signed local reports.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {enforceTrustedRoot} from './core.mjs';
import {evaluateCoordinatedPlan} from './phase15-coordinator.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const SAFE_ID=/^[a-f0-9]{24}$/;
const secret=/-----BEGIN [^-]*PRIVATE KEY-----|\b(?:sk-proj-|gh[pousr]_|xox[baprs]-)[A-Za-z0-9_\-]{8,}|\b(?:api_key|client_secret|private_key|jwt_secret|database_url)\s*[:=]\s*['"][^'"\n]{8,}['"]/i;
function hold(message){const e=new Error(message);e.statusCode=409;throw e}
function safeRel(rel){return typeof rel==='string'&&rel.length<=180&&!rel.includes('\\')&&!rel.startsWith('/')&&/\.(?:js|mjs|cjs)$/i.test(rel)&&rel.split('/').every(s=>s&&s!=='.'&&s!=='..'&&!s.startsWith('.'))}
function originalContent(projectPath,roots,rel,expected){
 if(!safeRel(rel))hold('Unsafe or unsupported source path in reviewed evidence.');
 const root=enforceTrustedRoot(projectPath,roots);let target=root;
 for(const segment of rel.split('/')){target=path.join(target,segment);let stat;try{stat=fs.lstatSync(target)}catch{hold('Source file missing; fresh review required.')}
  if(stat.isSymbolicLink())hold('Linked source path forbidden.');}
 if(!fs.statSync(target).isFile())hold('Original implementation not a regular file.');
 const bytes=fs.readFileSync(target);if(bytes.length>15_000||hash(bytes)!==expected)hold('Original source changed since verification; candidate export denied.');
 const value=new TextDecoder('utf-8',{fatal:true}).decode(bytes);if(value.includes('\0')||secret.test(value))hold('Original source is not eligible for a safe offline export.');
 return value;
}

/** Bounded *complete* line diff when within the preview limit. No HTML involved. */
export function generateReviewDiff(original,updated,{maxLines=210,maxChars=7500}={}){
 if(original===updated)return {text:'(No code change)',complete:true};
 const a=original.split(/\r?\n/),b=updated.split(/\r?\n/);
 if(a.length>maxLines||b.length>maxLines){
  const msg=`EXCERPT ONLY — full source exceeds ${maxLines} lines; download explicitly approved JSON to inspect all source.\n\nORIGINAL (first 1600 chars):\n${original.slice(0,1600)}\n\nPROPOSED (first 1600 chars):\n${updated.slice(0,1600)}`;
  return {text:msg,complete:false};
 }
 const n=a.length,m=b.length,table=Array.from({length:n+1},()=>new Uint16Array(m+1));
 for(let i=n-1;i>=0;i--)for(let j=m-1;j>=0;j--)table[i][j]=a[i]===b[j]?table[i+1][j+1]+1:Math.max(table[i+1][j],table[i][j+1]);
 const lines=['--- original','+++ proposed'];let i=0,j=0;
 while(i<n||j<m){
  if(i<n&&j<m&&a[i]===b[j]){lines.push(' '+a[i]);i++;j++;}
  else if(j<m&&(i===n||table[i][j+1]>=table[i+1][j])){lines.push('+'+b[j]);j++;}
  else {lines.push('-'+a[i]);i++;}
 }
 const text=lines.join('\n');return text.length>maxChars?{text:text.slice(0,maxChars)+'\n[DIFF PREVIEW TRUNCATED — EXPORT TO INSPECT FULL SOURCE]',complete:false}:{text,complete:true};
}

function verifiedMission({mission,plan,project,roots,repoReview,repoLab}){
 if(!mission||!plan||!project||!SAFE_ID.test(mission.id||'')||mission.status!=='INTEGRATION_PASS')hold('No passing changed-code integration for this mission. NO_CHANGE or baseline-only results cannot be exported as implemented features.');
 if(mission.planId!==plan.id||mission.projectId!==project.id||plan.projectId!==project.id||plan.integration?.status!=='PASS')hold('Mission, project and plan integration do not match.');
 const coordination=evaluateCoordinatedPlan({plan,projectPath:project.path,roots,readReview:id=>repoReview.forVerification(id),readLab:id=>repoLab.get(id),readIntegration:id=>repoLab.get(id)});
 if(coordination.state!=='INTEGRATION_PASS')hold('Signed combined verification not currently valid: '+(coordination.reason||coordination.state));
 const integration=repoLab.get(plan.integration.reviewId);
 if(!integration||integration.status!=='PASS'||integration.mode!=='CODE_CHANGE'||integration.testsPreserved!==true||integration.workspaceIntact!==true||!Number.isInteger(integration.testsDiscovered)||integration.testsDiscovered<1)hold('Combined signed test report lacks required passing evidence.');
 const files=[];
 for(const task of plan.tasks){
  if(task.state!=='VERIFIED')continue;
  const review=repoReview.forVerification(task.reviewId),report=repoLab.get(task.reviewId);
  if(!review||!report||report.status!=='PASS'||report.mode!=='CODE_CHANGE'||report.workspaceIntact!==true||report.testsPreserved!==true||!(report.testsDiscovered>0))hold('Task does not have verified modified-code evidence.');
  if(!Array.isArray(review.changes)||review.changes.length!==1)hold('Review must contain exactly one changed implementation.');
  const c=review.changes[0];if(c.path!==task.sourcePath||c.beforeSha256!==task.sourceSha256||!safeRel(c.path)||typeof c.after!=='string'||Buffer.byteLength(c.after)>10_000||c.after.includes('\0')||secret.test(c.after)||hash(c.after)!==c.afterSha256)hold('Candidate code failed original hash, scope or security checks.');
  const before=originalContent(project.path,roots,c.path,c.beforeSha256);
  files.push({path:c.path,beforeSha256:c.beforeSha256,afterSha256:c.afterSha256,original:before,proposed:c.after,
   reviewId:review.id,testEvidence:{disposition:report.disposition,testsDiscovered:report.testsDiscovered,testsPreserved:true,workspaceIntact:true}});
 }
 if(!files.length||files.length>4||files.length!==coordination.tasks)hold('No qualifying changed-code source or verified task-count mismatch.');
 const expected=integration.changes||[];
 if(expected.length!==files.length||files.some(x=>!expected.some(t=>t.path===x.path&&t.beforeSha256===x.beforeSha256&&t.afterSha256===x.afterSha256)))hold('Combined signed report does not match exported source hashes.');
 return {files,coordination,integration};
}

export function missionApprovalPreview(input){
 const {mission}=input;
 if(!mission)throw Error('Mission not found.');
 if(mission.status!=='INTEGRATION_PASS')return {eligible:false,missionId:mission.id,status:mission.status,reason:mission.status==='NO_CHANGE_ONLY'?'AI suggested no code change. Baseline tests may have passed, but no implementation was verified.':'A fully verified changed-code integration is required before exporting a candidate.',files:[],notice:'No original repository files changed.'};
 try{
  const verified=verifiedMission(input);
  return {eligible:true,missionId:mission.id,status:'APPROVAL_READY',planId:input.plan.id,
   files:verified.files.map(f=>({path:f.path,beforeSha256:f.beforeSha256,afterSha256:f.afterSha256,reviewId:f.reviewId,testEvidence:f.testEvidence,diff:generateReviewDiff(f.original,f.proposed)})),
   integration:{reviewId:verified.integration.reviewId,status:verified.integration.status,disposition:verified.integration.disposition,testsDiscovered:verified.integration.testsDiscovered,testsPreserved:true,workspaceIntact:true},
   notice:'OFFLINE REVIEW ONLY. Revalidated signed local tests and source hashes. Passing existing tests does not prove complete requirements, security or clinical readiness. No apply, merge, push or deploy.'};
 }catch(e){return {eligible:false,missionId:mission.id,status:'HOLD_REVIEW_EVIDENCE',reason:String(e.message||e).slice(0,420),files:[],notice:'No candidate can be exported until fresh signed verification passes.'};}
}

export function createOfflineCandidatePacket(input){
 const {mission,plan,project}=input,verified=verifiedMission(input);
 const packet={kind:'TCL_OFFLINE_REVIEW_CANDIDATE',schemaVersion:1,scope:'LOCAL_REVIEW_ONLY_NO_AUTOMATIC_APPLY',generatedAt:new Date().toISOString(),
  missionId:mission.id,projectId:project.id,planId:plan.id,objective:mission.objective,
  integration:{reviewId:verified.integration.reviewId,status:verified.integration.status,disposition:verified.integration.disposition,testsDiscovered:verified.integration.testsDiscovered,testsPreserved:true,workspaceIntact:true},
  files:verified.files.map(f=>({path:f.path,beforeSha256:f.beforeSha256,afterSha256:f.afterSha256,reviewId:f.reviewId,source:f.proposed,testEvidence:f.testEvidence})),
  restrictions:'Proposed source for separate manual review; NOT a publisher-signed release, Git commit, merge approval, clinical acceptance or deployment authorisation. Verify hashes again before any application.'};
 return {...packet,sha256:hash(JSON.stringify(packet))};
}

/** Server-internal only: provides full source after rechecking signed lab evidence. */
export function verifiedChangedSourceForHandoff(input){return verifiedMission(input).files;}
