/** Phases 21/22: local GitHub PR *preparation*, not an API write or git action.
 * Calls the Phase 19 signed-evidence gate anew before exporting any source.
 * The portable digest detects accidental changes, not independently trusted provenance.
 */
import {createHash} from 'node:crypto';
import {createOfflineCandidatePacket,verifiedChangedSourceForHandoff} from './phase19-review-packet.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');
const simplePath=/^[A-Za-z0-9_@()+.\/-]{1,180}$/;
function assertPath(p){if(typeof p!=='string'||!simplePath.test(p)||p.startsWith('/')||p.includes('\\')||p.split('/').some(x=>!x||x==='.'||x==='..'||x.startsWith('.')))throw Error('HOLD: Git patch export requires safe simple relative source paths; rename or review this file manually.');}
function fileLines(src){const lines=src.split('\n');const ends=src.endsWith('\n');if(ends)lines.pop();return {lines,ends};}
function bodyFor(label,src){const x=fileLines(src);let result='';for(let i=0;i<x.lines.length;i++){result+=label+x.lines[i]+'\n';if(i===x.lines.length-1&&!x.ends)result+='\\ No newline at end of file\n';}return result;}
export function fullFileGitPatch(items){
 if(!Array.isArray(items)||!items.length||items.length>4)throw Error('One to four complete reviewed files required.');
 const seen=new Set();let result='';
 for(const x of items){assertPath(x.path);if(seen.has(x.path))throw Error('Duplicate file in patch.');seen.add(x.path);
  if(typeof x.original!=='string'||typeof x.proposed!=='string'||x.original===x.proposed)throw Error('Patch requires an actual implementation change.');
  if(x.original.includes('\0')||x.proposed.includes('\0'))throw Error('Binary code not allowed in patch.');
  const a=fileLines(x.original),b=fileLines(x.proposed);
  result+=`diff --git a/${x.path} b/${x.path}\n--- a/${x.path}\n+++ b/${x.path}\n@@ -${a.lines.length?'1':'0'},${a.lines.length} +${b.lines.length?'1':'0'},${b.lines.length} @@\n`;
  result+=bodyFor('-',x.original)+bodyFor('+',x.proposed);
 }
 if(Buffer.byteLength(result)>130_000)throw Error('Patch too large for bounded review export.');
 return result;
}
export function makeGitHubHandoff(input){
 const packet=createOfflineCandidatePacket(input); // signed report + present source drift revalidated
 const {mission,project}=input;
 const enriched=verifiedChangedSourceForHandoff(input).map(f=>({path:f.path,original:f.original,proposed:f.proposed,beforeSha256:f.beforeSha256,afterSha256:f.afterSha256}));
 // Recheck original values after reading; explicitly reject scope and changed originals.
 for(const f of enriched){assertPath(f.path);if(sha(f.original)!==f.beforeSha256||sha(f.proposed)!==f.afterSha256)throw Error('Verified source hash mismatch; abort Git handoff.');}
 const patch=fullFileGitPatch(enriched);
 const title='Review: '+String(mission.objective||'verified local change').replace(/[\r\n\t]+/g,' ').slice(0,110);
 const draftBody=`## Scope\n${String(mission.objective||'Reviewed local change').replace(/[\r\n]+/g,' ').slice(0,500)}\n\n## Changed files\n${enriched.map(f=>'- '+f.path).join('\n')}\n\n## Local test evidence\n- Individually signed Node lab reports: ${enriched.length}\n- Signed combined report: ${packet.integration.reviewId} (${packet.integration.status})\n- Existing Node test files: ${packet.integration.testsDiscovered}\n\n## Mandatory manual review\n- Check full patch with git apply --check on a clean, separate repository clone.\n- Execute application-specific CI, security checks, and acceptance tests.\n- Select the correct repository, base branch, reviewers and privacy classification.\n- This is NOT a GitHub PR, production clearance, publisher signature or clinical sign-off.\n`;
 const obj={kind:'TCL_OFFLINE_GITHUB_PR_HANDOFF',schemaVersion:1,sourcePacketSha256:packet.sha256,missionId:mission.id,projectId:project.id,planId:packet.planId,
  target:'USER_SELECTED_REPOSITORY_AND_BASE',suggestedBranch:'tcl/review-'+mission.id.slice(0,12),title,body:draftBody,
  integration:{...packet.integration},files:enriched,patch,patchSha256:sha(patch),
  nextAction:'Verify portable SHA-256, inspect the full patch, use git apply --check in an authorised disposable clone, then create a human-reviewed branch/PR using your normal GitHub process.',
  notice:'LOCAL ONLY. No GitHub API calls, push, commits, original repository writes, merges, deployment, code-signing or clinical approval. Source and patch are sensitive business IP. The SHA-256 below is an integrity checksum, NOT a trusted digital signature.'};
 return {...obj,sha256:sha(JSON.stringify(obj))};
}
export function verifyPortableGitHubHandoff(data){
 const checks=[],add=(name,ok)=>checks.push({name,ok});
 if(!data||typeof data!=='object'||Array.isArray(data))return {ok:false,checks:[{name:'JSON_OBJECT',ok:false}]};
 const {sha256:signature,...rest}=data;
 add('BUNDLE_SHA256',typeof signature==='string'&&/^[a-f0-9]{64}$/.test(signature)&&sha(JSON.stringify(rest))===signature);
 add('KIND_AND_SCOPE',data.kind==='TCL_OFFLINE_GITHUB_PR_HANDOFF'&&data.schemaVersion===1&&data.target==='USER_SELECTED_REPOSITORY_AND_BASE');
 add('PATCH_SHA256',typeof data.patch==='string'&&typeof data.patchSha256==='string'&&sha(data.patch)===data.patchSha256);
 let validFiles=false,consistent=false;
 try{
  validFiles=Array.isArray(data.files)&&data.files.length>=1&&data.files.length<=4&&data.files.every(f=>{
   assertPath(f.path);return typeof f.original==='string'&&typeof f.proposed==='string'&&sha(f.original)===f.beforeSha256&&sha(f.proposed)===f.afterSha256&&f.original!==f.proposed;
  });
  if(validFiles)consistent=fullFileGitPatch(data.files)===data.patch;
 }catch{}
 add('FILE_SHA256',validFiles);add('PATCH_MATCHES_SOURCE',consistent);
 return {ok:checks.every(x=>x.ok),checks,notice:'Local digest checks prove internal consistency only, not source authenticity or GitHub approval. Verify signed lab reports on the originating workstation.'};
}
