/** TCL v0.198.0 — Phase 189: GitHub connector (REST v3, fine-grained token).
 * Repository check/creation, branch creation, exact-tree commits through the Git
 * Data API (no git binary, no credentials on disk), pull requests, commit
 * statuses, check-run polling, guarded merge and optional branch protection.
 * Every pushed tree is read back and compared blob-by-blob with what TCL verified.
 */
import {createHash} from 'node:crypto';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const API='https://api.github.com';
export const OWNER=/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
export const REPO=/^(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/;
export const BRANCH=/^(?!\/)(?!.*(?:\.\.|\/\/|@\{|\.lock$|\/$))[A-Za-z0-9._\/-]{1,100}$/;
export const SHA=/^[a-f0-9]{40}$/;
export const STATUS_STATES=Object.freeze(['pending','success','failure','error']);
/** The SHA-1 git assigns a blob — lets TCL prove the pushed bytes are the verified bytes. */
export function gitBlobSha(content){const b=Buffer.isBuffer(content)?content:Buffer.from(String(content),'utf8');return createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex')}

export function createGitHub({http,getToken,owner,repo}){
 if(!OWNER.test(String(owner||'')))throw hold('GitHub owner name is not valid.',400);
 if(!REPO.test(String(repo||'')))throw hold('GitHub repository name is not valid.',400);
 const base=`${API}/repos/${owner}/${repo}`;
 const token=()=>{const t=getToken('github');if(!t)throw hold('GitHub token is not configured. Run: node Manage-TCL-Deploy-Keys.mjs github store');return t};
 const H={Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'};
 const call=(path,o={})=>http.request('github',path.startsWith('http')?path:base+path,{...o,headers:{...H,...(o.headers||{})},token:token()});
 const branchOk=b=>{if(!BRANCH.test(String(b||'')))throw hold('Branch name is not valid: '+String(b).slice(0,60),400);return b};

 async function info(){
  const r=await call('',{okStatuses:[200,404]});
  if(r.status===404)return {exists:false,owner,repo};
  const j=r.json;return {exists:true,owner,repo,private:!!j.private,defaultBranch:j.default_branch,htmlUrl:j.html_url,empty:j.size===0,
   permissions:j.permissions?{admin:!!j.permissions.admin,push:!!j.permissions.push,pull:!!j.permissions.pull}:null,archived:!!j.archived};
 }
 async function whoami(){const r=await call(`${API}/user`);return {login:r.json.login,type:r.json.type}}
 async function createRepository({description='Created by TCL Engineering Platform'}={}){
  const me=await whoami();
  const path=me.login.toLowerCase()===owner.toLowerCase()?`${API}/user/repos`:`${API}/orgs/${owner}/repos`;
  const r=await call(path,{method:'POST',body:{name:repo,private:true,auto_init:true,description:String(description).slice(0,200),has_wiki:false,has_projects:false},okStatuses:[201]});
  return {created:true,private:r.json.private,htmlUrl:r.json.html_url,defaultBranch:r.json.default_branch};
 }
 async function refSha(branch){
  branchOk(branch);
  const r=await call('/git/ref/heads/'+branch.split('/').map(encodeURIComponent).join('/'),{okStatuses:[200,404,409]});
  if(r.status!==200)return null;const o=r.json?.object;return o&&SHA.test(o.sha)?o.sha:null;
 }
 async function initialiseEmpty(branch){
  // The Git Data API cannot write to a repository with no commits; seed it once.
  await call('/contents/README.md',{method:'PUT',body:{message:'Initialise repository (TCL)',content:Buffer.from('# '+repo+'\n\nManaged by the TCL Engineering Platform.\n').toString('base64'),branch},okStatuses:[201,200]});
  return refSha(branch);
 }
 async function treeOf(treeSha){
  const r=await call('/git/trees/'+treeSha+'?recursive=1');
  if(r.json.truncated)throw hold('Repository tree too large to verify.');
  return Object.fromEntries((r.json.tree||[]).filter(e=>e.type==='blob').map(e=>[e.path,e.sha]));
 }
 /** Commits exactly `files` (a full tree, nothing inherited) on top of baseBranch, onto `branch`. */
 async function commitTree({files,branch,baseBranch,message,limit=4}){
  branchOk(branch);branchOk(baseBranch);
  const names=Object.keys(files).sort();if(!names.length||names.length>400)throw hold('Commit needs 1–400 files.',400);
  for(const n of names)if(!/^(?!\/)(?!.*(?:^|\/)\.\.?(?:\/|$))[A-Za-z0-9._@()+\/-]{1,200}$/.test(n)||n.startsWith('.git/'))throw hold('Unsafe repository path: '+n.slice(0,80),400);
  let parent=await refSha(baseBranch);
  if(!parent){const i=await info();if(i.exists&&(i.empty||!(await refSha(i.defaultBranch||baseBranch))))parent=await initialiseEmpty(baseBranch);}
  if(!parent)throw hold('Base branch '+baseBranch+' was not found in '+owner+'/'+repo+'.',404);
  const expected={};const entries=[];let i=0;
  async function worker(){while(i<names.length){const n=names[i++];const buf=Buffer.isBuffer(files[n])?files[n]:Buffer.from(String(files[n]),'utf8');
   expected[n]=gitBlobSha(buf);
   const r=await call('/git/blobs',{method:'POST',body:{content:buf.toString('base64'),encoding:'base64'},okStatuses:[201]});
   if(r.json.sha!==expected[n])throw hold('GitHub stored a different blob for '+n+' — push aborted.');
   entries.push({path:n,mode:'100644',type:'blob',sha:r.json.sha})}}
  await Promise.all(Array.from({length:Math.min(limit,names.length)},worker));
  entries.sort((a,b)=>a.path.localeCompare(b.path));
  const tree=await call('/git/trees',{method:'POST',body:{tree:entries},okStatuses:[201]});
  const commit=await call('/git/commits',{method:'POST',body:{message:String(message).slice(0,2000),tree:tree.json.sha,parents:[parent]},okStatuses:[201]});
  const sha=commit.json.sha;
  const existing=await refSha(branch);
  if(existing){
   const c=await call('/git/commits/'+existing);
   if(c.json.tree?.sha!==tree.json.sha)throw hold('Branch '+branch+' already exists with different content. Nothing was overwritten.');
   return {commitSha:existing,treeSha:tree.json.sha,parentSha:parent,reused:true,files:names.length};
  }
  await call('/git/refs',{method:'POST',body:{ref:'refs/heads/'+branch,sha},okStatuses:[201]});
  const remote=await treeOf(tree.json.sha);
  const diff=names.filter(n=>remote[n]!==expected[n]).concat(Object.keys(remote).filter(n=>!(n in expected)));
  if(diff.length)throw hold('Pushed tree does not match the verified files ('+diff.slice(0,3).join(', ')+').');
  return {commitSha:sha,treeSha:tree.json.sha,parentSha:parent,reused:false,files:names.length};
 }
 async function createBranch(branch,fromSha){branchOk(branch);if(!SHA.test(fromSha))throw hold('Invalid commit.',400);
  if(await refSha(branch))return {created:false};await call('/git/refs',{method:'POST',body:{ref:'refs/heads/'+branch,sha:fromSha},okStatuses:[201]});return {created:true}}
 async function openPullRequest({head,base:b,title,body}){
  branchOk(head);branchOk(b);
  const list=await call('/pulls?state=open&head='+encodeURIComponent(owner+':'+head)+'&base='+encodeURIComponent(b));
  const found=(list.json||[])[0];if(found)return {number:found.number,url:found.html_url,headSha:found.head?.sha,reused:true};
  const r=await call('/pulls',{method:'POST',body:{head,base:b,title:String(title).slice(0,250),body:String(body).slice(0,60_000),maintainer_can_modify:false},okStatuses:[201]});
  return {number:r.json.number,url:r.json.html_url,headSha:r.json.head?.sha,reused:false};
 }
 async function pull(number){const r=await call('/pulls/'+Number(number));const j=r.json;
  return {number:j.number,state:j.state,merged:!!j.merged,mergeable:j.mergeable,mergeableState:j.mergeable_state,headSha:j.head?.sha,headRef:j.head?.ref,baseRef:j.base?.ref,mergeCommitSha:j.merge_commit_sha,url:j.html_url}}
 async function setStatus(sha,{state,context,description,targetUrl=null}){
  if(!SHA.test(sha))throw hold('Invalid commit.',400);if(!STATUS_STATES.includes(state))throw hold('Invalid status state.',400);
  if(!/^[a-z0-9][a-z0-9/_.-]{1,60}$/.test(context))throw hold('Invalid status context.',400);
  await call('/statuses/'+sha,{method:'POST',body:{state,context,description:String(description||'').slice(0,140),...(targetUrl?{target_url:targetUrl}:{})},okStatuses:[201]});
  return {state,context};
 }
 /** Summarises GitHub Actions check runs and commit statuses for one commit. */
 async function checks(sha,{ignoreContexts=[]}={}){
  if(!SHA.test(sha))throw hold('Invalid commit.',400);
  const [cr,st]=await Promise.all([call('/commits/'+sha+'/check-runs?per_page=100'),call('/commits/'+sha+'/status')]);
  const runs=(cr.json.check_runs||[]).map(c=>({name:String(c.name).slice(0,80),status:c.status,conclusion:c.conclusion,url:c.html_url||null}));
  const statuses=(st.json.statuses||[]).filter(s=>!ignoreContexts.includes(s.context)).map(s=>({name:s.context,status:s.state==='pending'?'in_progress':'completed',conclusion:s.state==='success'?'success':s.state==='pending'?null:'failure'}));
  const all=[...runs,...statuses];
  const good=new Set(['success','neutral','skipped']);
  const pending=all.filter(c=>c.status!=='completed').length,failed=all.filter(c=>c.status==='completed'&&!good.has(c.conclusion));
  return {total:all.length,pending,failed:failed.map(f=>f.name+' ('+f.conclusion+')'),passed:all.length-pending-failed.length,runs:all,
   state:failed.length?'failure':pending?'pending':all.length?'success':'none'};
 }
 async function commitTreeSha(sha){if(!SHA.test(sha))throw hold('Invalid commit.',400);const r=await call('/git/commits/'+sha);return r.json.tree?.sha||null}
 /** Merges only if the PR head is still the exact commit TCL tested. */
 async function merge(number,{sha,title}){
  if(!SHA.test(sha))throw hold('Invalid commit.',400);
  const r=await call('/pulls/'+Number(number)+'/merge',{method:'PUT',body:{sha,merge_method:'merge',commit_title:String(title||'').slice(0,200)},okStatuses:[200,405,409]});
  if(r.status!==200)throw hold('GitHub refused the merge: '+String(r.json?.message||'not mergeable').slice(0,160));
  return {merged:!!r.json.merged,sha:r.json.sha};
 }
 async function protectBranch(branch,contexts){
  branchOk(branch);
  await call('/branches/'+encodeURIComponent(branch)+'/protection',{method:'PUT',body:{required_status_checks:{strict:true,contexts:contexts.slice(0,20)},enforce_admins:true,
   required_pull_request_reviews:null,restrictions:null,allow_force_pushes:false,allow_deletions:false,required_linear_history:false,required_conversation_resolution:false},okStatuses:[200]});
  return {protected:true,contexts};
 }
 return {owner,repo,slug:owner+'/'+repo,info,whoami,createRepository,refSha,commitTree,createBranch,openPullRequest,pull,setStatus,checks,commitTreeSha,merge,protectBranch,treeOf};
}
