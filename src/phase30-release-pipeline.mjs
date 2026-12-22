/** Phases 28-30: immutable local website QA, imported authorised passive ZAP
 * evidence, and explicitly approved GitHub *preview branch* staging. No active
 * scan, public Pages configuration, production repo mutation or auto-deploy.
 */
import {createHash} from 'node:crypto';
import path from 'node:path';
import {auditGeneratedWebsite} from './phase26-web-platform.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');
const trim=(x,n=140)=>String(x??'').replace(/[\u0000-\u001f\u007f]/g,' ').trim().slice(0,n);
const qaPages=['index.html','services/index.html','about/index.html','contact/index.html','privacy/index.html'];
function validSource(revision){
 if(!revision||!revision.files||!revision.manifest||!revision.manifest.files||revision.audit?.status!=='PASS')throw Error('Verified website revision is required.');
 if(auditGeneratedWebsite(revision.files).status!=='PASS')throw Error('Website static source security HOLD.');
 let embedded;try{embedded=JSON.parse(revision.files['SITE_MANIFEST.json'])}catch{throw Error('Website embedded manifest unreadable.')}
 if(JSON.stringify(embedded)!==JSON.stringify(revision.manifest))throw Error('Website embedded manifest integrity HOLD.');
 const manifest=revision.manifest.files;
 for(const [name,expected] of Object.entries(manifest)){
  if(!Object.hasOwn(revision.files,name)||!/^[a-f0-9]{64}$/.test(expected)||sha(Buffer.from(revision.files[name]))!==expected)throw Error('Website manifest integrity HOLD: '+name);
 }
 if(Object.keys(revision.files).length!==Object.keys(manifest).length+1||!revision.files['SITE_MANIFEST.json'])throw Error('Untracked website files or missing manifest.');
 if(qaPages.some(p=>!Object.hasOwn(revision.files,p)))throw Error('Required website page missing.');
 return true;
}
function resolveLink(page,href){
 if(/^(?:mailto:|tel:|#)/i.test(href))return null;
 if(/^(?:https?:|data:|javascript:|\/\/)/i.test(href))throw Error('External or executable navigation is not allowed: '+page);
 if(/[?#\\\u0000]/.test(href)||href.startsWith('/'))throw Error('Non-portable internal link: '+page);
 let target=path.posix.normalize(path.posix.join(path.posix.dirname(page),href||'./'));
 if(target==='.'||target==='./'||target.endsWith('/'))target=target==='.'||target==='./'?'index.html':target+'index.html';
 if(target.startsWith('./'))target=target.slice(2);
 if(target.startsWith('../')||target.startsWith('/')||target==='..')throw Error('Path traversal in website link: '+page);
 return target;
}
export function inspectWebsiteRelease(revision){
 validSource(revision);
 const issues=[],checks=[];
 const add=(id,kind,detail)=>{checks.push({id,status:kind,detail});if(kind==='HOLD')issues.push(id)};
 for(const page of qaPages){
  const html=revision.files[page];
  const heading=(html.match(/<h1(?:\s[^>]*)?>/gi)||[]).length;
  add('H1_'+page,heading===1?'PASS':'HOLD',`Expected one main heading, got ${heading}.`);
  add('LANG_'+page,/<html\s+lang="[a-z]{2}(?:-[A-Za-z]{2})?"/.test(html)?'PASS':'HOLD','Root language declared.');
  const hrefs=[...html.matchAll(/<a\s+[^>]*href="([^"]*)"/g)].map(m=>m[1]);
  for(const href of hrefs){
   try{const link=resolveLink(page,href);if(link&&!Object.hasOwn(revision.files,link))add('BROKEN_LINK_'+page,'HOLD','Missing local link '+link);}
   catch(e){add('UNSAFE_LINK_'+page,'HOLD',e.message)}
  }
  const assets=[...html.matchAll(/\bsrc="([^"]*)"/g)].map(m=>m[1]);
  if(assets.length)add('EXTERNAL_ASSET_'+page,'HOLD','Generated static pages should not load resources without explicit review.');
  if(/<form\b/i.test(html))add('UNREVIEWED_FORM_'+page,'HOLD','Static site may not contain a collecting form.');
  add('NAV_'+page,hrefs.some(x=>x.endsWith('contact/'))?'PASS':'HOLD','Contact route present in navigation.');
 }
 add('RESPONSIVE_CSS',/@media\(max-width:800px\)/.test(revision.files['styles.css']||'')?'PASS':'HOLD','Responsive breakpoint retained.');
 add('NO_REMOTE_CSS',!/@import\s|url\(\s*['"]?https?:/i.test(revision.files['styles.css']||'')?'PASS':'HOLD','No remote CSS dependencies.');
 add('PRIVACY_TEMPLATE','REVIEW','Privacy wording is a legal review placeholder and MUST be replaced before launch.');
 add('ACCESSIBILITY_MANUAL','REVIEW','Keyboard, screen-reader and contrast checks require real-browser testing.');
 add('PRODUCTION_HEADERS','REVIEW','Provider must enforce appropriate HTTP security headers; GitHub Pages ignores _headers.');
 return {kind:'TCL_WEBSITE_RELEASE_QA',status:issues.length?'HOLD':'PASS',releaseDisposition:issues.length?'BLOCKED':'MANUAL_APPROVAL_REQUIRED',checkedAt:new Date().toISOString(),manifestSha256:sha(revision.files['SITE_MANIFEST.json']),siteFileCount:Object.keys(revision.files).length,checks,holdReasons:issues,limitations:['Static file and link checks only; not an accessibility audit, penetration test or supply-chain scan.','No live domain, GitHub branch, Pages build or hosting headers were tested.','Production publication requires owner approval, destination verification and manual legal/content review.']};
}
export function reviewZapPassiveEvidence(raw,{consent,confirmation}={}){
 if(consent!==true||confirmation!=='I AM AUTHORISED TO REVIEW THIS ZAP REPORT')throw Error('Explicit authorisation to review third-party scan evidence is required.');
 if(typeof raw!=='string'||raw.length<12||raw.length>350000)throw Error('ZAP JSON input must be 12 to 350000 characters.');
 let parsed;try{parsed=JSON.parse(raw)}catch{throw Error('Invalid ZAP JSON report.');}
 if(!parsed||!Array.isArray(parsed.site)||parsed.site.length<1||parsed.site.length>4)throw Error('Expected ZAP baseline JSON with a bounded site array.');
 const totals={high:0,medium:0,low:0,informational:0};const findings=[];
 for(const site of parsed.site){
  if(!Array.isArray(site.alerts)||site.alerts.length>120)throw Error('ZAP report alerts array missing or excessive.');
  for(const a of site.alerts){
   if(!a||!['0','1','2','3'].includes(String(a.riskcode))||!/^\d{3,8}$/.test(String(a.pluginid??'')))throw Error('Invalid ZAP alert structure.');
   const level={0:'informational',1:'low',2:'medium',3:'high'}[a.riskcode];totals[level]++;
   const ids=Array.isArray(a.instances)?a.instances.length:0;
   findings.push({ruleId:String(a.pluginid),risk:level,name:trim(a.name,120),description:trim(a.desc,200),instances:Math.min(ids,1000)});
  }
 }
 findings.sort((a,b)=>({high:0,medium:1,low:2,informational:3}[a.risk]-{high:0,medium:1,low:2,informational:3}[b.risk]));
 return {kind:'IMPORTED_ZAP_BASELINE_JSON',sha256:sha(raw),reviewedAt:new Date().toISOString(),outcome:totals.high?'HIGH_RISK_FINDINGS_TO_TRIAGE':totals.medium?'MEDIUM_FINDINGS_TO_TRIAGE':'NO_HIGH_OR_MEDIUM_ALERTS_IN_IMPORT',totals,findings:findings.slice(0,100),notice:'This is an offline interpretation of a supplied report; TCL performed NO scan and cannot authenticate the source, scope or completeness of the report. ZAP baseline includes passive analysis and limited crawling of the authorised target. Findings require human validation.'};
}
const repoRx=/^[A-Za-z0-9_.-]{1,100}$/;
export function prepareGithubPreviewPlan(revision,{siteId,version,owner,repo,allowlist}={}){
 const qa=inspectWebsiteRelease(revision);if(qa.status!=='PASS')throw Error('Website release QA HOLD.');
 if(!repoRx.test(owner||'')||!repoRx.test(repo||'')||owner==='.'||repo==='.'||owner==='..'||repo==='..'||repo.endsWith('.git'))throw Error('Valid GitHub owner/repository required.');
 if(!/^[a-f0-9]{24}$/.test(siteId||'')||!Number.isInteger(version)||version<1||version>10000)throw Error('Invalid website revision identity.');
 const key=(owner+'/'+repo).toLowerCase();if(!Array.isArray(allowlist)||!allowlist.some(x=>x.toLowerCase()===key))throw Error('GitHub repository not on local staging allowlist.');
 const branch='tcl-web-preview-'+siteId.slice(0,12)+'-r'+version;
 const files=Object.entries(revision.files).filter(([p])=>p!=='SITE_MANIFEST.json').sort(([a],[b])=>a.localeCompare(b));
 if(files.length<9||files.length>25||files.some(([name,text])=>!/^(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/.test(name)||name.includes('..')||typeof text!=='string'||Buffer.byteLength(text)>150000))throw Error('Unsafe website file in staging plan.');
 const contentSha=sha(files.map(([p,t])=>p+':'+sha(t)).join('\n'));
 return {kind:'TCL_GITHUB_PREVIEW_BRANCH_PLAN',repository:key,owner,repo,branch,version,siteId,contentSha256:contentSha,fileCount:files.length+1,files:files.map(([path,content])=>({path,sha256:sha(content),bytes:Buffer.byteLength(content)})),manifestSha256:qa.manifestSha256,releaseQa:qa.status,privacyWarning:'Source content may be visible publicly when the repository is public. This creates a new isolated Git branch, NOT a live Pages deployment, pull request, or a production change.',approvalPhrase:'CREATE GITHUB PREVIEW BRANCH '+branch};
}
/** Execute the explicitly approved CREATE-only operation. A GitHub token is
 * passed from server-side environment, never browser storage or history.
 * Orphan commit prevents accidental inclusion of default branch files.
 */
export async function stageGithubPreview(revision,plan,{token,consent,confirmation,fetchFn=fetch}={}){
 if(!token||typeof token!=='string'||token.length<12)throw Error('Set TCL_GITHUB_TOKEN in the local process environment; no token is accepted from browser.');
 if(consent!==true||confirmation!==plan.approvalPhrase)throw Error('Explicit exact preview-branch publication approval required.');
 const actual=prepareGithubPreviewPlan(revision,{siteId:plan.siteId,version:plan.version,owner:plan.owner,repo:plan.repo,allowlist:[plan.repository]});
 if(actual.contentSha256!==plan.contentSha256||actual.manifestSha256!==plan.manifestSha256)throw Error('Website changed after preview planning. No GitHub write permitted.');
 const base='https://api.github.com/repos/'+encodeURIComponent(plan.owner)+'/'+encodeURIComponent(plan.repo);
 const request=async(method,route,data)=>{
  const response=await fetchFn(base+route,{method,redirect:'error',signal:AbortSignal.timeout(18000),headers:{Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'TCL-Preview-Stager/0.30','Authorization':'Bearer '+token,...(data?{'Content-Type':'application/json'}:{})},body:data?JSON.stringify(data):undefined});
  const body=await response.json().catch(()=>({}));if(!response.ok)throw Error('GitHub preview staging HOLD: HTTP '+response.status+' ('+trim(body.message||'request failed',130)+')');return body;
 };
 const repository=await request('GET','');
 if(repository.full_name?.toLowerCase()!==plan.repository||repository.archived||repository.disabled||repository.permissions?.push!==true)throw Error('GitHub repository is missing, inactive or token lacks push permission.');
 // If branch is already in use, never overwrite or force update.
 const refResponse=await fetchFn(base+'/git/ref/heads/'+plan.branch,{method:'GET',redirect:'error',signal:AbortSignal.timeout(12000),headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','User-Agent':'TCL-Preview-Stager/0.30'}});
 if(refResponse.status!==404)throw Error('GitHub preview branch already exists or branch availability could not be confirmed. No overwrite.');
 const items=Object.entries(revision.files).sort(([a],[b])=>a.localeCompare(b)).map(([p,c])=>({path:p,mode:'100644',type:'blob',content:c}));
 const tree=await request('POST','/git/trees',{tree:items});if(!/^[a-f0-9]{40}$/.test(tree.sha||''))throw Error('GitHub returned invalid tree identifier.');
 const commit=await request('POST','/git/commits',{message:'TCL verified website preview '+plan.siteId+' revision '+plan.version,tree:tree.sha,parents:[]});
 if(!/^[a-f0-9]{40}$/.test(commit.sha||''))throw Error('GitHub returned invalid commit identifier.');
 const ref=await request('POST','/git/refs',{ref:'refs/heads/'+plan.branch,sha:commit.sha});
 if(ref.ref!=='refs/heads/'+plan.branch||ref.object?.sha!==commit.sha)throw Error('GitHub branch creation result could not be verified; investigate before retrying.');
 return {status:'STAGED_PREVIEW_BRANCH',repository:plan.repository,branch:plan.branch,commit:commit.sha,siteId:plan.siteId,version:plan.version,contentSha256:plan.contentSha256,sourceUrl:'https://github.com/'+plan.repository+'/tree/'+plan.branch,createdAt:new Date().toISOString(),publicDeployment:false,notice:'Approved isolated GitHub branch created. This does NOT configure GitHub Pages, merge, change default branch, or confirm an Internet website. Public repository branches can expose source.'};
}
