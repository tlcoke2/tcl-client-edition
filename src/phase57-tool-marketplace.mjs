/** TCL Phases 55–57 — fixed-catalog tool marketplace and local workflow planner.
 * No model-initiated installs, no raw shell commands, no cloud credentials.
 * Winget writes only after authenticated owner confirmation on Windows.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const sha=x=>createHash('sha256').update(x).digest('hex');
const iso=()=>new Date().toISOString();
const PLANS_TTL=5*60*1000;
const MAX_RECORDS=30;
const MAX_OUT=6000;
const WIN_INSTALL_TIMEOUT=360_000;
export const CATALOG=Object.freeze([
 Object.freeze({id:'git',name:'Git for Windows',category:'Source control',manager:'winget',packageId:'Git.Git',command:'git',risk:'Normal user installation; Git configuration remains separate',installable:true}),
 Object.freeze({id:'vscode',name:'Visual Studio Code',category:'IDE & productivity',manager:'winget',packageId:'Microsoft.VisualStudioCode',command:'code',risk:'May install user extensions only through separate approval',installable:true}),
 Object.freeze({id:'github-cli',name:'GitHub CLI',category:'Source control',manager:'winget',packageId:'GitHub.cli',command:'gh',risk:'CLI installation does not grant GitHub authentication',installable:true}),
 Object.freeze({id:'ollama',name:'Ollama',category:'Local AI',manager:'winget',packageId:'Ollama.Ollama',command:'ollama',risk:'AI models must be downloaded and licensed separately',installable:true}),
 Object.freeze({id:'python',name:'Python 3.13',category:'Developer runtime',manager:'winget',packageId:'Python.Python.3.13',command:'python',risk:'Project dependencies and virtual environments require separate setup',installable:true}),
 Object.freeze({id:'docker',name:'Docker Desktop',category:'Containers',manager:'winget',packageId:'Docker.DockerDesktop',command:'docker',risk:'Docker Desktop may require administrator rights, licensing and a reboot; daemon verification remains separate',installable:true}),
 Object.freeze({id:'node',name:'Node.js LTS',category:'Developer runtime',manager:'winget',packageId:'OpenJS.NodeJS.LTS',command:'node',risk:'Changing the live Node runtime can break existing TCL apps; use separate maintenance window',installable:false}),
 Object.freeze({id:'playwright',name:'Playwright + Chromium',category:'Browser testing',manager:'npm-manual',packageId:null,command:'playwright',risk:'Run inside the existing workbench only after review; Chromium is a separate download',installable:false}),
 Object.freeze({id:'cloud-connectors',name:'GitHub / Railway / Cloudflare connectors',category:'Cloud handoff',manager:'separate-authorization',packageId:null,command:null,risk:'Not configured by this release. Use least-privilege provider authentication and staging approvals separately',installable:false})
]);
const byId=new Map(CATALOG.map(x=>[x.id,x]));
const PROFILES=Object.freeze({
 website:{label:'React website and browser QA',required:['node','git','playwright'],optional:['vscode','github-cli'],stages:['Review requirements and create a scoped local design plan','Generate React/TypeScript starter in a separate project','Compile with approved local dependencies','Run desktop/mobile browser tests and accessibility review','Create SHA-256 build evidence and require release approval']},
 fullstack:{label:'Node API, frontend and SQLite prototype',required:['node','git','playwright'],optional:['docker','vscode','github-cli'],stages:['Approve local application schema and permissions','Generate isolated frontend/backend/database files','Execute input validation, session and database persistence tests','Run compiled browser integration checks','Review dependency security and create an offline release packet']},
 enterprise:{label:'Enterprise staging readiness (review-only)',required:['node','git','docker','playwright'],optional:['github-cli','ollama'],stages:['Define an authorised project and its security classification','Verify real container and browser execution gates','Review identity, MFA, RBAC and secret-storage design (NOT IMPLEMENTED)','Run code and dependency security evaluation in isolation','Prepare GitHub/Railway/Cloudflare staging handoff for separate provider approval']}
});
function errorWithCode(message,code='INVALID_INPUT'){const e=new Error(message);e.code=code;return e;}
export function getTool(id){const x=byId.get(id);if(!x)throw errorWithCode('Unknown tool ID; only the curated catalogue is permitted.');return x;}
export function profiles(){return Object.entries(PROFILES).map(([id,x])=>({id,label:x.label,required:x.required,optional:x.optional}));}
export function findExecutable(binary,envPath=process.env.PATH||'',platform=process.platform){
 if(typeof binary!=='string'||!/^[a-z0-9-]+$/.test(binary))return null;
 for(const folder of envPath.split(path.delimiter)){
  if(!folder||folder.length>400)continue;
  for(const ext of (platform==='win32'?['.exe','.cmd','.bat','']:[''])){
   const candidate=path.join(folder,binary+ext);
   try{const s=fs.lstatSync(candidate);
    if(s.isFile())return candidate;
    // Windows App Installer publishes winget.exe through a WindowsApps execution alias.
    // Only this specific alias is accepted, never an arbitrary symlink.
    if(platform==='win32'&&binary==='winget'&&ext==='.exe'&&s.isSymbolicLink()&&
       /[\\/]microsoft[\\/]windowsapps$/i.test(path.resolve(folder)))return candidate;
   }catch{}
  }
 }
 return null;
}
export function catalogStatus({platform=process.platform,envPath=process.env.PATH||''}={}){
 return CATALOG.map(x=>{
  let state='NOT_INSTALLED';
  if(x.id==='node')state='PASS_RUNTIME';
  else if(x.id==='playwright'){try{require.resolve('playwright');state='PACKAGE_FOUND_BROWSER_UNVERIFIED'}catch{state='NOT_INSTALLED'}}
  else if(x.id==='cloud-connectors')state='NOT_CONNECTED';
  else if(findExecutable(x.command,envPath,platform))state='PRESENT_UNVERIFIED';
  return {...x,state,installEnabled:platform==='win32'&&x.installable,
   installNotice:platform!=='win32'?'WinGet installation only supported on Windows':x.installable?'Separate plan and explicit owner approval required':'Manual configuration only'};
 });
}
// Checks are intentionally allowlisted, local, bounded and non-mutating.
// No shell:true, npm install, network registry checks or user-supplied arguments.
export async function probeCommand(file,args,{timeout=5500,runner=runFixed}={}){
 try{const result=await runner(file,args,{timeout,maxOutput:MAX_OUT});return {
  status:result.code===0?'PASS':'HOLD',exitCode:result.code,detail:(result.stdout||result.stderr||'No output').trim().slice(0,240),verified:result.code===0
 };}catch(e){return{status:'HOLD',exitCode:null,detail:String(e.message).slice(0,180),verified:false};}
}
export function runFixed(command,args,{timeout=5500,maxOutput=MAX_OUT}={}){
 const env={};
 for(const [k,v] of Object.entries(process.env))if(/^(?:PATH|PATHEXT|WINDIR|SystemRoot|TEMP|TMP|TMPDIR|USERPROFILE|APPDATA|LOCALAPPDATA|PROGRAMFILES(?:\(X86\))?|PROGRAMDATA|HOMEDRIVE|HOMEPATH|HOME|LANG|LC_ALL|COMSPEC)$/i.test(k))env[k]=v;
 return new Promise(resolve=>{
  let child,ended=false,output='',error='';
  const finish=code=>{if(ended)return;ended=true;clearTimeout(timer);resolve({code,stdout:output.slice(-maxOutput),stderr:error.slice(-maxOutput)})};
  try{child=spawn(command,args,{shell:false,windowsHide:true,stdio:['ignore','pipe','pipe'],env});}
  catch(e){return resolve({code:127,stdout:'',stderr:e.message})}
  const timer=setTimeout(()=>{try{child.kill('SIGKILL')}catch{}finish(124)},timeout);
  child.stdout?.on('data',b=>{output=(output+b.toString()).slice(-maxOutput)});
  child.stderr?.on('data',b=>{error=(error+b.toString()).slice(-maxOutput)});
  child.once('error',e=>{error=e.message;finish(127)});
  child.once('close',code=>finish(Number.isInteger(code)?code:1));
 });
}
export async function localDiagnostics({platform=process.platform,envPath=process.env.PATH||'',runner=runFixed,browserProbe}={}){
 const started=iso(),checks={};
 checks.node={status:'PASS',verified:true,detail:'Current Node.js '+process.version};
 for(const [id,binary,args] of [
  ['git','git',['--version']],['docker','docker',['info','--format','{{.ServerVersion}}']],
  ['ollama','ollama',['list']],['github-cli','gh',['--version']],['vscode','code',['--version']],
  ['python','python',['--version']],['winget','winget',['--version']]
 ]){
  const exe=findExecutable(binary,envPath,platform);
  if(!exe){checks[id]={status:'NOT_INSTALLED',verified:false,detail:'Executable not found on PATH'};continue}
  if(exe.toLowerCase().endsWith('.cmd')||exe.toLowerCase().endsWith('.bat')){
   checks[id]={status:'PRESENT_UNVERIFIED',verified:false,detail:'Script launcher located; not executed without an approved shell policy'};continue;
  }
  const c=await probeCommand(exe,args,{runner,timeout:4500});
  // Only a launchable Docker daemon is a real container readiness PASS.
  checks[id]={...c,detail:c.status==='PASS'?(id==='ollama'?'Local Ollama command responded; models are not certified':id==='docker'?'Docker daemon responded; container isolation has not been certified':c.detail):c.detail};
 }
 if(typeof browserProbe==='function'){
  try{checks.playwright=await browserProbe()}catch(e){checks.playwright={status:'HOLD',verified:false,detail:String(e.message).slice(0,160)}}
 }else{
  try{
   const lib=require('playwright'),exe=lib.chromium.executablePath();
   if(!fs.existsSync(exe))checks.playwright={status:'BROWSER_MISSING',verified:false,detail:'Playwright is installed but Chromium browser binary is missing'};
   else{
    let browser;try{
     browser=await lib.chromium.launch({headless:true,timeout:10000});
     const page=await browser.newPage({serviceWorkers:'block'});
     await page.route('**/*',route=>route.abort());
     await page.goto('about:blank',{waitUntil:'load',timeout:5000});
     checks.playwright={status:'PASS',verified:true,detail:'Local headless Chromium started and opened about:blank. Application UI/QA not certified.'};
    }catch(e){checks.playwright={status:'HOLD',verified:false,detail:('Chromium launch failed: '+e.message).slice(0,180)}}
    finally{if(browser)await browser.close().catch(()=>{})}
   }
  }catch{checks.playwright={status:'NOT_INSTALLED',verified:false,detail:'Playwright Node package not found in the workbench'}}
 }
 checks['cloud-connectors']={status:'NOT_CONNECTED',verified:false,detail:'No cloud authentication or deployment performed'};
 return {generatedAt:started,scope:'LOCAL_READ_ONLY',checks,notice:'CLI checks do not certify software authenticity, supply-chain security, cloud authentication or a passing application build.'};
}
export function workflowPlan(profileId,diagnostics){
 const profile=PROFILES[profileId];if(!profile)throw errorWithCode('Choose an allowlisted project workflow.');
 const checks=diagnostics?.checks||{};
 const requirements=profile.required.map(id=>({toolId:id,required:true,status:checks[id]?.status||'NOT_VERIFIED'}))
  .concat(profile.optional.map(id=>({toolId:id,required:false,status:checks[id]?.status||'NOT_VERIFIED'})));
 const blockers=requirements.filter(r=>r.required&&!['PASS','PASS_RUNTIME'].includes(r.status)).map(r=>r.toolId+' '+r.status);
 const result={schema:'TCL_WORKFLOW_PLAN_V1',profile:profileId,label:profile.label,createdAt:iso(),requirements,stages:profile.stages.map((description,index)=>({step:index+1,description,action:'OWNER_APPROVED_WORKBENCH_WORKFLOW',status:'NOT_STARTED'})),blockers,status:blockers.length?'HOLD_PREREQUISITES':'READY_FOR_HUMAN_REVIEW',
  rules:{noAutomaticSourceOverwrite:true,noAutomaticCloudDeployment:true,explicitOwnerApprovals:true,enterpriseAuthCertified:false},scope:'REVIEW_ONLY'};
 result.sha256=sha(JSON.stringify(result));return result;
}
const stores=new Map();
export function openMarketplace({privateDir='',audit=()=>{},platform=process.platform,runner=runFixed,envPath=process.env.PATH||'',now=Date.now}={}){
 const key=privateDir||'TEST_'+randomBytes(3).toString('hex');if(stores.has(key))return stores.get(key);
 const plans=new Map(),jobs=new Map();let running=false;
 function guardAudit(event,details){audit(event,details)}
 function createPlan(toolId){
  const tool=getTool(toolId);
  if(platform!=='win32'||!tool.installable)throw errorWithCode('Automatic installation is unavailable for this tool or operating system. Use its documented manual installation.', 'HOLD');
  if(!findExecutable('winget',envPath,platform))throw errorWithCode('WinGet executable not found. Install Microsoft App Installer before proceeding.','HOLD');
  const id=randomBytes(12).toString('hex'),expiry=now()+PLANS_TTL;
  const args=['install','--id',tool.packageId,'--exact','--source','winget','--accept-package-agreements','--accept-source-agreements','--disable-interactivity'];
  const base={id,toolId:tool.id,packageId:tool.packageId,manager:'winget',source:'winget',args,createdAt:iso(),expiresAt:new Date(expiry).toISOString(),risk:tool.risk,ownerConfirmation:`INSTALL ${tool.packageId}`,warning:'Downloads and executes a third-party installer. Review the publisher, licence and package metadata using winget show before approving. UAC may be required.'};
  const digest=sha(JSON.stringify(base));plans.set(id,{...base,digest,expiry,used:false});
  for(const [k,p] of plans)if(p.expiry<now()||plans.size>25)plans.delete(k);
  guardAudit('marketplace.install_plan_created',{id,toolId:tool.id,packageId:tool.packageId});
  return{...base,digest};
 }
 function install({id,digest,confirmation,consent}={}){
  const p=plans.get(id);
  if(!p||p.used||p.expiry<now())throw errorWithCode('Installation plan expired or already used. Review and create a new plan.','HOLD');
  if(!/^[a-f0-9]{64}$/.test(digest||'')||p.digest!==digest)throw errorWithCode('Install-plan SHA-256 mismatch.','HOLD');
  if(consent!==true||confirmation!==p.ownerConfirmation)throw errorWithCode('Type the exact installation approval phrase; the AI cannot approve on your behalf.','DENIED');
  if(running)throw errorWithCode('Another software installation is running.','HOLD');
  if(platform!=='win32')throw errorWithCode('WinGet installation only runs on Windows.','HOLD');
  const winget=findExecutable('winget',envPath,platform);
  if(!winget||!winget.toLowerCase().endsWith('.exe'))throw errorWithCode('Winget.exe executable not available.','HOLD');
  // Claim exactly once BEFORE starting the install. Never use a shell or user
  // supplied package identifiers, download URLs, executable names or args.
  p.used=true;running=true;
  const job={id:randomBytes(12).toString('hex'),toolId:p.toolId,packageId:p.packageId,startedAt:iso(),status:'RUNNING',source:'winget',log:'',planDigest:p.digest};jobs.set(job.id,job);
  for(const [k] of jobs)if(jobs.size>MAX_RECORDS)jobs.delete(k);
  try{guardAudit('marketplace.install_started',{jobId:job.id,toolId:p.toolId,packageId:p.packageId})}
  catch(e){p.used=false;running=false;jobs.delete(job.id);throw e}
  Promise.resolve().then(()=>runner(winget,p.args,{timeout:WIN_INSTALL_TIMEOUT,maxOutput:MAX_OUT})).then(result=>{
   job.status=result.code===0?'INSTALL_COMMAND_PASSED_NEEDS_VERIFICATION':'HOLD_INSTALL_FAILED';job.exitCode=result.code;
   job.log=String((result.stdout||'')+'\n'+(result.stderr||'')).slice(-MAX_OUT);
  }).catch(e=>{job.status='HOLD_INSTALL_FAILED';job.log=String(e.message).slice(0,500);job.exitCode=null})
  .finally(()=>{running=false;job.finishedAt=iso();try{guardAudit('marketplace.install_finished',{jobId:job.id,toolId:p.toolId,status:job.status,exitCode:job.exitCode})}catch{job.status='HOLD_AUDIT_FAILURE';job.log='Audit write failed; investigate before any further installation.'}});
  return{id:job.id,status:'RUNNING',toolId:job.toolId,notice:'Owner-approved WinGet installation started. It is NOT a verified executable or production-ready tool until a separate health check passes.'};
 }
 function job(id){const j=jobs.get(id);if(!j)throw errorWithCode('Unknown or expired installation job.');return {...j}}
 const instance={createPlan,install,job};stores.set(key,instance);return instance;
}
