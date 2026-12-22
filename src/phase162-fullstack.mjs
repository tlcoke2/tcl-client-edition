/** TCL v0.162.0 — Phases 151–162 orchestration for full-stack profiles.
 * Plugged into the v0.150 Build & Ship pipeline. Every model call goes through
 * the router inside an owner-approved plan; every candidate is installed (vetted),
 * built, verified against real services, diagnosed and repaired (tests locked)
 * until it passes, stops making progress, or the approved budget is used.
 */
import {randomBytes,createHash} from 'node:crypto';
import * as RT from './phase162-runtime.mjs';
import {autoFixFiles} from './phase2101-autofix.mjs';
import {runRulePacks} from './phase215-extensions.mjs';
import {deterministicArchitecture,finalizeArchitecture,architecturePrompt,batches,contracts} from './phase162-architecture.mjs';
import {selectContext} from './phase250-code-index.mjs';
import {diagnose,repairContext,noProgress,diagnosticReport} from './phase162-diagnosis.mjs';
import {describeDisclosure,PROVIDERS} from './phase150-ai-providers.mjs';
import {zipWebsite} from './phase26-web-platform.mjs';
import {authRules} from './phase174-auth.mjs';
import * as E2E from './phase174-e2e.mjs';
import {sastScan,accessControlScan,configScan} from './phase186-scan.mjs';
import {supplyChainScan,cycloneDx} from './phase186-supply.mjs';
import {gateFor,dedupe} from './phase186-findings.mjs';
import {simulationConfig,simulationFindings,simulationGate} from './phase186-simulation.mjs';
import {templateApp,TEMPLATE_PROFILES} from './phase1861-template.mjs';

const sha=t=>createHash('sha256').update(t).digest('hex');
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const clip=(s,n)=>String(s??'').slice(0,n);
const OUTPUT=`Reply with ONLY one JSON object: {"files":[{"path":"relative/path","content":"full file text"}],"delete":[],"summary":"one paragraph"}. No markdown fences. Write complete, production-quality code — no placeholders or TODOs.
Modern UI rules: link tokens.css and use its CSS variables (--color-*, --space-1..7, --radius-*, --font-*, --text-*, --shadow-*); responsive grid/flex; accessible labels, focus states and aria-live status; no external URLs, CDNs or fonts; no inline <script> code, no on* attributes, no style attributes.
Never create package.json, lock files, requirements files, Dockerfiles, tokens.css or tcl-* files.`;
const E2E_RULES=`
BROWSER USER FLOWS (required): e2e/*.e2e.mjs files run in a real Chromium against the running app. Each file has NO imports and exports exactly:
  export default async function({page, expect, baseURL}) { await page.goto('/'); await page.getByRole('button',{name:'Customers'}).click(); await page.getByLabel('Name').fill('Ada Lovelace'); … expect(await page.getByText('Ada Lovelace').isVisible(), 'new customer is listed'); }
  Use Playwright page APIs (goto, getByRole, getByLabel, getByText, fill, click, waitForResponse, locator). Use unique values (e.g. 'Flow '+Date.now()). Clean up records you create. The browser is already signed in as an administrator when authentication is enabled.
  Flows are LOCKED like tests during repairs. The app must have: one <h1>, a <main> landmark, labelled form controls, named buttons, WCAG AA colour contrast (use tokens.css colours), and no horizontal scrolling at 390px width.`;
const SEED_RULES=`
SEED DATA: seeds/NNN_name.sql may contain ONLY INSERT INTO statements with realistic demo rows (5–20 per table). Seeds load into previews and browser tests only — never production.`;
export function systemFor(profileId,spec=null){
 const auth=spec?.auth?.enabled&&profileId==='react-node-postgres'?authRules(spec.auth.roles):'';
 return `You are a senior full-stack engineer on an automated engineering team building a real, secure, modern application from an approved specification and architecture.\n${RT.PROFILES[profileId].rules}${auth}${E2E_RULES}${RT.PROFILES[profileId].services.includes('postgres')?SEED_RULES:''}\n${OUTPUT}`}
const specJson=spec=>JSON.stringify({...spec,specSha256:undefined});
const archJson=a=>JSON.stringify({...a,architectureSha256:undefined});

const LOCAL_REVISE_BUDGET=28_000; // v0.258: bytes of full source sent to a local model for a change request
export function createFullStack(ctx){
 const {router,readiness,exec,fetchFn,workRoot,buildRoot,jobLog,addRevision,rev,save,iso,audit,healthOptions,settings}=ctx;
 const designOf=ctx.designOf||(p=>p.design),mediaPrompt=ctx.mediaPrompt||(()=>'');
 const ready=async profileId=>{const r=await readiness(profileId);return r};
 const authOf=p=>p.spec.auth?.enabled&&p.spec.profile==='react-node-postgres'?{roles:p.spec.auth.roles}:null;
 const apiProbe=p=>(p.arch?.api||[]).filter(a=>a.method==='GET'&&a.path.startsWith('/api/')&&!a.path.includes('{')&&!a.path.startsWith('/api/auth')).map(a=>a.path).slice(0,12);
 const e2eOn=()=>settings().e2e?.enabled!==false;
 const simOn=()=>settings().security?.simulation!==false;
 const register=p=>p.security?.register||{};

 // ---------------------------- Architecture -------------------------------
 function draftArchitecture(p){p.arch=deterministicArchitecture(p.spec,p.spec.profile);p.archApproved=null;return p.arch}
 function updateArchitecture(p,input){p.arch=finalizeArchitecture({...p.arch,...input},p.spec.profile);p.archApproved=null;p.plan=null;return p.arch}
 function approveArchitecture(p,digest){if(!p.arch||digest!==p.arch.architectureSha256)throw hold('Architecture changed since you reviewed it.');p.archApproved=digest}
 function architecturePlan(p,{provider,model}){
  const prompt=architecturePrompt(p.spec,p.arch,p.spec.profile);const disclosure=describeDisclosure({provider,model,...prompt});
  if(PROVIDERS[provider].cloud&&disclosure.secretFindings.length)throw hold('Outbound secret screen HOLD ('+disclosure.secretFindings.join(', ')+'): found '+disclosure.secretDetails.map(x=>x.hint).join('; ')+'. Nothing was sent. Remove the credential from the brief, specification or files and try again.');
  const plan={kind:'architecture',provider,model,specSha256:p.spec.specSha256,baseArchitecture:p.arch.architectureSha256,disclosure,
   routing:{routes:{architecture:{provider,model}},escalation:null},expiresAt:new Date(Date.now()+15*60_000).toISOString()};
  plan.digest=sha(JSON.stringify({projectId:p.id,...plan}));return plan;
 }
 async function runArchitecture(p,plan){
  jobLog(p,'Architecture refinement → '+plan.provider+' / '+plan.model);
  const out=await router.call(plan,'architecture',{...architecturePrompt(p.spec,p.arch,p.spec.profile),projectId:p.id});
  try{p.arch=finalizeArchitecture({...p.arch,...out.json},p.spec.profile);p.archApproved=null;p.job.status='DONE';jobLog(p,'Architecture refined: '+p.arch.summary+' Review and approve it.')}
  catch(e){p.job.status='FAILED';jobLog(p,'Refined architecture rejected ('+e.message+'). The previous draft is unchanged.')}
 }

 // ---------------------------- Build plan ---------------------------------
 async function buildPlan(p,{provider,model,instruction,repairBudget,baseRevision,allowEscalation,gatewayValidate,generation='auto',probe=null,resume=false}){
  if(p.archApproved!==p.arch?.architectureSha256)throw hold('Approve the architecture before building.');
  if(resume)return resumePlan(p,{provider,model,repairBudget,allowEscalation,gatewayValidate,allowTestChanges:!!arguments[1]?.allowTestChanges});
  await gatewayValidate(provider,model);
  const budget=Math.max(0,Math.min(6,parseInt(repairBudget,10)||0));
  const base=baseRevision!=null||p.revisions.length?rev(p,baseRevision):null;
  const text=clip(String(instruction||'').replace(/[\u0000-\u001f\u007f]/g,' ').trim(),3000);
  if(base&&!text)throw hold('Describe the change you want for the next revision.',400);
  const routing=router.planRoutes({provider,model},{allowEscalation:!!allowEscalation});
  for(const e of routing.engines)await gatewayValidate(e.provider,e.model);
  // v0.186.1: Template build — the standard app is generated instantly without AI; the model is only used for repairs and changes.
  const tplOk=!base&&TEMPLATE_PROFILES.includes(p.spec.profile)&&!!templateApp(p.spec,p.arch);
  if(generation==='template'&&!tplOk)throw hold(base?'The template only builds new apps. Use the AI to change an existing revision.':'No template is available for the '+p.spec.profile+' profile. Choose AI generation.',400);
  const useTemplate=generation==='template'||(generation==='auto'&&tplOk&&!text);
  const cloudGen=!!PROVIDERS[routing.routes.generate.provider].cloud;
  const single=cloudGen||p.arch.files.length<=10;
  const groups=useTemplate?[]:base?[{group:'revision',files:[]}]:batches(p.arch,{single:cloudGen||p.arch.files.length<=6,maxFiles:cloudGen?7:3});
  let estimate=null;
  if(!useTemplate&&!cloudGen&&probe){try{const pr=await probe(routing.routes.generate.model);
   const outTok=groups.reduce((n,g)=>n+outputBudget(g),0),inTok=groups.length*6000;
   const minutes=pr.genTps?Math.ceil((outTok/pr.genTps+(pr.promptTps?inTok/pr.promptTps:0)+(pr.loadMs||0)/1000)/60):null;
   estimate={...pr,minutes,outputTokens:outTok,advice:minutes==null?'Could not measure speed.':minutes>30?'Slow on this computer (≈'+minutes+' min). Use the Template build for new apps, a smaller model, or route generation to Claude.':minutes>10?'Expect about '+minutes+' minutes.':'Fast enough (≈'+minutes+' min).'}}catch(e){estimate={error:clip(e.message,200)}}}
  const firstUser=base?reviseUser(p,base,text):groups.length?batchUser(p,groups[0],{},text):batchUser(p,{group:'repair-context',files:[]},{},text);
  const disclosure=describeDisclosure({provider:routing.routes.generate.provider,model:routing.routes.generate.model,system:systemFor(p.spec.profile,p.spec),user:firstUser});
  if(routing.cloudDestinations.length&&disclosure.secretFindings.length)throw hold('Outbound secret screen HOLD ('+disclosure.secretFindings.join(', ')+'): found '+disclosure.secretDetails.map(x=>x.hint).join('; ')+'. Nothing was sent. Remove the credential from the brief, specification or files and try again.');
  const plan={kind:base?'revise':'generate',fullStack:true,provider,model,instruction:text,repairBudget:budget,baseRevision:base?.n??null,baseDigest:base?.digest??null,
   specSha256:p.spec.specSha256,architectureSha256:p.arch.architectureSha256,designSha256:p.design.designSha256,routing,generation:{mode:useTemplate?'template':'ai',templateAvailable:tplOk},estimate,batches:groups.map(g=>({group:g.group,files:g.files.length})),
   registry:settings().registry[RT.PROFILES[p.spec.profile].ecosystem],disclosure,maxModelCalls:groups.length+budget,expiresAt:new Date(Date.now()+15*60_000).toISOString()};
  plan.digest=sha(JSON.stringify({projectId:p.id,...plan}));
  const cloud=routing.cloudDestinations;
  plan.cloudNotice=cloud.length?`Approving allows calls to ${cloud.join(' and ')}: the spec, architecture and generated source for this project (first request ${disclosure.bytes.toLocaleString()} bytes, SHA-256 ${disclosure.payloadSha256.slice(0,16)}…). Every request is secret-screened first.${routing.escalation?' Repairs escalate to '+routing.escalation.provider+' / '+routing.escalation.model+' after '+routing.escalation.afterLocalFailures+' failed local attempt(s).':''}`
   :'All AI calls run on this computer through Ollama. Dependency installation contacts '+plan.registry+' from an isolated install container only.';
  return plan;
 }
/** v0.222.1: plan that continues a stopped build from its checkpoint, optionally on another engine. */
 async function resumePlan(p,{provider,model,repairBudget,allowEscalation,gatewayValidate,allowTestChanges=false}){
  const c=p.checkpoint;if(!c)throw hold('There is nothing to resume for this project. Start a new build.',409);
  if(c.specSha256!==p.spec.specSha256||c.architectureSha256!==p.arch.architectureSha256)throw hold('The specification or architecture changed after this build stopped, so it cannot be resumed. Start a new build.',409);
  await gatewayValidate(provider,model);
  const routing=router.planRoutes({provider,model},{allowEscalation:!!allowEscalation});
  for(const e of routing.engines)await gatewayValidate(e.provider,e.model);
  const budget=Math.max(0,Math.min(6,parseInt(repairBudget,10)||2));
  const cloudGen=!!PROVIDERS[routing.routes.generate.provider].cloud;
  let remaining=[],groups=[];
  if(c.stage==='GENERATE'&&c.kind!=='revise'){remaining=p.arch.files.filter(f=>!(f.path in (c.files||{})));
   groups=remaining.length?batches({...p.arch,files:remaining},{single:cloudGen||remaining.length<=6,maxFiles:cloudGen?7:3}):[]}
  else if(c.stage==='GENERATE')groups=[{group:'revision',files:[]}];
  if(c.stage==='REPAIR'&&!p.revisions.some(r=>r.n===c.revision))throw hold('The revision this build stopped at no longer exists. Start a new build.',409);
  const sample=c.stage==='REPAIR'?'repair of r'+c.revision:groups.length?'batch '+groups[0].group:'verification';
  const firstUser=c.stage==='GENERATE'&&groups.length&&c.kind!=='revise'?batchUser(p,groups[0],c.files||{},c.instruction||''):JSON.stringify({resume:sample});
  const disclosure=describeDisclosure({provider:routing.routes.generate.provider,model:routing.routes.generate.model,system:systemFor(p.spec.profile,p.spec),user:firstUser});
  if(routing.cloudDestinations.length&&disclosure.secretFindings.length)throw hold('Outbound secret screen HOLD ('+disclosure.secretFindings.join(', ')+'): found '+disclosure.secretDetails.map(x=>x.hint).join('; ')+'. Nothing was sent. Remove the credential from the brief, specification or files and try again.');
  const plan={kind:c.kind||'generate',fullStack:true,provider,model,instruction:c.instruction||'',repairBudget:budget,baseRevision:c.baseRevision??null,baseDigest:null,
   specSha256:p.spec.specSha256,architectureSha256:p.arch.architectureSha256,designSha256:p.design.designSha256,routing,generation:{mode:'ai',templateAvailable:false},estimate:null,
   batches:groups.map(g=>({group:g.group,files:g.files.length})),registry:settings().registry[RT.PROFILES[p.spec.profile].ecosystem],disclosure,maxModelCalls:groups.length+budget+(c.stage==='REPAIR'?1:0),
   allowTestChanges:!!allowTestChanges&&c.stage==='REPAIR',
   resume:{stage:c.stage,revision:c.revision??null,filesDone:Object.keys(c.files||{}).length,filesRemaining:remaining.length,checkpointAt:c.at,stoppedBecause:c.reason||null},
   expiresAt:new Date(Date.now()+15*60_000).toISOString()};
  plan.digest=sha(JSON.stringify({projectId:p.id,...plan}));
  const what=c.stage==='REPAIR'?'Continues repairing r'+c.revision+' (the last saved revision) — nothing already built is redone.':c.kind==='revise'?'Re-applies the change request "'+String(c.instruction||'').slice(0,120)+'" to r'+c.baseRevision+'.':'Keeps the '+plan.resume.filesDone+' file(s) already generated and creates the remaining '+remaining.length+'.';
  plan.testNotice=plan.allowTestChanges?'Owner decision: this repair MAY change tests where they contradict the specification. The change is recorded in the build log and audit trail.':null;
  plan.cloudNotice=(routing.cloudDestinations.length?'Approving allows calls to '+routing.cloudDestinations.join(' and ')+' for this project (spec, architecture and generated source; every request is secret-screened). ':'All AI calls run on this computer through Ollama. ')+what;
  return plan;
 }
 /** Output budget for one batch: ~1,100 tokens per file plus JSON overhead (capped), so a local model never runs to 12K tokens. */
 const outputBudget=g=>Math.max(2000,Math.min(10000,(g.files?.length||4)*1100+800));
 /** Live progress from the local model into the job stage, plus a log line every ~2 minutes. */
 function progressFor(p,stage){let lastLog=0;return ({tokens,ms,engine,thinking})=>{const tps=ms>0?tokens/(ms/1000):0;
   if(thinking){p.job.stage=stage+' · '+(engine?.model||'model')+' is planning the code (thinking, '+Math.round(ms/60000)+' min)';save();if(ms-lastLog>=120_000){lastLog=ms;jobLog(p,(engine?.model||'The model')+' is still planning before writing (thinking for '+Math.round(ms/60000)+' min). This is normal for large changes.')}return}
   p.job.stage=stage+' · '+tokens.toLocaleString()+' tokens · '+tps.toFixed(1)+' tok/s';save();
  if(ms-lastLog>=120_000){lastLog=ms;jobLog(p,'Still generating with '+(engine?.model||'the model')+': '+tokens.toLocaleString()+' tokens in '+Math.round(ms/60000)+' min ('+tps.toFixed(1)+' tok/s).')}}}
 function batchUser(p,batch,generated,extra){
  const want=batch.group==='all'?p.arch.files:p.arch.files.filter(f=>batch.files.includes(f.path));
  return ['APPROVED SPECIFICATION:',specJson(p.spec),'APPROVED ARCHITECTURE:',archJson(p.arch),
   Object.keys(generated).length?'ALREADY GENERATED FILES (match these interfaces exactly):\n'+contracts(generated):'',
   'TASK: Generate these files now (full content of each):\n'+want.map(f=>'- '+f.path+' — '+f.purpose).join('\n'),
   extra?'OWNER INSTRUCTIONS: '+extra:'',mediaPrompt(p)].filter(Boolean).join('\n\n');
 }
 // v0.246: local models answer with small find/replace edits instead of whole files — on a CPU that is
 // often 5–20× fewer output tokens for the same fix. Cloud models keep full-file answers.
 const PATCH_FORMAT='OUTPUT FORMAT (edits, to save time): {"edits":[{"path":"existing/file.ext","find":"exact text copied from the current file (one or more whole lines, unique in that file)","replace":"the new text"}],"files":[{"path":"new/file.ext","content":"full content"}],"delete":[]}. Use "edits" for every change to an EXISTING file (several edits per file are fine; keep each "find" short but unique). Use "files" only for NEW files. Do not return unchanged files.';
 function applyEdits(files,edits){
  const out={...files};const applied=[],failed=[];
  for(const e of (Array.isArray(edits)?edits:[]).slice(0,120)){
   const p=typeof e?.path==='string'?e.path:'',find=typeof e?.find==='string'?e.find:'',rep=typeof e?.replace==='string'?e.replace:null;
   if(!p||!(p in out)||!find||rep===null){failed.push({path:p||'?',why:!p||!(p in out)?'file not found':'empty find'});continue}
   let cur=out[p];let i=cur.indexOf(find);
   if(i<0){const nf=find.replace(/\r\n/g,'\n'),nc=cur.replace(/\r\n/g,'\n');if(nc.indexOf(nf)>=0){cur=nc;i=nc.indexOf(nf);e.find=nf}}
   if(i<0){const tf=find.split('\n').map(l=>l.trimEnd()).join('\n'),tc=cur.split('\n').map(l=>l.trimEnd()).join('\n');if(tc.indexOf(tf)>=0&&tc.indexOf(tf)===tc.lastIndexOf(tf)){out[p]=tc.replace(tf,()=>rep);applied.push(p);continue}}
   if(i<0){failed.push({path:p,why:'text not found'});continue}
   if(cur.indexOf(e.find,i+1)>=0){failed.push({path:p,why:'text not unique'});continue}
   out[p]=cur.slice(0,i)+rep+cur.slice(i+e.find.length);applied.push(p);
  }
  return {files:out,applied,failed};
 }
 function reviseUser(p,base,instruction,patch=false){
  const total=Object.values(base.files).reduce((a,c)=>a+c.length,0);
  const words=instruction.toLowerCase().match(/[a-z]{4,}/g)||[];
  // v0.258: local models (patch mode) get the files the code index ranks most relevant to the request,
  // within a small budget; the rest as interfaces. Cloud models keep the whole project when it fits.
  const entry=Object.keys(base.files).filter(n=>/(^|\/)(server\.mjs|App\.jsx|main\.py|dependencies\.json)$/.test(n));
  const local=patch&&total>=LOCAL_REVISE_BUDGET;
  const relevant=local?selectContext(base.files,instruction+'\n'+(p.spec?.title||''),{budgetBytes:LOCAL_REVISE_BUDGET,pinned:entry}).files
   :total<70_000?base.files:Object.fromEntries(Object.entries(base.files).filter(([n])=>/server\.mjs|App\.jsx|main\.py|dependencies\.json/.test(n)||words.some(w=>n.toLowerCase().includes(w))));
  const partial=local||total>=70_000;
  return ['APPROVED SPECIFICATION:',specJson(p.spec),'ARCHITECTURE:',archJson(p.arch),
   'CURRENT SOURCE (full files):\n'+JSON.stringify(Object.entries(relevant).map(([path,content])=>({path,content}))),
   partial?'OTHER FILES (interfaces only):\n'+contracts(Object.fromEntries(Object.entries(base.files).filter(([n])=>!(n in relevant)))):'',
   'TASK: Apply this change request: '+instruction+'\n'+(patch?PATCH_FORMAT+' ':'Return ONLY added or changed files (full content) and list removed paths in "delete". ')+'Add or update tests for the changed behaviour. If you add a database change, add a NEW migrations/NNN_name.sql file — never edit an existing migration.',mediaPrompt(p)].filter(Boolean).join('\n\n');
 }
 function repairUser(p,ctxFiles,omitted,diag,lockedTests,testCtx={},feedback=null,patch=false){
  return [feedback?'IMPORTANT — FEEDBACK ON YOUR PREVIOUS ATTEMPT: '+feedback:'','SPECIFICATION:',specJson(p.spec),'ARCHITECTURE (summary):',JSON.stringify({database:p.arch.database,api:p.arch.api}),
   'RELEVANT SOURCE FILES:\n'+JSON.stringify(Object.entries(ctxFiles).map(([path,content])=>({path,content}))),
   omitted.length?'OTHER FILES (not shown, unchanged): '+omitted.join(', '):'',
   Object.keys(testCtx).length?'LOCKED TESTS (read-only — the application must satisfy them exactly; do NOT return these files):\n'+JSON.stringify(Object.entries(testCtx).map(([path,content])=>({path,content}))):'',
   'VERIFICATION FAILURES — diagnose the root cause and fix ALL of them:\n'+JSON.stringify(diag.failures.map(f=>({check:f.gate,message:f.message,locations:f.locations})),null,1),
   'RULES: '+(lockedTests?'Tests are LOCKED ('+Object.keys(lockedTests).join(', ')+'): never return, edit or delete them — fix the application code.':'The owner ALLOWED test changes for this repair: fix the application first; change a test only where it contradicts the specification.')+' Do not weaken validation or remove security headers. Never edit an existing migration; add a new numbered one if the schema must change. '+(patch?PATCH_FORMAT:'Return ONLY changed files (full content) and removed paths in "delete".')].filter(Boolean).join('\n\n');
 }

 // ------------------------------ Build run --------------------------------
 /** v0.222.5: when a cloud answer hits its length limit, keep every complete file it returned and ask
  * for the rest (up to 3 continuations) instead of failing the whole build. */
 async function generateFiles(p,plan,{system,user,maxTokens,onProgress},baseFiles,label){
  let cur=baseFiles;const done=[];
  for(let round=0;round<4;round++){
   const u=done.length?user+'\n\nCONTINUATION: your previous answer was cut off by the output length limit. These files arrived complete and must NOT be repeated: '+JSON.stringify(done)+'. Return ONLY the remaining files (plus any "delete" list) in the same {"files":[...]} JSON format.':user;
   try{const out=await router.call(plan,'generate',{system,user:u,numCtx:32768,maxTokens,onProgress,projectId:p.id});
    return {files:merge(out.json,cur,p.spec.profile,null),out,count:done.length+out.json.files.length}}
   catch(e){
    if(!e.truncated)throw e;
    if(!e.partial?.files?.length)throw hold('The cloud model used its whole output allowance before writing any file ('+label+'). Resume with Claude Sonnet 5.5 (faster) or make the change request smaller.');
    cur=merge({files:e.partial.files},cur,p.spec.profile,null);done.push(...e.partial.files.map(f=>f.path));
    jobLog(p,label+': answer reached the length limit after '+e.partial.files.length+' complete file(s); those are kept and the model is asked for the rest (continuation '+(round+1)+'/3).');
   }
  }
  throw hold('The model kept reaching its length limit ('+label+'). The '+done.length+' completed file(s) were not applied. Split the change request into smaller steps.');
 }
 function merge(json,baseFiles,profileId,lockedTests){
  if(!json||typeof json!=='object'||(!Array.isArray(json.files)&&!Array.isArray(json.edits)))throw hold('Model output was not {"files":[...]} JSON.',422);
  let merged={...(baseFiles||{})};
  if(Array.isArray(json.edits)){const r=applyEdits(merged,json.edits);merged=r.files;merge.lastEdits={applied:r.applied.length,failed:r.failed}}else merge.lastEdits=null;
  if(!Array.isArray(json.files))json.files=[];
  for(const d of Array.isArray(json.delete)?json.delete.slice(0,40):[]){if(typeof d==='string'&&d in merged&&!/^migrations\//.test(d))delete merged[d]}
  for(const f of json.files)if(f&&typeof f.path==='string'){RT.validatePath(f.path,profileId);merged[f.path]=String(f.content??'')}
  return merged;
 }
 async function evaluate(p,plan,files,parent,ready,lockedTests){
  // Returns {candidate, gates, deps, verification, failures}
  const candidate=RT.validateCandidate({files:Object.entries(files).map(([path,content])=>({path,content}))},p.spec.profile,{lockedTests});
  const deps=RT.parseDependencies(candidate.files,p.spec.profile);
  const gates=RT.staticGates(candidate.files,p.spec.profile,{deps,auth:!!authOf(p),e2eRequired:e2eOn()});
  // v0.222: owner-installed rule packs (declarative, no code execution).
  const packs=ctx.rulePacks?.()||[];if(packs.length)gates.push(runRulePacks(packs,candidate.files));
  // Phases 176–178: static security analysis. Open critical/high findings FAIL the build and go to test-locked repair.
  const sec={sast:sastScan(candidate.files,{profileId:p.spec.profile}),access:accessControlScan(candidate.files,{profileId:p.spec.profile,auth:authOf(p)?{enabled:true,roles:authOf(p).roles}:null,api:p.arch?.api||[]}),
   config:configScan(candidate.files,{profileId:p.spec.profile}),supply:[],simulation:[],detection:[]};
  gates.push(gateFor('SAST',sec.sast,register(p)),gateFor('ACCESS_CONTROL',sec.access,register(p)),gateFor('SECURE_CONFIG',sec.config,register(p)));
  jobLog(p,'Security & contract gates: '+gates.map(g=>g.gate+' '+g.status).join(', '));
  const secOut=()=>({findings:dedupe([...sec.sast,...sec.access,...sec.config,...sec.supply,...sec.simulation,...sec.detection]),scannedAt:iso(),simulation:sec.sim||null,sbom:sec.sbom||null});
  let depRecord=null,verification={status:'NOT_RUN',gates:[],reason:'Static gates failed.'};
  if(gates.some(g=>g.status==='FAIL'))return {candidate,gates,deps,depRecord,verification,security:secOut()};
  if(ready.status!=='READY'){verification={status:'HOLD',gates:[],reason:ready.reason};return {candidate,gates,deps,depRecord,verification,security:secOut()}}
  // Reuse the parent's pinned lock when the manifest is unchanged.
  const parentRev=parent!=null?p.revisions.find(r=>r.n===parent):null;
  const reuse=parentRev?.deps?.manifestSha256===deps.manifestSha256&&parentRev.deps.lock?parentRev.deps:null;
  p.job.stage='INSTALL DEPENDENCIES';save();
  jobLog(p,reuse?'Installing pinned dependencies from the existing lockfile ('+reuse.lockSha256.slice(0,12)+'…)':'Resolving approved dependencies in the isolated install container ('+Object.keys(deps.direct).join(', ')+')…');
  const inst=await RT.installDependencies({projectId:p.id,profileId:p.spec.profile,deps,lock:reuse?.lock||null,registry:plan.registry,ready,workRoot,exec});
  const installGate={gate:'DEPENDENCIES',status:inst.status==='PASS'?'PASS':'FAIL',details:inst.status==='PASS'?[(inst.resolved||[]).length+' packages pinned (lock '+inst.lockSha256.slice(0,12)+'…)',...(inst.installScriptsSkipped?.length?['install scripts NOT run for: '+inst.installScriptsSkipped.join(', ')]:[])]
   :inst.status==='AUDIT_FAIL'?['Known high/critical vulnerabilities: ',...(inst.audit?.advisories||[])]:inst.details||['install failed']};
  const auditGate={gate:'VULNERABILITY_AUDIT',status:inst.status==='AUDIT_FAIL'?'FAIL':inst.audit?.status==='RUN'?'PASS':'WARN',details:inst.audit?.status==='RUN'?[JSON.stringify(inst.audit.counts)]:['Audit '+(inst.audit?.status||'not run')+' — '+(inst.audit?.details||[]).join(' ')]};
  if(inst.status!=='PASS'){verification={status:'FAIL',gates:[installGate,auditGate]};return {candidate,gates,deps,depRecord,verification,security:secOut()}}
  depRecord={manifestSha256:deps.manifestSha256,lock:inst.lock,lockSha256:inst.lockSha256,resolved:inst.resolved,audit:inst.audit,volume:inst.volume,registry:inst.registry,installScriptsSkipped:inst.installScriptsSkipped};
  // Phase 179: supply chain (integrity, approved source, licences, audit) + CycloneDX SBOM.
  sec.supply=supplyChainScan(depRecord,{profileId:p.spec.profile,approvedRegistry:typeof plan.registry==='string'?plan.registry:null});
  sec.sbom=cycloneDx(depRecord,{profileId:p.spec.profile,app:{name:String(p.spec.title).toLowerCase().replace(/[^a-z0-9]+/g,'-').slice(0,60)||'app',version:'r'+((p.revisions?.length||0)+1)}});
  const supplyGate=gateFor('SUPPLY_CHAIN',sec.supply,register(p));
  p.job.stage='BUILD';save();
  const build=await RT.buildFrontend({files:candidate.files,profileId:p.spec.profile,design:designOf(p),depVolume:inst.volume,ready,workRoot,exec});
  if(build.status!=='PASS'){verification={status:'FAIL',gates:[installGate,auditGate,supplyGate,...build.gates]};return {candidate,gates,deps,depRecord,verification,security:secOut()}}
  p.job.stage='VERIFY (tests + services)';save();
  jobLog(p,'Running tests and smoke checks in the offline sandbox'+(RT.PROFILES[p.spec.profile].services.length?' with a disposable PostgreSQL':'')+'…');
  const v=await RT.verify({files:candidate.files,profileId:p.spec.profile,design:designOf(p),assets:build.assets,depVolume:inst.volume,ready,workRoot,exec,auth:authOf(p),apiProbe:apiProbe(p)});
  verification={...v,gates:[installGate,auditGate,supplyGate,...build.gates,...v.gates],at:iso(),assetsSha256:sha(JSON.stringify(build.assets))};
  if(supplyGate.status==='FAIL')verification.status='FAIL';
  let e2e=null;
  if(v.status==='PASS'){
   if(!e2eOn())verification.gates.push({gate:'BROWSER_TESTS',status:'WARN',details:['Browser end-to-end testing is switched off in settings. This is recorded in the evidence.']},{gate:'SECURITY_SIMULATION',status:'WARN',details:['The attack simulation runs in the browser sandbox, which is switched off. This is recorded in the evidence.']});
   else{
    const browser=await E2E.browserReadiness({exec});
    if(browser.status!=='READY'){verification={...verification,status:'HOLD',reason:browser.reason,gates:[...verification.gates,{gate:'BROWSER_TESTS',status:'HOLD',details:[browser.reason]}]}}
    else{
     p.job.stage='BROWSER TESTS';save();jobLog(p,'Running browser tests: user flows, 3 screen sizes, accessibility and performance (offline Chromium sandbox)…'+(simOn()?' Then the security simulation attacks the same isolated copy.':''));
     const tools=await E2E.ensureTools({state:{settings:settings()},save,ready,registry:plan.registry,workRoot,exec});
     e2e=await E2E.runE2E({projectId:p.id,files:candidate.files,profileId:p.spec.profile,design:designOf(p),assets:build.assets,depVolume:inst.volume,tools,ready,browser,workRoot,exec,auth:authOf(p),apiProbe:apiProbe(p),
      pages:['/'],security:simOn()?{...simulationConfig(p.spec,p.arch),sleepMs:settings().security?.sleepMs||2000}:null});
     verification={...verification,gates:[...verification.gates,...e2e.gates],status:e2e.status==='PASS'&&verification.status==='PASS'?'PASS':'FAIL',e2eMetrics:e2e.metrics};
     jobLog(p,'Browser tests: '+e2e.gates.map(g=>g.gate+' '+g.status).join(', '));
     if(e2e.status==='PASS'){
      if(!simOn())verification.gates.push({gate:'SECURITY_SIMULATION',status:'WARN',details:['The attack simulation is switched off in settings. This is recorded in the evidence.']});
      else{const sim=e2e.simulation;const g=simulationGate(sim);sec.sim=sim?{results:sim.results||[],requests:sim.requests||0,durationMs:sim.durationMs||0,error:sim.error||null,detection:sim.detection?{events:sim.detection.events,alerts:sim.detection.alerts,incidents:sim.detection.incidents,coverage:sim.detection.coverage}:null}:null;
       sec.simulation=simulationFindings(sim?.results);sec.detection=sim?.detection?.findings||[];
       verification.gates.push(g);if(sim?.detection?.gate)verification.gates.push(sim.detection.gate);
       if(g.status==='FAIL')verification.status='FAIL';
       jobLog(p,'Security simulation: '+g.details[0]+(sim?.detection?' · detection: '+sim.detection.gate.details[0]:''));}
     }
    }
   }
  }
  verification.scorecard=E2E.scorecard([...gates,...verification.gates]);
  return {candidate,gates,deps,depRecord,verification,screenshots:e2e?.screenshots||[],security:secOut()};
 }
 async function runBuild(p,plan){
  const readyState=await ready(p.spec.profile);
  if(readyState.status!=='READY')jobLog(p,'Sandbox unavailable: '+readyState.reason+' Static gates still run; verification stays on HOLD.');
  const base=plan.baseRevision!=null&&!plan.resume?rev(p,plan.baseRevision):(plan.baseRevision!=null?p.revisions.find(r=>r.n===plan.baseRevision)||null:null);
  let files=base?{...base.files}:{},parent=base?.n??null,lockedTests=null,produced=false,localFailures=0,escalationTried=false;const history=[],attempts=[];let lastDiag=null;
  // v0.222.1: checkpoints let a stopped build continue where it stopped (Resume build).
  const rctx={feedback:null,testOnly:0}; // v0.234.1: what the previous repair got wrong, fed into the next one
  const ck=plan.resume?p.checkpoint:null;
  const checkpoint=(stage,extra={})=>{p.checkpoint={stage,kind:plan.kind,baseRevision:plan.baseRevision??null,instruction:plan.instruction||'',specSha256:p.spec.specSha256,architectureSha256:p.arch.architectureSha256,at:iso(),reason:null,...extra};save()};
  if(plan.allowTestChanges)jobLog(p,'Owner allowed test changes for this repair (recorded).');
  if(ck)jobLog(p,'Resuming the stopped build ('+(ck.stage==='REPAIR'?'repairs of r'+ck.revision:plan.kind==='revise'?'re-applying the change request to r'+plan.baseRevision:Object.keys(ck.files||{}).length+' file(s) already generated')+') with '+plan.routing.routes.generate.provider+' / '+plan.routing.routes.generate.model+'.');
  // When local repairs stall, try the approved escalation engine once before stopping.
  const stalled=()=>{if(!noProgress(history))return false;const e=plan.routing.escalation;
   if(e&&!escalationTried&&!PROVIDERS[plan.routing.routes.repair.provider].cloud){escalationTried=true;localFailures=Math.max(localFailures,e.afterLocalFailures);history.push('');jobLog(p,'No progress with the local model — escalating the next repair to '+e.provider+' / '+e.model+' (approved in the plan).');return false}
   return true};
  // 1) Generation (batched for local models; single pass for cloud/small plans)
  if(!ck&&plan.generation?.mode!=='template')checkpoint('GENERATE',{files:plan.kind==='revise'?{}:{...files}});
  p.job.stage='GENERATE';save();
  let resumeRepair=false;
  try{
   if(ck&&ck.stage==='REPAIR'){
    const r0=rev(p,ck.revision);files={...r0.files};parent=r0.n;produced=true;resumeRepair=true;
    lockedTests=Object.fromEntries(Object.entries(r0.files).filter(([n])=>RT.isTest(n,p.spec.profile)));
   }else if(ck&&plan.kind!=='revise'){
    files={...(ck.files||{})};
    const remaining=p.arch.files.filter(f=>!(f.path in files));const cloud=!!PROVIDERS[plan.routing.routes.generate.provider].cloud;
    const groups=remaining.length?batches({...p.arch,files:remaining},{single:cloud||remaining.length<=6,maxFiles:cloud?7:3}):[];
    for(const [i,g] of groups.entries()){
     const stage='GENERATE '+(i+1)+'/'+groups.length+' ('+g.group+', resumed)';p.job.stage=stage;save();
     const res=await generateFiles(p,plan,{system:systemFor(p.spec.profile,p.spec),user:batchUser(p,g,files,plan.instruction),maxTokens:outputBudget(g),onProgress:progressFor(p,stage)},files,'batch '+g.group);
     files=res.files;checkpoint('GENERATE',{files});jobLog(p,'Batch '+(i+1)+'/'+groups.length+' ('+g.group+'): '+res.count+' file(s) from '+res.out.engine.model+'.');
    }
   }else if(plan.kind==='revise'){
    const res=await generateFiles(p,plan,{system:systemFor(p.spec.profile,p.spec),user:reviseUser(p,base,plan.instruction,!PROVIDERS[plan.routing.routes.generate.provider].cloud),maxTokens:PROVIDERS[plan.routing.routes.generate.provider].cloud?10000:4000,onProgress:progressFor(p,'GENERATE (revision)')},files,'revision');
    files=res.files;jobLog(p,'Revision generated by '+res.out.engine.provider+'/'+res.out.engine.model+' ('+res.count+' file(s)).');
   }else if(plan.generation?.mode==='template'){
    const t=templateApp(p.spec,p.arch);if(!t||t.notCovered.length)throw hold('The template does not cover this architecture ('+(t?.notCovered||[]).join(', ')+'). Build with AI generation instead.');
    files=merge({files:Object.entries(t.files).map(([path,content])=>({path,content}))},files,p.spec.profile,null);
    jobLog(p,'Template build: '+t.covered.length+' files generated instantly for '+t.entities.map(e=>e.name).join(', ')+' (no AI needed). Every gate still applies.');
   }else{
    const groups=batches(p.arch,{single:!!PROVIDERS[plan.routing.routes.generate.provider].cloud||p.arch.files.length<=6,maxFiles:PROVIDERS[plan.routing.routes.generate.provider].cloud?7:3});
    for(const [i,g] of groups.entries()){
     const stage='GENERATE '+(i+1)+'/'+groups.length+' ('+g.group+')';p.job.stage=stage;save();
     const res=await generateFiles(p,plan,{system:systemFor(p.spec.profile,p.spec),user:batchUser(p,g,files,plan.instruction),maxTokens:outputBudget(g),onProgress:progressFor(p,stage)},files,'batch '+g.group);
     files=res.files;checkpoint('GENERATE',{files});jobLog(p,'Batch '+(i+1)+'/'+groups.length+' ('+g.group+'): '+res.count+' file(s) from '+res.out.engine.model+'.');
    }
   }
  }catch(e){p.job.status='FAILED';p.job.stage='DONE';jobLog(p,plan.signal?.aborted?'Build stopped by request.':'Generation stopped: '+e.message);
   if(!resumeRepair&&plan.kind!=='revise')checkpoint('GENERATE',{files,reason:clip(e.message,300)});
   else if(resumeRepair)p.checkpoint={...p.checkpoint,reason:clip(e.message,300),at:iso()};
   else checkpoint('GENERATE',{files:{},reason:clip(e.message,300)});
   jobLog(p,'Progress is saved. Click "Resume build" to continue from here — optionally with a cloud model.');save();return}
  // resumed repair: propose a fix for the saved revision's failures first
  if(resumeRepair){const r0=rev(p,parent);lastDiag=diagnose([...(r0.gates||[]),...(r0.verification?.gates||[])],files);
   const next=await repair(p,plan,files,lastDiag,plan.allowTestChanges?null:lockedTests,localFailures++,rctx);
   if(!next){p.job.status='FAILED';p.job.stage='DONE';p.checkpoint={...p.checkpoint,reason:'The repair call failed (see log).',at:iso()};jobLog(p,'Progress is saved. Click "Resume build" to try again, for example with a cloud model.');save();return}
   files=next}
  // v0.210.1: deterministic platform fixes first — no model time spent on mechanical rules.
  const autoFix=(f,{smoke})=>{const fx=autoFixFiles(f,{profileRuntime:RT.PROFILES[p.spec.profile].runtime,allow:RT.NPM_ALLOW,addSmokeFlow:smoke&&e2eOn()});
   if(fx.changes.length)jobLog(p,'Platform auto-fix: '+fx.changes.join('; ')+'.');return fx.files};
  files=autoFix(files,{smoke:!plan.baseRevision});
  // 2) Evaluate → diagnose → repair loop
  for(let attempt=0;attempt<=plan.repairBudget;attempt++){
   if(plan.signal?.aborted){jobLog(p,'Build stopped by request before the next verification.');break}
   let result;
   try{result=await evaluate(p,plan,files,parent,readyState,produced&&!plan.allowTestChanges?lockedTests:null)}
   catch(e){
    // Contract errors (missing files, test lock) become diagnosable failures.
    const gates=[{gate:'OUTPUT_CONTRACT',status:'FAIL',details:[e.message]}];lastDiag=diagnose(gates,files);history.push(lastDiag.signatureSet);
    jobLog(p,'Candidate rejected: '+e.message);attempts.push({attempt,result:'REJECTED',reason:clip(e.message,200)});
    if(attempt===plan.repairBudget||stalled())break;
    files=await repair(p,plan,files,lastDiag,plan.allowTestChanges?null:lockedTests,localFailures++,rctx);if(!files)break;files=autoFix(files,{smoke:false});continue;
   }
   if(!produced){lockedTests=Object.fromEntries(Object.entries(result.candidate.files).filter(([n])=>RT.isTest(n,p.spec.profile)));produced=true}
   const r=addRevision(p,{candidate:result.candidate,kind:attempt===0&&!plan.resume?plan.kind:'repair',plan,parent,summary:'',gates:result.gates,verification:result.verification});
   r.deps=result.depRecord;r.architectureSha256=p.arch.architectureSha256;r.screenshots=result.screenshots||[];r.security=result.security||null;
   for(const old of p.revisions.slice(0,-3))if(old.screenshots?.length)old.screenshots=[];save();
   parent=r.n;files={...result.candidate.files};
   jobLog(p,'Revision r'+r.n+' saved — '+result.verification.status+(result.verification.gates?.length?' ('+result.verification.gates.map(g=>g.gate+' '+g.status).join(', ')+')':''));
   if(result.verification.status==='PASS'){p.job.status='VERIFIED';p.job.stage='DONE';r.diagnostic=null;p.checkpoint=null;save();jobLog(p,'All gates passed: dependencies, build, tests against real services, smoke and security headers. Ready for preview and deployment.');audit('ship.revision_verified',{id:p.id,revision:r.n,digest:r.digest});return}
   if(result.verification.status==='HOLD'){p.job.status='AWAITING_VERIFY';p.job.stage='DONE';return}
   lastDiag=diagnose([...result.gates,...result.verification.gates],files);history.push(lastDiag.signatureSet);attempts.push({attempt,revision:r.n,failures:lastDiag.summary});
   jobLog(p,'Diagnosis: '+lastDiag.failures.map(f=>f.gate+(f.locations.length?' @ '+f.locations.slice(0,3).map(l=>l.path+(l.line?':'+l.line:'')).join(', '):'')).join(' | '));
   if(stalled()){jobLog(p,'The last repair produced the same failures — stopping early instead of spending more model calls.');break}
   if(attempt===plan.repairBudget)break;
   const next=await repair(p,plan,files,lastDiag,plan.allowTestChanges?null:lockedTests,localFailures++,rctx);if(!next)break;files=autoFix(next,{smoke:false});
  }
  const last=p.revisions.at(-1);
  p.job.status='FAILED';p.job.stage='DONE';
  if(last&&last.n>=(parent??0)&&(produced||plan.resume))checkpoint('REPAIR',{revision:last.n,reason:'Unresolved failures after '+attempts.length+' attempt(s).'});
  else if(!produced)checkpoint('GENERATE',{files,reason:'No valid candidate was produced.'});
  if(last&&lastDiag){last.diagnostic=diagnosticReport({project:p.id,revision:last.n,diag:lastDiag,attempts,reason:noProgress(history.filter(Boolean))?'NO_PROGRESS':'REPAIR_BUDGET_USED'});save()}
  jobLog(p,'HOLD: unresolved failures are recorded in the diagnostic report for r'+(last?.n??'—')+'. Nothing was marked as passing.');
 }
 /** v0.234.1: the locked tests behind the failures, shown read-only so the model sees what is expected. */
 function lockedTestContext(files,diag,lockedTests,budget){
  if(!lockedTests)return {};
  const named=new Set(diag.failures.flatMap(f=>(f.locations||[]).map(l=>l.path)).filter(n=>n in lockedTests));
  const e2e=diag.failures.some(f=>/E2E|UNIT_TESTS|ACCESS_CONTROL/.test(f.gate));
  const order=[...named,...(e2e?Object.keys(lockedTests).filter(n=>!named.has(n)&&diag.failures.some(f=>String(f.message||'').includes(n.split('/').pop().replace(/\.[^.]+$/,'')))):[])];
  const out={};let used=0;for(const n of order){const c=lockedTests[n];if(used+c.length>budget)continue;out[n]=c;used+=c.length}
  return out;
 }
 async function repair(p,plan,files,diag,lockedTests,localFailures,rctx=null){
  p.job.stage='REPAIR';save();
  // v0.210.1: local models get a small, focused repair (≤3 implicated files, ~18 KB context) so CPU-only
  // machines finish in minutes; unfixed files are picked up by the next repair round.
  const cloudRepair=!!PROVIDERS[plan.routing.routes.repair.provider].cloud;
  const focus=cloudRepair?diag:{...diag,implicated:diag.implicated.filter(n=>n in files).slice(0,3)};
  const ctxFiles=repairContext(files,focus,{budgetBytes:cloudRepair?180_000:18_000});
  const outFiles=Math.max(1,Math.min(cloudRepair?12:4,focus.implicated.length+1));
  if(!cloudRepair&&diag.implicated.length>focus.implicated.length)jobLog(p,'Focused local repair: '+focus.implicated.join(', ')+' now; '+(diag.implicated.length-focus.implicated.length)+' more file(s) in the next round.');
  const testCtx=lockedTestContext(files,focus,lockedTests,cloudRepair?60_000:8_000);
  try{
   const patch=!cloudRepair&&!rctx?.fullMode;
   const out=await router.call(plan,'repair',{projectId:p.id,system:systemFor(p.spec.profile,p.spec),user:repairUser(p,ctxFiles.files,ctxFiles.omitted,focus,lockedTests,testCtx,rctx?.feedback,patch),localFailures,numCtx:32768,maxTokens:cloudRepair?8000:patch?Math.min(2500,outFiles*500+600):Math.min(6000,outFiles*1100+800),onProgress:progressFor(p,'REPAIR')});
   jobLog(p,'Repair proposal from '+out.engine.provider+'/'+out.engine.model+(out.engine.escalated?' (escalated)':'')+': '+[...new Set([...(out.json.edits||[]).map(e=>e?.path),...(out.json.files||[]).map(f=>f.path)])].filter(Boolean).join(', ').slice(0,300)+(out.json.edits?.length?' ('+out.json.edits.length+' edit(s))':''));
   const merged=merge(out.json,files,p.spec.profile,null);const ed=merge.lastEdits;
   if(ed&&ed.failed.length){jobLog(p,ed.applied+' edit(s) applied, '+ed.failed.length+' could not be matched ('+ed.failed.slice(0,4).map(f=>f.path+': '+f.why).join('; ')+').');
    if(!ed.applied&&!(out.json.files||[]).length&&rctx&&!rctx.fullMode){rctx.fullMode=true;jobLog(p,'Asking again for whole changed files instead of edits.');return repair(p,plan,files,diag,lockedTests,localFailures,rctx)}}
   // v0.234.1: locked tests are restored instead of rejecting the whole proposal, so the application
   // changes in the same answer are still verified. The next repair is told what was discarded.
   const discarded=[];
   if(lockedTests){
    for(const n of Object.keys(merged))if(RT.isTest(n,p.spec.profile)&&!(n in lockedTests)){delete merged[n];discarded.push(n+' (new test)')}
    for(const [n,c] of Object.entries(lockedTests))if(merged[n]!==c){discarded.push(n);merged[n]=c}
   }
   const appChanged=Object.keys(merged).some(n=>merged[n]!==files[n])||Object.keys(files).some(n=>!(n in merged));
   if(discarded.length){
    jobLog(p,'Discarded proposed edits to locked tests: '+discarded.join(', ')+' — repairs must change the application, not its tests.');
    if(rctx)rctx.feedback='Your previous repair edited LOCKED tests ('+discarded.join(', ')+'). Those edits were DISCARDED. The tests define the required behaviour: change the application code (frontend pages/forms, API routes, validation, database) so that the locked tests pass exactly as written.';
   }else if(rctx)rctx.feedback=null;
   if(!appChanged){
    if(rctx)rctx.testOnly++;
    jobLog(p,'The repair changed no application files'+(discarded.length?' (it only tried to change tests)':'')+'.');
    if(!rctx||rctx.testOnly>=2){jobLog(p,'TCL-E401: the model keeps trying to change the tests instead of the app. Stopping to save calls. Options: resume with a stronger model, describe the expected behaviour in a change request, or — if the test itself is wrong — resume with "Allow test changes" (owner decision).');return null}
    jobLog(p,'Asking the model again, with the locked tests and this feedback.');
    return repair(p,plan,files,diag,lockedTests,localFailures+1,rctx);
   }
   if(rctx)rctx.testOnly=0;
   return merged;
  }catch(e){jobLog(p,plan.signal?.aborted?'Build stopped by request during the repair call.':'Repair call failed: '+e.message);return null}
 }

 // ------------------------- Preview / deploy / RC --------------------------
 async function prepareImage(p,r,{tag,readyState}){
  if(!r.deps?.volume)throw hold('Dependency volume missing for r'+r.n+'. Re-verify the revision.');
  const vol=await exec(['volume','inspect',r.deps.volume],{timeoutMs:8000});
  if(vol.code!==0){jobLog(p,'Re-installing pinned dependencies (volume was removed)…');
   const inst=await RT.installDependencies({projectId:p.id,profileId:p.spec.profile,deps:{...RT.parseDependencies(r.files,p.spec.profile)},lock:r.deps.lock,registry:r.deps.registry,audit:false,ready:readyState,workRoot,exec});
   if(inst.status!=='PASS')throw hold('Pinned re-install failed: '+(inst.details||[]).join(' '));r.deps.volume=inst.volume;save()}
  const build=await RT.buildFrontend({files:r.files,profileId:p.spec.profile,design:designOf(p),depVolume:r.deps.volume,ready:readyState,workRoot,exec});
  if(build.status!=='PASS')throw hold('Frontend rebuild failed: '+build.gates.map(g=>g.details.join(' ')).join(' '));
  return RT.buildImage({projectId:p.id,revision:r.n,digest:r.digest,files:r.files,profileId:p.spec.profile,design:designOf(p),assets:build.assets,depVolume:r.deps.volume,ready:readyState,buildRoot,exec,tag,auth:authOf(p)});
 }
 async function runDeploy(p,plan,r){
  const readyState=await ready(p.spec.profile);if(readyState.status!=='READY')throw hold(readyState.reason);
  p.dbPassword??=randomBytes(24).toString('base64url');save();
  jobLog(p,'Building image offline (pinned dependencies, platform-owned Dockerfile)…');
  const img=await prepareImage(p,r,{readyState});jobLog(p,'Image '+img.image+' built. Starting services and applying migrations…');
  p.job.stage='MIGRATE + START';save();
  const auth=authOf(p);
  if(auth&&!p.adminBootstrap){p.adminBootstrap={email:'admin@'+(p.spec.title.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'')||'app').slice(0,40)+'.local',password:randomBytes(15).toString('base64url')+'7q',createdAt:iso()};save();
   jobLog(p,'Created the first administrator sign-in for this app. Reveal it with "Show admin sign-in"; you must change the password at first sign-in.')}
  const res=await RT.deployFullStack({projectId:p.id,revision:r.n,previous:plan.previous,port:plan.port,profileId:p.spec.profile,files:r.files,dbPassword:p.dbPassword,ready:readyState,exec,fetchFn,health:healthOptions,destructiveAllowed:plan.destructiveApproved,
   auth,bootstrap:auth?{...p.adminBootstrap,mustChange:true}:null});
  if(res.migration)jobLog(p,'Migrations: '+res.migration.details.join('; '));
  return {...res,imageId:img.imageId};
 }
 async function runPreview(p,r){
  const readyState=await ready(p.spec.profile);if(readyState.status!=='READY')throw hold(readyState.reason);
  const tag=`tcl-ship-${p.id}:r${r.n}`;
  const img=await prepareImage(p,r,{tag,readyState});
  let port=0;for(let i=0;i<200&&!port;i++){const c=19000+Math.floor(Math.random()*900);if(await (await import('./phase150-ship-runtime.mjs')).portFree(c))port=c}
  if(p.preview)await RT.teardown({projectId:p.id,revision:p.preview.revision,kind:'preview',exec});
  const auth=authOf(p);const admin=auth?{email:'preview-admin@example.test',password:randomBytes(15).toString('base64url')+'7q',mustChange:false}:null;
  const res=await RT.deployFullStack({projectId:p.id,revision:r.n,previous:null,port,profileId:p.spec.profile,files:r.files,dbPassword:randomBytes(18).toString('base64url'),ready:readyState,exec,fetchFn,health:healthOptions,destructiveAllowed:true,kind:'preview',
   auth,bootstrap:admin,seeds:true});
  if(res.status!=='LIVE')throw hold('Preview did not become healthy: '+(res.reason||(res.logs||[]).slice(-5).join(' | ')));
  return {url:res.url,port,imageId:img.imageId,admin:admin?{email:admin.email,password:admin.password}:null};
 }
 function releaseCandidate(p,r,evidence,augment=null){
  const sbom={bomFormat:'TCL-SBOM-LITE',specVersion:'1',component:{name:p.spec.title,revision:r.n,digest:r.digest},
   dependencies:(r.deps?.resolved||[]).map(d=>({name:d.name,version:d.version,integrity:d.integrity,installScriptSkipped:!!d.installScript})),registry:r.deps?.registry||null};
  const files={};for(const [k,v] of Object.entries(r.files))files['source/'+k]=v;
  Object.assign(files,{'TCL-EVIDENCE.json':JSON.stringify(evidence,null,2),'TCL-SBOM.json':JSON.stringify(sbom,null,2),'TCL-ARCHITECTURE.json':JSON.stringify(p.arch,null,2),
   'Dockerfile':RT.dockerfile(p.spec.profile,{projectId:p.id,revision:r.n,digest:r.digest}),
   [RT.PROFILES[p.spec.profile].ecosystem==='npm'?'package-lock.json':'requirements.lock']:r.deps?.lock||'',
   'RELEASE-NOTES.md':`# ${p.spec.title} — release candidate r${r.n}\n\nStatus: ${r.verification?.status}\nDigest: ${r.digest}\n\nGates:\n${[...(r.gates||[]),...(r.verification?.gates||[])].map(g=>'- '+g.gate+': '+g.status).join('\n')}\n\nThis candidate has NOT been deployed to production. Production requires separate approval.\n`});
  if(r.diagnostic)files['TCL-DIAGNOSTIC.json']=JSON.stringify(r.diagnostic,null,2);
  files['TCL-QUALITY-SCORECARD.json']=JSON.stringify({revision:r.n,digest:r.digest,scorecard:r.verification?.scorecard||E2E.scorecard([...(r.gates||[]),...(r.verification?.gates||[])]),
   gates:[...(r.gates||[]),...(r.verification?.gates||[])].map(g=>({gate:g.gate,status:g.status,details:g.details})),metrics:r.verification?.e2eMetrics||null,
   note:'Automated checks only. The accessibility audit is a WCAG 2.2 AA automated subset — a manual review is still required for conformance claims.'},null,2);
  for(const s of r.screenshots||[])files['screenshots/'+s.name.replace(/[^a-z0-9-]/gi,'_')+'.jpg']=Buffer.from(s.dataUri.split(',')[1],'base64');
  const final=augment?augment(files):files;const buffer=E2E.zipFiles(final);return {buffer,sha256:sha(buffer),filename:`TCL-RC-${p.spec.title.replace(/[^A-Za-z0-9]+/g,'-').slice(0,40)}-r${r.n}.zip`};
 }
 async function reverifyRevision(p,r){
  const readyState=await ready(p.spec.profile);if(readyState.status!=='READY')throw hold('Verification HOLD: '+readyState.reason);
  const res=await evaluate(p,{registry:r.deps?.registry||settings().registry[RT.PROFILES[p.spec.profile].ecosystem]},r.files,r.n,readyState,null);
  r.gates=res.gates;r.verification=res.verification;if(res.depRecord)r.deps=res.depRecord;r.screenshots=res.screenshots||[];r.security=res.security||null;
  r.diagnostic=res.verification.status==='PASS'?null:diagnosticReport({project:p.id,revision:r.n,diag:diagnose([...res.gates,...(res.verification.gates||[])],r.files),attempts:[],reason:'REVERIFY_FAILED'});
  save();return res.verification;
 }
 return {reverifyRevision,draftArchitecture,updateArchitecture,approveArchitecture,architecturePlan,runArchitecture,buildPlan,runBuild,runDeploy,runPreview,releaseCandidate,
  destructive:(p,r)=>RT.destructiveMigrations(r.files,(p.deployments||[]).filter(d=>d.status==='LIVE').flatMap(d=>d.migrations||[]))};
}

 // v0.222.3: builds that stopped before checkpoints existed (v0.210.x) can still be resumed: from the
 // last revision when it failed its checks, or from the start when no revision was produced.
export function derivedCheckpoint(p,fullStack){
  if(!fullStack||p.archApproved!==p.arch?.architectureSha256)return null;
  if(!p.job||p.job.kind!=='build'||!['FAILED','INTERRUPTED','HOLD','CANCELLED'].includes(p.job.status))return null;
  const base={kind:'generate',baseRevision:null,instruction:'',specSha256:p.spec.specSha256,architectureSha256:p.arch.architectureSha256,at:p.job.finishedAt||new Date().toISOString(),reason:(p.job.log.at(-1)?.msg||'').slice(0,300)||null};
  const last=p.revisions.at(-1);
  if(last&&last.verification?.status!=='PASS')return {...base,stage:'REPAIR',revision:last.n};
  if(!last)return {...base,stage:'GENERATE',files:{}};
  return null;
 }
