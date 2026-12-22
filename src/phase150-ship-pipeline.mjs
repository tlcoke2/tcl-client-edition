/** TCL v0.150.0 — Phases 145–150: Build & Ship Studio orchestrator.
 *
 * Describe → Spec (editable, approved) → Design system → AI code generation
 * → static security gates → isolated container verification → bounded repair
 * (tests locked) → owner-confirmed local Docker deployment with health-checked
 * rollback → source-bound evidence.
 *
 * Every model call and every deployment is bound to an owner-approved SHA-256
 * plan digest. Project data is AES-256-GCM encrypted under .private.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
import {buildSpec,normalizeSpec,finalizeSpec,designSystem,designPreviewHtml,PROFILES,specCoreSha} from './phase150-ship-spec.mjs';
import {openMediaLibrary,mediaInUse} from './phase271-media.mjs';
import {validateMove,moveSummary} from './phase403-workspace-move.mjs';
import {validateCandidate,validatePath,staticGates,gatesPass,isTestFile,verifyInContainer,dockerReadiness,dockerExec,buildImage,
 deployRevision,stopDeployment,deploymentLogs,imageExists,containerState,portFree,platformFiles,dockerfile,composeFile,PORT_RANGE,BASE_IMAGE} from './phase150-ship-runtime.mjs';
import {describeDisclosure,PROVIDERS} from './phase150-ai-providers.mjs';
import {zipWebsite} from './phase26-web-platform.mjs';
import {openModelRouter,TASKS} from './phase162-model-router.mjs';
import {benchmarkLocal} from './phase236-local-tuning.mjs';
import {createFullStack,derivedCheckpoint} from './phase162-fullstack.mjs';
import * as RT2 from './phase162-runtime.mjs';
import {createSecurityCenter} from './phase186-security-center.mjs';
import {writeFileAtomic} from './phase208-reliability.mjs';
import {createReleasePipeline} from './phase193-release-pipeline.mjs';
import {assessAcceptance,acceptanceMarkdown} from './phase211-acceptance.mjs';
import {appDocs} from './phase212-app-docs.mjs';
import {openDeployVault} from './phase187-deploy-vault.mjs';
import {createCloudHttp} from './phase188-cloud-http.mjs';
import {createGitHub} from './phase189-github.mjs';
import {createRailway} from './phase190-railway.mjs';
import {createCloudflare} from './phase191-cloudflare.mjs';
/** Migrations as applied to the database: the revision's own plus platform-owned ones (e.g. 000_tcl_auth.sql). */
const migrationFiles=(p,r)=>RT2.withPlatformMigrations(r.files,p.spec.profile,p.spec.auth?.enabled&&p.spec.profile==='react-node-postgres'?{roles:p.spec.auth.roles}:null);

const sha=t=>createHash('sha256').update(t).digest('hex');
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const idOk=id=>/^[a-f0-9]{24}$/.test(id||'');
const clip=(s,n)=>String(s??'').slice(0,n);
const MAX_PROJECTS=30,MAX_REVISIONS=8,MAX_REPAIRS=3;
export const DEPLOY_CONFIRMATION='DEPLOY LOCALLY',ROLLBACK_CONFIRMATION='ROLLBACK',DESTRUCTIVE_CONFIRMATION='APPROVE DATA CHANGES';

// ------------------------------- Prompting ----------------------------------
const COMMON_RULES=`Rules that always apply:
- Reply with ONLY one JSON object: {"files":[{"path":"relative/path.ext","content":"full file text"}],"delete":[],"summary":"one paragraph"}. No markdown fences.
- Write complete, working, production-quality code. No placeholders, TODOs, lorem ipsum or fake "coming soon" sections. Use realistic copy derived from the brief.
- Never reference external URLs, CDNs, web fonts, analytics or trackers. Everything must be bundled locally. Use inline SVG files for icons/illustrations.
- A strict Content-Security-Policy is enforced: script-src 'self'; style-src 'self'. So: NO inline <script> code, NO onclick/on* attributes, NO javascript: URLs, NO <style> blocks, NO style="" attributes. Put JS in .js files loaded with <script src="..." defer> and CSS in .css files.
- Design system: link tokens.css BEFORE your own stylesheet and use its CSS variables everywhere (do not hard-code colours): --color-bg --color-surface --color-text --color-muted --color-border --color-primary --color-on-primary --color-accent --color-success --color-danger --color-focus --radius-sm/md/lg --space-1..7 --font-body --font-heading --text-xs..3xl --shadow-sm/md. Light/dark mode is already handled by tokens.css.
- Modern, polished UI: generous whitespace, clear hierarchy, responsive CSS grid/flex, mobile-first breakpoints, hover/focus states, subtle transitions respecting prefers-reduced-motion.
- Accessibility: semantic landmarks (header/nav/main/footer), one h1 per page, labelled form controls, alt text, visible focus, aria-live for status messages, keyboard operable.
- Do NOT create package.json, tokens.css, Dockerfile, compose files, dotfiles, tcl-* files, node_modules or lock files — the platform owns them.
- Allowed file types: .html .css .js .mjs .json .md .svg .txt .webmanifest. Max 40 files, 120 KB each.`;
const STATIC_RULES=`Target runtime: STATIC WEBSITE served by a hardened platform static server.
- Required: index.html plus one .html file for every page in the spec, styles.css, optional app.js (progressive enhancement only), optional assets/*.svg.
- Every page: <!doctype html>, lang, meta viewport, <title>, meta description, <link rel="stylesheet" href="tokens.css"> then styles.css, shared header navigation using relative links (e.g. about.html), shared footer.
- Optional 404.html. A static site cannot store form submissions: use a mailto: link or plain contact details instead of a submitting form.`;
const NODE_RULES=`Target runtime: NODE.JS 22 WEB APPLICATION using ONLY node: built-in modules and relative imports (no npm packages, no require()).
- Required files: server.mjs, public/index.html, public/styles.css, public/app.js, lib/*.mjs for domain logic and validation, tests/*.test.mjs.
- The platform provides ./tcl-http.mjs (do not create it). Import from it:
  import {sendJson, send, readJson, serveStatic, openJsonStore, HttpError, handleError} from './tcl-http.mjs';
  sendJson(res,status,data); readJson(req,limitBytes) -> parsed body (throws HttpError 400/413/415);
  serveStatic(req,res,new URL('./public/', import.meta.url)) -> true if it served a file;
  openJsonStore('name') -> {all(), get(id), create(obj)->item with id/createdAt/updatedAt, update(id,patch)->item|null, remove(id)->bool, clear()} persisted under DATA_DIR;
  throw new HttpError(400,'message') for validation errors; handleError(res,err) in a catch-all.
- server.mjs must: export function createServer(); route GET /health -> sendJson(res,200,{status:'ok'}); implement a JSON REST API under /api/... with full server-side validation;
  serve the frontend with serveStatic; return 404 JSON for unknown routes; wrap the handler in try/catch with handleError;
  only call listen when executed directly:
    import {pathToFileURL} from 'node:url';
    if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) createServer().listen(Number(process.env.PORT||8080), '0.0.0.0');
- Frontend: public/app.js uses fetch('/api/...') with JSON, renders data with textContent / createElement (never innerHTML with data), shows loading, empty and error states, confirms deletes.
- Tests: tests/*.test.mjs with import test from 'node:test' and import assert from 'node:assert/strict'. Test lib validation AND the HTTP API by starting createServer().listen(0) and calling it with fetch on 127.0.0.1. Close the server in each test. Tests must pass.
- Security: never use child_process, eval, new Function, vm, worker_threads, net/tls/dgram or outbound HTTP. Do not read files outside public/ except through openJsonStore. Limit string lengths and validate types, emails, numbers and dates.`;
function systemPrompt(profile){return `You are a senior full-stack engineer and product designer building a real, secure, modern application from an approved specification.\n${profile==='node-web-app'?NODE_RULES:STATIC_RULES}\n${COMMON_RULES}`;}
function filesForPrompt(files){return JSON.stringify(Object.entries(files).map(([path,content])=>({path,content})))}
function userPrompt({spec,kind,instruction,files,failures,media=''}){
 const parts=['APPROVED SPECIFICATION (JSON):',JSON.stringify({...spec,specSha256:undefined},null,1)];
 if(kind==='generate')parts.push('TASK: Generate the complete application now. Return every file.');
 if(kind==='revise')parts.push('CURRENT SOURCE FILES (JSON):',filesForPrompt(files),
  'TASK: Apply this change request to the current source: '+instruction,
  'Return ONLY files you add or change (full content of each) and list removed paths in "delete". Keep everything else working. Update or add tests for changed behaviour.');
 if(kind==='repair')parts.push('CURRENT SOURCE FILES (JSON):',filesForPrompt(files),
  'VERIFICATION FAILURES (fix ALL of them):',JSON.stringify(failures,null,1),
  'TASK: Repair the APPLICATION so every check passes. Tests under tests/ are LOCKED: do not return, change or delete any test file — fix the code instead. Return ONLY changed files (full content) and any removed paths in "delete".');
 if(instruction&&kind==='generate')parts.push('ADDITIONAL OWNER INSTRUCTIONS: '+instruction);
 if(media)parts.push(media); // v0.282: the owner's uploaded images
 return parts.join('\n\n');
}

// ---------------------------- Encrypted storage -----------------------------
function openStore(dir){
 if(fs.existsSync(dir)&&fs.lstatSync(dir).isSymbolicLink())throw hold('Symlinked ship store refused.');
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyFile=path.join(dir,'key.bin'),dataFile=path.join(dir,'projects.enc');
 if(!fs.existsSync(keyFile)){if(fs.existsSync(dataFile))throw hold('Ship store key missing: integrity HOLD. Restore .private from backup.');fs.writeFileSync(keyFile,randomBytes(32),{mode:0o600,flag:'wx'})}
 for(const f of [keyFile,dataFile])if(fs.existsSync(f)&&fs.lstatSync(f).isSymbolicLink())throw hold('Symlinked ship store file refused.');
 let key=fs.readFileSync(keyFile);if(key.length!==32)throw hold('Invalid ship store key.');
 const prevFile=path.join(dir,'key.previous');
 const dec=(k,raw)=>{const d=createDecipheriv('aes-256-gcm',k,raw.subarray(0,12));d.setAAD(Buffer.from('TCL_SHIP_V1'));d.setAuthTag(raw.subarray(12,28));
   const s=JSON.parse(Buffer.concat([d.update(raw.subarray(28)),d.final()]).toString('utf8'));if(!Array.isArray(s.projects))throw Error();return s};
 let state={projects:[],usage:[]};
 if(fs.existsSync(dataFile)){
  const raw=fs.readFileSync(dataFile);
  try{state=dec(key,raw)}
  catch{
   // v0.210: an interrupted key rotation leaves the previous key beside the store.
   if(fs.existsSync(prevFile)){try{const k=fs.readFileSync(prevFile);state=dec(k,raw);key=k;fs.writeFileSync(keyFile,k,{mode:0o600})}catch{throw hold('Ship store decryption/integrity HOLD. No data was reset.')}}
   else throw hold('Ship store decryption/integrity HOLD. No data was reset.')}
 }
 const seal=(k)=>{const body=Buffer.from(JSON.stringify(state));if(body.length>24_000_000)throw hold('Ship store limit reached; delete older projects.');
  const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',k,iv);c.setAAD(Buffer.from('TCL_SHIP_V1'));
  const raw=Buffer.concat([iv,Buffer.alloc(16),c.update(body),c.final()]);c.getAuthTag().copy(raw,12);return raw};
 function save(){writeFileAtomic(dataFile,seal(key))}
 /** v0.210: re-encrypts the store under a fresh key; crash-safe via key.previous. */
 function rotateKey(){const nk=randomBytes(32);fs.writeFileSync(prevFile,key,{mode:0o600});
  writeFileAtomic(dataFile+'.new',seal(nk));writeFileAtomic(keyFile+'.new',nk);fs.renameSync(keyFile+'.new',keyFile);fs.renameSync(dataFile+'.new',dataFile);key=nk;fs.rmSync(prevFile,{force:true});
  return {store:'build-and-ship',protection:'FILE_0600',rotatedAt:new Date().toISOString()}}
 return {state,save,rotateKey};
}

// ------------------------------- Orchestrator -------------------------------
export function openShipPipeline(privateDir,{gateway,audit=()=>{},exec=dockerExec,fetchFn=globalThis.fetch,readinessFn=null,now=()=>Date.now(),verifyTimeoutMs=240_000,healthOptions={},spawnFn=undefined,monitorMs=300_000,cloud={},commercial=null,extensions=null,aiCache=null,onJobEnd=null}={}){
 const root=path.join(privateDir,'ship-studio');
 const {state,save,rotateKey:rotateStoreKey}=openStore(root);
 const workRoot=path.join(root,'work'),buildRoot=path.join(root,'builds');
 const readiness=readinessFn||(()=>dockerReadiness({exec}));
 // v0.282: the owner's images — platform-owned files added to every build as /media/<name>.
 const media=openMediaLibrary(privateDir);
 const designOf=p=>({...p.design,media:media.forBuild(p.id)});
 const mediaNames=p=>media.list(p.id).map(x=>x.name);
 let busy=null;
 // Background jobs must never crash the server with an unhandled rejection.
 const guard=pr=>{pr.catch(e=>{try{console.error('[ship] background job error:',String(e?.message||e).slice(0,200))}catch{}});return pr};
 const safeSave=()=>{try{save()}catch(e){console.error('[ship] save failed:',String(e.message).slice(0,200))}};
 const iso=()=>new Date(now()).toISOString();

 // v0.162: registry settings (enterprise mirrors) and AI router.
 state.settings??={registry:{npm:'https://registry.npmjs.org/',pip:'https://pypi.org/simple'},previewMinutes:30};
 state.settings.e2e??={enabled:true};
 state.settings.security??={simulation:true};
 // v0.222: per-organisation usage metering and limits (no-ops when the commercial module is absent).
 const meter=(p,kind,amount=1,extra={})=>{try{commercial?.record(p?.orgId||'default',kind,amount,extra)}catch{}};
 const router=openModelRouter(state,{save:()=>save(),gateway,providers:PROVIDERS,now,cache:aiCache,hooks:{
  beforeCloud:org=>{if(!commercial)return;const m=new Date(now()).toISOString().slice(0,7);const cost=(state.router?.ledger||[]).filter(e=>e.org===org&&e.at.startsWith(m)).reduce((a,e)=>a+(e.costUsd||0),0);commercial.checkLimit(org,'cloud',{current:cost})},
  onUsage:(org,e)=>{try{commercial?.record(org,'aiCalls',1,{inputTokens:e.inputTokens||0,outputTokens:e.outputTokens||0,cloudCostUsd:e.costUsd||0})}catch{}},
  onBudget:row=>{try{audit('ai.budget_'+(row.state==='REACHED'?'reached':'warning'),{limit:row.id,spentUsd:row.spent,limitUsd:row.limit,project:row.project||null,forecastMonthUsd:row.forecastMonthUsd})}catch{}}}});
 const readinessFor=profileId=>RT2.isFullStack(profileId)?(readinessFn?readinessFn(profileId):RT2.readiness({profileId,exec})):readiness();
 const previewTimers=new Map();
 for(const p of state.projects)if(p.job?.status==='RUNNING'){p.job.status='INTERRUPTED';p.job.log.push({at:iso(),msg:'Workbench restarted during this job. No partial revision was kept beyond those listed.'})}
 save();

 const usage={count(){const d=iso().slice(0,10);return state.usage.filter(u=>u.day===d).length},
  record(provider){const d=iso().slice(0,10);state.usage=state.usage.filter(u=>u.day>=d).concat({day:d,provider});save()}};

 const find=id=>{if(!idOk(id))throw hold('Invalid project id.',400);const p=state.projects.find(x=>x.id===id);if(!p)throw hold('Project not found.',404);return p};
 const rev=(p,n)=>{const r=n==null?p.revisions.at(-1):p.revisions.find(x=>x.n===Number(n));if(!r)throw hold('Revision not found.',404);
  for(const [f,d] of Object.entries(r.digests))if(sha(r.files[f])!==d)throw hold('Stored revision integrity HOLD for '+f);return r};
 const summary=p=>({id:p.id,orgId:p.orgId||'default',title:p.spec.title,profile:p.spec.profile,profileLabel:p.spec.profileLabel,createdAt:p.createdAt,
  spec:p.spec,specApproved:p.specApproved===p.spec.specSha256,design:{tokens:p.design.tokens,designSha256:p.design.designSha256},
  revisions:p.revisions.map(r=>({n:r.n,digest:r.digest,parent:r.parent,kind:r.kind,provider:r.provider,model:r.model,cloud:r.cloud,at:r.at,
   summary:r.summary,fileCount:Object.keys(r.files).length,files:Object.keys(r.files).sort(),gates:r.gates,verification:r.verification,specSha256:r.specSha256,instruction:r.instruction||null,styleOf:r.styleOf??null})),
  job:p.job?{...p.job,log:p.job.log.slice(-60)}:null,checkpoint:(c=>c&&!(p.job?.status==='RUNNING')?{stage:c.stage,revision:c.revision??null,filesDone:Object.keys(c.files||{}).length,filesTotal:p.arch?.files?.length||null,at:c.at,reason:c.reason||null}:null)(p.checkpoint||derivedCheckpoint(p,RT2.isFullStack(p.spec.profile))),plan:p.plan?{digest:p.plan.digest,kind:p.plan.kind,expiresAt:p.plan.expiresAt}:null,
  port:p.port||null,live:p.live||null,deployments:(p.deployments||[]).slice(-12),
  fullStack:RT2.isFullStack(p.spec.profile),architecture:p.arch||null,architectureApproved:!!p.arch&&p.archApproved===p.arch.architectureSha256,preview:p.preview?{revision:p.preview.revision,url:p.preview.url,port:p.preview.port,expiresAt:p.preview.expiresAt,hasAdmin:!!p.preview.admin}:null,
  auth:p.spec.auth||null,hasDeployedAdmin:!!p.adminBootstrap,styleUndo:(p.styleHistory||[]).length,
  revisionExtras:Object.fromEntries(p.revisions.map(r=>[r.n,{scorecard:r.verification?.scorecard||null,screenshots:(r.screenshots||[]).length,metrics:r.verification?.e2eMetrics||null,diagnostic:r.diagnostic||null,deps:r.deps?{lockSha256:r.deps.lockSha256,packages:(r.deps.resolved||[]).length,audit:r.deps.audit?.status,counts:r.deps.audit?.counts||null,installScriptsSkipped:r.deps.installScriptsSkipped||[]}:null,architectureSha256:r.architectureSha256||null}]))});
 function jobLog(p,msg){p.job.log.push({at:iso(),msg:clip(msg,400)});if(p.job.log.length>200)p.job.log.splice(0,p.job.log.length-200);save()}
 const fs2=createFullStack({router,readiness:readinessFor,exec,fetchFn,workRoot,buildRoot,jobLog,addRevision:(...a)=>addRevision(...a),rev,save:()=>save(),iso,audit,healthOptions,settings:()=>state.settings,rulePacks:()=>extensions?.activePacks()||[],designOf,mediaPrompt:p=>media.promptFor(p.id)});

 function list(){return state.projects.map(p=>({id:p.id,orgId:p.orgId||'default',title:p.spec.title,profile:p.spec.profile,createdAt:p.createdAt,revisions:p.revisions.length,
  lastStatus:p.revisions.at(-1)?.verification?.status||null,live:p.live?.url||null,job:p.job?.status||null}))}
 function get(id){return summary(find(id))}
 function create({title,brief,profile,orgId='default'}){
  if(state.projects.length>=MAX_PROJECTS)throw hold('Project limit reached ('+MAX_PROJECTS+'). Delete an older project first.');
  if(commercial)commercial.checkLimit(orgId,'project',{projects:state.projects.filter(x=>(x.orgId||'default')===orgId).length});
  const spec=buildSpec({title,brief,profile:PROFILES[profile]?profile:null});
  const p={id:randomBytes(12).toString('hex'),orgId,createdAt:iso(),spec,design:designSystem(spec),specApproved:null,revisions:[],job:null,plan:null,deployments:[],live:null,port:null};
  state.projects.unshift(p);save();audit('ship.project_created',{id:p.id,profile:spec.profile,specSha256:spec.specSha256});return summary(p);
 }
 function updateSpec(id,input){
  const p=find(id);if(busy===id)throw hold('A job is running for this project.');
  const spec=finalizeSpec({...normalizeSpec({...p.spec,...input})});
  if(specCoreSha(spec)!==specCoreSha(p.spec))p.styleOf=[]; // v0.270: more than the look changed
  p.spec=spec;p.design=designSystem(spec);p.plan=null;if(RT2.isFullStack(spec.profile))fs2.draftArchitecture(p);else{p.arch=null;p.archApproved=null}
  save();audit('ship.spec_edited',{id,specSha256:spec.specSha256});return summary(p);
 }
 function approveSpec(id,specSha256){
  const p=find(id);if(specSha256!==p.spec.specSha256)throw hold('Specification changed since you reviewed it. Review the latest version.');
  p.specApproved=specSha256;if(RT2.isFullStack(p.spec.profile)&&(!p.arch||p.arch.profile!==p.spec.profile))fs2.draftArchitecture(p);
  save();audit('ship.spec_approved',{id,specSha256});return summary(p);
 }
 /** v0.270: change only the look (design tokens). The code is not touched, so the verified build can be
  * published again straight away with the new tokens.css. Every value is validated; colours keep WCAG AA contrast. */
 function restyle(id,patch,{actor=null}={}){
  const p=find(id);if(busy===id)throw hold('A job is running for this project. Try again when it has finished.');
  const allowed=['mood','mode','density','radius','brand','font','textSize'];const next={...p.spec.design};
  for(const k of allowed)if(k in (patch||{})){if(patch[k]===undefined||patch[k]===null||patch[k]==='')delete next[k];else next[k]=patch[k]}
  const spec=finalizeSpec({...p.spec,design:next});
  if(spec.specSha256===p.spec.specSha256)return {...summary(p),changed:false};
  const before={design:p.spec.design,specSha256:p.spec.specSha256};const wasApproved=p.specApproved===p.spec.specSha256;
  p.styleHistory=[...(p.styleHistory||[]),{at:iso(),design:before.design}].slice(-10);
  p.styleOf=[...new Set([...(p.styleOf||[]),before.specSha256])].slice(-40); // fingerprints that differ from the current one only in the look
  p.spec=spec;p.design=designSystem(spec);p.plan=null;if(wasApproved)p.specApproved=spec.specSha256;
  if(p.arch&&RT2.isFullStack(spec.profile)){/* architecture does not depend on the look */}
  save();audit('ship.restyled',{id,actor,from:before.specSha256.slice(0,12),to:spec.specSha256.slice(0,12),design:spec.design});
  return {...summary(p),changed:true};
 }
 /** v0.270: a new revision for a new look. The code is byte-for-byte the verified code of `from`
  * (same digest, gates, verification, dependency lock and security scan); only the platform's
  * tokens.css differs, and its colours are solved for WCAG AA contrast. A new revision number keeps
  * images and containers separate, so publishing it is an ordinary, health-checked deployment with rollback. */
 function styleRevision(id,from=null){
  const p=find(id);if(busy===id)throw hold('A job is running for this project.');
  const base=from!=null?rev(p,from):(p.live?rev(p,p.live.revision):[...p.revisions].reverse().find(r=>r.verification?.status==='PASS'&&gatesPass(r.gates||[])));
  if(!base)return null;
  if(base.specSha256!==p.spec.specSha256&&!(p.styleOf||[]).includes(base.specSha256))
   throw hold('r'+base.n+' was built for a different specification. Build a new revision instead.');
  const r={...structuredClone(base),n:(p.revisions.at(-1)?.n||0)+1,kind:'style',parent:base.n,styleOf:base.styleOf??base.n,summary:clip('New look ('+[p.spec.design.mood,p.spec.design.brand,p.spec.design.mode,p.spec.design.font,p.spec.design.radius,p.spec.design.textSize].filter(Boolean).join(', ')+'). Code identical to r'+base.n+'.',600),
   specSha256:p.spec.specSha256,designSha256:p.design.designSha256,at:iso()};
  p.revisions.push(r);while(p.revisions.length>MAX_REVISIONS){const i=p.revisions.findIndex(x=>x.n!==p.live?.revision&&x.n!==r.n);p.revisions.splice(i,1)}
  save();audit('ship.style_revision',{id,revision:r.n,from:base.n,digest:r.digest});return r.n;
 }
 function undoStyle(id,{actor=null}={}){
  const p=find(id);const last=(p.styleHistory||[]).at(-1);if(!last)throw hold('There is no earlier look to go back to.',400);
  const r=restyle(id,{mood:undefined,mode:undefined,density:undefined,radius:undefined,brand:undefined,font:undefined,textSize:undefined,...last.design},{actor});
  p.styleHistory=p.styleHistory.slice(0,-2); // drop the entry restyle() just added and the one we restored
  save();return r;
 }
 /** v0.270: one-click building — the person's "Build it" approves the specification and the platform's
  * deterministic architecture as they stand (both are recorded in the audit log with their fingerprints). */
 function autoApprove(id,{actor=null}={}){
  const p=find(id);p.specApproved=p.spec.specSha256;
  if(RT2.isFullStack(p.spec.profile)){if(!p.arch||p.arch.profile!==p.spec.profile)fs2.draftArchitecture(p);fs2.approveArchitecture(p,p.arch.architectureSha256)}
  save();audit('ship.auto_approved',{id,actor,specSha256:p.spec.specSha256,architectureSha256:p.arch?.architectureSha256||null});return summary(p);
 }
 /** v0.294: what the Cleanup Center must keep for each app — the live image, the two most recent earlier
  * live images (for “Go back”), and the dependency volumes those versions and the latest revision use. */
 function dockerKeep(){
  return {loaded:true,projects:state.projects.map(p=>{
   const live=p.live?.revision??null;
   const earlier=[...new Set((p.deployments||[]).filter(d=>d.status==='LIVE'&&d.revision!==live).map(d=>d.revision))].sort((a,b)=>b-a).slice(0,2);
   const keepImages=[...(live!=null?[live]:[]),...earlier];
   const latest=p.revisions.at(-1)?.n;
   const keepVolumes=[...new Set(p.revisions.filter(r=>keepImages.includes(r.n)||r.n===latest).map(r=>r.deps?.volume).filter(Boolean))];
   return {id:p.id,title:p.spec.title,live,keepImages,keepVolumes}})};
 }
 // ---------------- v0.282: images and "Download my website" ----------------
 function liveFiles(p){const n=p.live?.revision;return n!=null?(p.revisions.find(r=>r.n===n)?.files||{}):{}}
 const mediaApi={
  list:id=>{const p=find(id);const names=media.list(id).map(x=>x.name);const used=new Set(mediaInUse(liveFiles(p),names));return media.list(id).map(x=>({...x,inUse:used.has(x.name)}))},
  add:(id,input,{actor=null}={})=>{find(id);const r=media.add(id,input);if(!r.duplicate)audit('ship.media_added',{id,actor,name:r.name,bytes:r.bytes,sha256:r.sha256,metadataRemoved:r.metadataRemoved});return r},
  describe:(id,name,description)=>{find(id);return media.describe(id,name,description)},
  remove:(id,name,{actor=null}={})=>{const p=find(id);const names=media.list(id).map(x=>x.name);const r=media.remove(id,name,{inUse:mediaInUse(liveFiles(p),names)});audit('ship.media_removed',{id,actor,name});return r},
  bytes:(id,name)=>{find(id);return media.bytes(id,name)}
 };
 /** A ready-to-host copy of a website: the verified pages, the design tokens and the images. */
 function exportSite(id,n=null){
  const p=find(id);if(p.spec.profile!=='static-web')throw hold('Only websites can be downloaded ready to host. For apps, use the source download.',400);
  const r=n!=null?rev(p,n):(p.live?rev(p,p.live.revision):[...p.revisions].reverse().find(x=>x.verification?.status==='PASS'&&gatesPass(x.gates||[])));
  if(!r)throw hold('Build the website first.',400);
  if(!(r.verification?.status==='PASS'&&gatesPass(r.gates||[])))throw hold('r'+r.n+' did not pass its checks, so it cannot be downloaded as a website.');
  const plat=platformFiles(p.spec.profile,designOf(p));const files={};
  for(const [k,v] of Object.entries(r.files))if(!/^tests\//.test(k))files[k]=v;
  for(const [k,v] of Object.entries(plat))if(k!=='package.json')files[k]=v;
  files['README-HOSTING.txt']=['"'+p.spec.title+'" — website files (version r'+r.n+', checked by TCL on '+String(r.at).slice(0,10)+').','',
   'To put it on the internet, upload the CONTENTS of this folder (index.html at the top) to any static web host:',
   ' - Netlify Drop: drag the folder onto app.netlify.com/drop',' - Cloudflare Pages, GitHub Pages, or your existing web hosting (upload to public_html)','',
   'The site has no server code and needs no database. Images are in media/.','If the site will live in a sub-folder (for example example.com/shop/) rather than at the root of a domain, links to /media/ need that folder name added.',''].join('\r\n');
  const buffer=zipWebsite(files,{maxFile:4*1024*1024});audit('ship.site_exported',{id,revision:r.n,sha256:sha(buffer)});
  return {buffer,sha256:sha(buffer),filename:(p.spec.title.replace(/[^A-Za-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,40)||'website')+'-r'+r.n+'.zip',revision:r.n};
 }
 function remove(id,confirmTitle){
  const p=find(id);if(busy===id)throw hold('A job is running for this project.');
  if(p.live)throw hold('Stop the live deployment before deleting this project.');
  if(confirmTitle!==p.spec.title)throw hold('Type the exact project title to delete it.',400);
  state.projects=state.projects.filter(x=>x!==p);save();media.forget(id);audit('ship.project_deleted',{id});return {deleted:true};
 }
 // v0.414: move a project to another client workspace (organisation). Owner action in the server layer.
 function assignOrg(id,toOrg,{by='owner'}={}){
  const p=find(id);const from=p.orgId||'default';
  if(busy===id)throw hold('A job is running for this project; wait for it to finish before moving it.');
  let toExists=true;if(commercial){try{commercial.org(String(toOrg))}catch{toExists=false}}
  const {from:f,to:t}=validateMove({from,to:toOrg,toExists});
  if(commercial)commercial.checkLimit(t,'project',{projects:state.projects.filter(x=>(x.orgId||'default')===t).length});
  let cloudCreds=[];try{const st=vaultFor(f).status();cloudCreds=Object.entries(st).filter(([,v])=>v&&v.configured).map(([k])=>k)}catch{}
  const sum=moveSummary({title:p.spec.title,from:f,to:t,cloudCredsInFrom:cloudCreds,hasLiveLocal:!!p.live});
  p.orgId=t;save();audit('ship.project_moved_workspace',{id,from:f,to:t,by});
  return {...sum,id,project:summary(p)};
 }
 function designPreview(id){const p=find(id);return designPreviewHtml(p.spec,p.design)}
 function files(id,n){const r=rev(find(id),n);return {n:r.n,digest:r.digest,files:r.files,notice:'Generated source for review. It is only executed inside the isolated container.'}}

 // ----- Build plan (generate/revise + bounded repair), approved by digest -----
 async function buildPlan(id,{provider='ollama',model,instruction='',repairBudget=2,baseRevision=null,generation='auto'}={}){
  const p=find(id);
  if(p.specApproved!==p.spec.specSha256)throw hold('Approve the specification before building.');
  if(busy)throw hold('Another build or deployment is running. Wait for it to finish.');
  if(RT2.isFullStack(p.spec.profile)){
   if(arguments[1]?.resume&&!p.checkpoint){const d=derivedCheckpoint(p,RT2.isFullStack(p.spec.profile));if(d){p.checkpoint=d;save()}}
   const plan=await fs2.buildPlan(p,{provider,model,instruction,repairBudget,baseRevision,generation,allowEscalation:arguments[1]?.allowEscalation,resume:!!arguments[1]?.resume,allowTestChanges:!!arguments[1]?.allowTestChanges,gatewayValidate:(a,b)=>gateway.validateChoice(a,b),probe:gateway.probe?(m=>gateway.probe(m)):null});
   p.plan=plan;save();return plan;
  }
  if(arguments[1]?.resume)throw hold('Resume is available for full-stack projects. Plan a new build instead.',400);
  await gateway.validateChoice(provider,model);
  const budget=Math.max(0,Math.min(MAX_REPAIRS,Number.parseInt(repairBudget,10)||0));
  const text=clip(String(instruction||'').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,' ').trim(),3000);
  const base=baseRevision!=null||p.revisions.length?rev(p,baseRevision):null;
  const kind=base&&text?'revise':'generate';
  if(base&&!text)throw hold('Describe the change you want for the next revision (or start a new project).',400);
  const user=userPrompt({spec:p.spec,kind,instruction:text,files:base?.files,media:media.promptFor(p.id)});
  const system=systemPrompt(p.spec.profile);
  const disclosure=describeDisclosure({provider,model,system,user});
  if(PROVIDERS[provider].cloud&&disclosure.secretFindings.length)throw hold('Outbound secret screen HOLD ('+disclosure.secretFindings.join(', ')+'). Remove credentials or personal data from the brief/spec first.');
  const plan={kind,provider,model,instruction:text,repairBudget:budget,baseRevision:base?.n??null,baseDigest:base?.digest??null,
   specSha256:p.spec.specSha256,designSha256:p.design.designSha256,disclosure,maxModelCalls:1+budget,routing:{routes:{generate:{provider,model},repair:{provider,model}},escalation:null},expiresAt:new Date(now()+15*60_000).toISOString()};
  plan.digest=sha(JSON.stringify({projectId:id,...plan}));
  p.plan=plan;save();
  return {...plan,cloudNotice:PROVIDERS[provider].cloud?`Approving sends the specification${base?' and current source files':''} (${disclosure.bytes.toLocaleString()} bytes, SHA-256 ${disclosure.payloadSha256.slice(0,16)}…) to ${disclosure.destination}. Repair rounds send generated source and failure output to the same provider. Each request is secret-screened first.`:'Runs entirely on this computer through Ollama. Nothing leaves the machine.'};
 }
 // v0.234.1: stop a running build. AI calls are aborted at once; a Docker verification in progress
 // finishes first. Progress stays saved, so the build can be resumed.
 const aborts=new Map();
 function cancel(id){const p=find(id);if(busy!==id||p.job?.status!=='RUNNING')throw hold('No build is running for this project.');
  const ac=aborts.get(id);if(ac&&!ac.signal.aborted)ac.abort(new Error('Build cancelled by the owner'));
  jobLog(p,'Stop requested — stopping after the current step. Progress is saved.');save();audit('ship.build_cancelled',{id});return {job:p.job}}
 function startBuild(id,planDigest){
  const p=find(id);
  if(busy)throw hold('Another job is running.');
  if(!p.plan||p.plan.digest!==planDigest||!['generate','revise','architecture'].includes(p.plan.kind))throw hold('Plan changed or expired. Review the plan again.');
  if(p.plan.architectureSha256&&p.plan.architectureSha256!==p.arch?.architectureSha256)throw hold('Architecture changed after planning.');
  if(Date.parse(p.plan.expiresAt)<now())throw hold('Plan expired. Create a new plan.');
  if(p.plan.specSha256!==p.spec.specSha256)throw hold('Specification changed after planning.');
  if(commercial&&p.plan.kind!=='architecture'){const d=iso().slice(0,10);commercial.checkLimit(p.orgId||'default','build',{todayBuilds:state.projects.filter(x=>(x.orgId||'default')===(p.orgId||'default')).reduce((n,x)=>n+((x.buildDays||{})[d]||0),0)})}
  const plan=p.plan;p.plan=null;busy=id;plan.orgId=p.orgId||'default';
  const ac=new AbortController();aborts.set(id,ac);plan.signal=ac.signal;
  if(plan.kind!=='architecture'){const d=iso().slice(0,10);p.buildDays={[d]:((p.buildDays||{})[d]||0)+1};meter(p,'builds')}
  p.job={id:randomBytes(8).toString('hex'),kind:plan.kind==='architecture'?'architecture':'build',status:'RUNNING',stage:plan.kind==='architecture'?'ARCHITECTURE':'GENERATE',startedAt:iso(),finishedAt:null,planDigest,log:[]};
  save();audit('ship.build_approved',{id,planDigest,kind:plan.kind,provider:plan.provider,model:plan.model,cloud:(plan.routing?.engines||[{provider:plan.provider}]).some(e=>PROVIDERS[e.provider]?.cloud)});
  const work=plan.kind==='architecture'?fs2.runArchitecture(p,plan):plan.fullStack?fs2.runBuild(p,plan):runBuild(p,plan);
  const done=guard(work.catch(e=>{p.job.status='HOLD';try{jobLog(p,'HOLD: '+e.message)}catch{}}).finally(()=>{p.job.finishedAt=iso();busy=null;aborts.delete(id);if(ac.signal.aborted&&!['VERIFIED'].includes(p.job.status)){p.job.status='CANCELLED';p.job.stage='DONE'}try{onJobEnd?.(summary(p))}catch{}if(p.job.status==='VERIFIED')meter(p,'verified');safeSave()}));
  return {job:p.job,done};
 }
 async function callModel(p,plan,kind,files,failures){
  jobLog(p,(kind==='repair'?'Repair':'Generation')+' request → '+plan.provider+' / '+plan.model+(PROVIDERS[plan.provider].cloud?' (cloud, approved)':' (local)'));
  const out=await router.call(plan,kind==='repair'?'repair':'generate',{projectId:p.id,system:systemPrompt(p.spec.profile),
   user:userPrompt({spec:p.spec,kind,instruction:plan.instruction,files,failures,media:media.promptFor(p.id)})});
  return out.json;
 }
 function mergeCandidate(json,baseFiles,profile,lockedTests){
  if(!json||typeof json!=='object'||!Array.isArray(json.files))throw hold('Model output was not {"files":[...]} JSON.',422);
  const merged=baseFiles?{...baseFiles}:{};
  for(const d of Array.isArray(json.delete)?json.delete.slice(0,40):[]){const n=validatePath(d);delete merged[n]}
  for(const f of json.files){if(f&&typeof f.path==='string'){const n=validatePath(f.path);merged[n]=f.content}}
  return validateCandidate({files:Object.entries(merged).map(([path,content])=>({path,content}))},profile,{lockedTests});
 }
 function addRevision(p,{candidate,kind,plan,parent,summary,gates,verification}){
  const r={n:(p.revisions.at(-1)?.n||0)+1,kind,parent,files:candidate.files,digests:candidate.digests,digest:candidate.digest,provider:plan.provider,model:plan.model,
   cloud:!!PROVIDERS[plan.provider].cloud,summary:clip(summary,600),gates,verification,specSha256:p.spec.specSha256,designSha256:p.design.designSha256,at:iso(),
   ...(plan.instruction?{instruction:clip(plan.instruction,400)}:{}),mediaSha256:media.fingerprint(p.id)};
  p.revisions.push(r);
  // Keep history bounded, but never drop the live revision.
  while(p.revisions.length>MAX_REVISIONS){const i=p.revisions.findIndex(x=>x.n!==p.live?.revision);p.revisions.splice(i,1)}
  save();return r;
 }
 async function runBuild(p,plan){
  const base=plan.baseRevision!=null?rev(p,plan.baseRevision):null;
  let files=base?.files||null,lockedTests=null,failures=null,parent=base?.n??null;
  const ready=await readiness();
  if(ready.status!=='READY')jobLog(p,'Container verification unavailable: '+ready.reason+' Source gates will still run; deployment stays on HOLD until verification passes.');
  let produced=false;
  for(let attempt=0;attempt<=plan.repairBudget;attempt++){
   // Until a valid revision exists in this build, retry the original task.
   const kind=produced?'repair':plan.kind;
   p.job.stage=attempt===0?'GENERATE':'REPAIR '+attempt+'/'+plan.repairBudget;save();
   let candidate,summary='';
   try{
    const json=await callModel(p,plan,kind,files,failures);
    summary=typeof json.summary==='string'?json.summary:'';
    candidate=mergeCandidate(json,kind==='generate'?null:files,p.spec.profile,kind==='repair'?lockedTests:null);
   }catch(e){
    jobLog(p,'Model output rejected: '+e.message);
    if(attempt===plan.repairBudget){p.job.status='FAILED';p.job.stage='DONE';jobLog(p,'Build stopped: no valid candidate within the approved budget.');return}
    if(produced)failures=[{gate:'OUTPUT_CONTRACT',status:'FAIL',details:[e.message]},...(failures||[])].slice(0,12);
    continue;
   }
   produced=true;
   if(kind!=='repair')lockedTests=Object.fromEntries(Object.entries(candidate.files).filter(([n])=>isTestFile(n)));
   p.job.stage='SECURITY GATES';save();
   const gates=staticGates(candidate.files,p.spec.profile,{media:mediaNames(p)});
   jobLog(p,'Static gates: '+gates.map(g=>g.gate+' '+g.status).join(', '));
   let verification={status:'NOT_RUN',reason:'Static gates failed; container not started.',gates:[]};
   if(gatesPass(gates)){
    if(ready.status==='READY'){
     p.job.stage='CONTAINER VERIFY';save();jobLog(p,'Running isolated container verification (offline, read-only, non-root)…');
     verification=await verifyInContainer({files:candidate.files,profile:p.spec.profile,design:designOf(p),workRoot,readiness:ready,exec,timeoutMs:verifyTimeoutMs});
     verification.at=iso();
     jobLog(p,'Container: '+verification.gates.map(g=>g.gate+' '+g.status).join(', '));
    }else verification={status:'HOLD',reason:ready.reason,gates:[]};
   }
   const r=addRevision(p,{candidate,kind,plan,parent,summary,gates,verification});
   jobLog(p,'Revision r'+r.n+' saved ('+Object.keys(candidate.files).length+' files, '+verification.status+').');
   files=candidate.files;parent=r.n;
   if(verification.status==='PASS'){p.job.status='VERIFIED';p.job.stage='DONE';jobLog(p,'All gates passed. Ready for owner-approved deployment.');audit('ship.revision_verified',{id:p.id,revision:r.n,digest:r.digest});return}
   if(verification.status==='HOLD'){p.job.status=gatesPass(gates)?'AWAITING_VERIFY':'FAILED';p.job.stage='DONE';if(!gatesPass(gates)&&attempt<plan.repairBudget){failures=gates.filter(g=>g.status==='FAIL');continue}return}
   failures=[...gates,...verification.gates].filter(g=>g.status==='FAIL');
   if(attempt===plan.repairBudget){p.job.status='FAILED';p.job.stage='DONE';jobLog(p,'Repair budget used. Review failures, then plan a revision with clearer instructions or a stronger model.');return}
   jobLog(p,'Failures to repair: '+failures.map(f=>f.gate).join(', '));
  }
 }
 async function reverify(id,n){
  const p=find(id);if(busy)throw hold('Another job is running.');
  const r=rev(p,n);
  if(RT2.isFullStack(p.spec.profile)){busy=id;p.job={id:randomBytes(8).toString('hex'),kind:'verify',status:'RUNNING',stage:'VERIFY',startedAt:iso(),finishedAt:null,log:[]};save();
   const done=guard((async()=>{try{const v=await fs2.reverifyRevision(p,r);p.job.status=v.status==='PASS'?'VERIFIED':'FAILED';jobLog(p,'Re-verification of r'+r.n+': '+(v.gates||[]).map(g=>g.gate+' '+g.status).join(', '))}catch(e){p.job.status='HOLD';jobLog(p,'HOLD: '+e.message)}finally{p.job.stage='DONE';p.job.finishedAt=iso();busy=null;safeSave()}})());
   return {job:p.job,done}}
  const ready=await readiness();if(ready.status!=='READY')throw hold('Container verification HOLD: '+ready.reason);
  busy=id;p.job={id:randomBytes(8).toString('hex'),kind:'verify',status:'RUNNING',stage:'CONTAINER VERIFY',startedAt:iso(),finishedAt:null,log:[]};save();
  const done=guard((async()=>{try{
   const v=await verifyInContainer({files:r.files,profile:p.spec.profile,design:designOf(p),workRoot,readiness:ready,exec,timeoutMs:verifyTimeoutMs});v.at=iso();
   r.verification=v;r.gates=staticGates(r.files,p.spec.profile,{media:mediaNames(p)});p.job.status=v.status==='PASS'&&gatesPass(r.gates)?'VERIFIED':'FAILED';
   jobLog(p,'Re-verification of r'+r.n+': '+v.gates.map(g=>g.gate+' '+g.status).join(', '));
  }catch(e){p.job.status='HOLD';jobLog(p,'HOLD: '+e.message)}finally{p.job.stage='DONE';p.job.finishedAt=iso();busy=null;safeSave()}})());
  return {job:p.job,done};
 }

 // --------------------------------- Deploy ----------------------------------
 async function choosePort(p){
  if(p.port)return p.port;
  const used=new Set(state.projects.map(x=>x.port).filter(Boolean));
  const start=PORT_RANGE[0]+(parseInt(p.id.slice(0,6),16)%400);
  for(let i=0;i<=PORT_RANGE[1]-PORT_RANGE[0];i++){const port=PORT_RANGE[0]+((start-PORT_RANGE[0]+i)%(PORT_RANGE[1]-PORT_RANGE[0]+1));
   if(!used.has(port)&&await portFree(port)){p.port=port;save();return port}}
  throw hold('No free local port in '+PORT_RANGE.join('–'));
 }
 async function deployPlan(id,n){
  const p=find(id);if(busy)throw hold('Another job is running.');
  const r=rev(p,n);
  if(r.verification?.status!=='PASS'||!gatesPass(r.gates||[]))throw hold('Only a revision that passed every security gate and container verification can be deployed.');
  if(r.specSha256!==p.spec.specSha256)throw hold('The specification changed after r'+r.n+' was built. Build a new revision first.');
  // Phase 184: security release gate — open findings of medium severity or above block deployment.
  const dec=sc.decision(p,r);
  if(!dec.allowed)throw hold('Security release gate: '+dec.blockers.length+' open finding(s) of medium severity or above in r'+r.n+' ('+dec.blockers.slice(0,4).map(f=>f.severity+' '+f.rule).join(', ')+(dec.blockers.length>4?', …':'')+'). Fix them, or in Security Center mark them as false positives or accept the risk with a justification.');
  const ready=await readinessFor(p.spec.profile);if(ready.status!=='READY')throw hold('Deployment HOLD: '+ready.reason);
  const port=await choosePort(p);const full=RT2.isFullStack(p.spec.profile);
  const destructive=full?RT2.destructiveMigrations(r.files,p.appliedMigrations||[]):[];
  if(full)for(const [name,h] of Object.entries(p.migrationShas||{})){const f=migrationFiles(p,r)['migrations/'+name];
   if(f!==undefined&&sha(f)!==h)throw hold('r'+r.n+' edits migration '+name+', which is already applied to the live database. Released migrations are immutable — add a new numbered migration instead.')}
  const plan={kind:'deploy',fullStack:full,revision:r.n,revisionDigest:r.digest,verificationImage:r.verification.imageId,baseImage:full?RT2.runtimeImage(p.spec.profile):BASE_IMAGE,baseImageId:full?ready.images[RT2.runtimeImage(p.spec.profile)]:ready.imageId,port,
   previous:p.live?.revision??null,bind:'127.0.0.1',destructiveMigrations:destructive,lockSha256:r.deps?.lockSha256||null,security:{open:dec.counts.open,triaged:dec.counts.triaged},preBackup:!!(sc.isPg(p)&&p.live),expiresAt:new Date(now()+10*60_000).toISOString()};
  plan.digest=sha(JSON.stringify({projectId:id,...plan}));p.plan=plan;save();
  if(full)return {...plan,confirmation:DEPLOY_CONFIRMATION,destructiveConfirmation:destructive.length?DESTRUCTIVE_CONFIRMATION:null,url:`http://127.0.0.1:${port}/`,
   hardening:['Platform-owned Dockerfile; offline image build from the pinned lockfile '+(r.deps?.lockSha256||'').slice(0,12)+'…','Non-root user, read-only filesystem, all capabilities dropped, no-new-privileges, memory/CPU/PID limits',
    ...(RT2.PROFILES[p.spec.profile].services.includes('postgres')?['PostgreSQL 17 on a private Docker network (never published); persistent volume tcl-ship-'+id+'-pg','SQL migrations applied in order inside a transaction; released migrations are immutable']:[]),
    'Published on 127.0.0.1 only','Health-checked with automatic rollback of the application (database changes are forward-only)',
    'Security release gate passed: no open findings of medium severity or above'+(dec.counts.triaged?' ('+dec.counts.triaged+' triaged with recorded justifications)':''),
    ...(plan.preBackup?['A database backup is taken and test-restored before any migration runs; the deployment stops if it cannot be verified']:[]),'Isolation posture of the running containers is checked after start',
    ...(destructive.length?['⚠ Destructive migration(s): '+destructive.join(', ')+' — requires typing '+DESTRUCTIVE_CONFIRMATION]:[])]};
  return {...plan,confirmation:DEPLOY_CONFIRMATION,url:`http://127.0.0.1:${port}/`,
   hardening:['Platform-owned Dockerfile, offline build (--network=none, no image pulls)','Non-root user 1000, read-only filesystem, all Linux capabilities dropped, no-new-privileges',
    'Memory 384 MB, 1 CPU, 128 processes','Published on 127.0.0.1 only (not reachable from your network)','Health-checked; automatic rollback if the new revision is unhealthy','Persistent data in Docker volume tcl-ship-'+id+'-data']};
 }
 function startDeploy(id,planDigest,confirmation,destructiveConfirmation){
  const p=find(id);if(busy)throw hold('Another job is running.');
  if(confirmation!==DEPLOY_CONFIRMATION)throw hold('Type '+DEPLOY_CONFIRMATION+' to confirm.',400);
  if(p.plan?.destructiveMigrations?.length&&destructiveConfirmation!==DESTRUCTIVE_CONFIRMATION)throw hold('This deployment changes or deletes data ('+p.plan.destructiveMigrations.join(', ')+'). Type '+DESTRUCTIVE_CONFIRMATION+' to approve.',400);
  if(!p.plan||p.plan.kind!=='deploy'||p.plan.digest!==planDigest)throw hold('Deployment plan changed or expired. Review it again.');
  if(Date.parse(p.plan.expiresAt)<now())throw hold('Deployment plan expired.');
  const plan=p.plan;p.plan=null;const r=rev(p,plan.revision);
  if(r.digest!==plan.revisionDigest)throw hold('Revision digest mismatch.');
  busy=id;p.job={id:randomBytes(8).toString('hex'),kind:'deploy',status:'RUNNING',stage:'IMAGE BUILD',startedAt:iso(),finishedAt:null,planDigest,log:[]};save();
  audit('ship.deploy_approved',{id,revision:r.n,digest:r.digest,port:plan.port});
  plan.destructiveApproved=!!plan.destructiveMigrations?.length;
  const done=guard((async()=>{try{
   if(plan.fullStack){
    if(plan.preBackup){p.job.stage='BACKUP';save();jobLog(p,'Taking a database backup and test-restoring it before deployment…');
     const b=await sc.backupNow(id,{reason:'before deploying r'+r.n});
     if(b.verification?.status!=='VERIFIED')throw hold('The pre-deployment backup could not be verified ('+(b.verification?.details||[]).join(' ')+'). Nothing was changed.');
     jobLog(p,'Backup '+b.id+' verified: '+b.verification.details.join(' '));}
    const res=await fs2.runDeploy(p,plan,r);
    const record={revision:r.n,digest:r.digest,imageId:res.imageId||null,port:plan.port,status:res.status,at:iso(),url:res.url||null,restoredRevision:res.restoredRevision??null,migrations:res.migration?.applied||[]};
    p.deployments=[...(p.deployments||[]),record].slice(-30);
    if(res.migration?.applied?.length){p.appliedMigrations=[...new Set([...(p.appliedMigrations||[]),...res.migration.applied])];
     p.migrationShas={...(p.migrationShas||{}),...Object.fromEntries(res.migration.applied.map(n=>[n,migrationFiles(p,r)['migrations/'+n]]).filter(([,c])=>typeof c==='string').map(([n,c])=>[n,sha(c)]))}}
    if(res.status==='LIVE'){meter(p,'deployments');p.live={revision:r.n,url:res.url,port:plan.port,since:iso(),imageId:res.imageId};p.job.status='LIVE';jobLog(p,'LIVE at '+res.url+' — application and database healthy.');
     try{const ps=await sc.posture(id);jobLog(p,'Isolation posture: '+ps.status+(ps.status==='PASS'?' ('+ps.rows.length+' controls verified on the running containers)':' — '+ps.rows.filter(x=>x.status==='FAIL').map(x=>x.container+': '+x.check).join('; ')))}catch(e){jobLog(p,'Isolation posture check could not run: '+clip(e.message,160))}}
    else if(res.status==='HOLD'){p.job.status='HOLD';jobLog(p,'Deployment HOLD before switching traffic: '+res.reason+' The current live revision (if any) is untouched.')}
    else{if(res.status!=='ROLLED_BACK')p.live=null;p.job.status=res.status;jobLog(p,'New revision failed its health check. '+(res.restoredRevision?'Rolled back to r'+res.restoredRevision+'.':'Nothing is running.'));for(const l of res.logs||[])if(l.trim())jobLog(p,'  '+l)}
    audit('ship.deploy_finished',{id,revision:r.n,status:res.status});return;
   }
   jobLog(p,'Building image offline from the platform-owned Dockerfile…');
   const img=await buildImage({projectId:id,revision:r.n,digest:r.digest,files:r.files,profile:p.spec.profile,design:designOf(p),buildRoot,exec});
   fs.writeFileSync(path.join(img.context,'docker-compose.yml'),composeFile({projectId:id,revision:r.n,port:plan.port}),{mode:0o644});
   jobLog(p,'Image '+img.image+' built ('+img.imageId.slice(0,19)+'…). Starting hardened container on 127.0.0.1:'+plan.port+'…');
   p.job.stage='START + HEALTH CHECK';save();
   const result=await deployRevision({projectId:id,revision:r.n,port:plan.port,previous:plan.previous,exec,fetchFn,health:healthOptions});
   const record={revision:r.n,digest:r.digest,imageId:img.imageId,port:plan.port,status:result.status,at:iso(),url:result.url||null,restoredRevision:result.restoredRevision??null};
   p.deployments=[...(p.deployments||[]),record].slice(-30);
   if(result.status==='LIVE'){p.live={revision:r.n,url:result.url,port:plan.port,since:iso(),imageId:img.imageId};p.job.status='LIVE';jobLog(p,'LIVE at '+result.url+' — health check passed (CSP '+(result.check.csp?'present':'missing')+').')}
   else{if(result.status!=='ROLLED_BACK')p.live=null;p.job.status=result.status;jobLog(p,'New revision failed its health check. '+(result.restoredRevision?'Rolled back to r'+result.restoredRevision+'.':'Nothing is running.'));for(const l of result.logs||[])if(l.trim())jobLog(p,'  '+l)}
   audit('ship.deploy_finished',{id,revision:r.n,status:result.status});
  }catch(e){p.job.status='HOLD';jobLog(p,'HOLD: '+e.message);audit('ship.deploy_hold',{id,reason:clip(e.message,200)})}
  finally{p.job.stage='DONE';p.job.finishedAt=iso();busy=null;safeSave()}})());
  return {job:p.job,done};
 }
 async function rollback(id,toRevision,confirmation){
  const p=find(id);if(busy)throw hold('Another job is running.');
  if(confirmation!==ROLLBACK_CONFIRMATION)throw hold('Type '+ROLLBACK_CONFIRMATION+' to confirm.',400);
  const n=Number(toRevision);
  if(!(p.deployments||[]).some(d=>d.revision===n&&d.status==='LIVE'))throw hold('Only a revision that was previously live can be restored.');
  if(p.live?.revision===n)throw hold('That revision is already live.');
  if(!(await imageExists(id,n,{exec})))throw hold('Image for r'+n+' no longer exists locally.');
  busy=id;p.job={id:randomBytes(8).toString('hex'),kind:'rollback',status:'RUNNING',stage:'ROLLBACK',startedAt:iso(),finishedAt:null,log:[]};save();
  const done=guard((async()=>{try{
   const port=p.port;jobLog(p,'Restoring r'+n+' on 127.0.0.1:'+port+'…');
   const result=RT2.isFullStack(p.spec.profile)
    ?await RT2.deployFullStack({projectId:id,revision:n,previous:p.live?.revision??null,port,profileId:p.spec.profile,files:rev(p,n).files,dbPassword:p.dbPassword,ready:await readinessFor(p.spec.profile),exec,fetchFn,health:healthOptions})
    :await deployRevision({projectId:id,revision:n,port,previous:p.live?.revision??null,exec,fetchFn,health:healthOptions});
   p.deployments.push({revision:n,digest:p.revisions.find(x=>x.n===n)?.digest||null,port,status:result.status==='LIVE'?'LIVE':result.status,at:iso(),rollback:true,url:result.url||null});
   if(result.status==='LIVE'){p.live={revision:n,url:result.url,port,since:iso()};p.job.status='LIVE';jobLog(p,'Rollback complete. r'+n+' is LIVE.')}
   else{p.job.status=result.status;jobLog(p,'Rollback target failed its health check; previous revision restored where possible.')}
   audit('ship.rollback',{id,revision:n,status:result.status});
  }catch(e){p.job.status='HOLD';jobLog(p,'HOLD: '+e.message)}finally{p.job.stage='DONE';p.job.finishedAt=iso();busy=null;safeSave()}})());
  return {job:p.job,done};
 }
 async function stop(id){
  const p=find(id);if(busy)throw hold('Another job is running.');if(!p.live)throw hold('Nothing is deployed for this project.');
  const r=RT2.isFullStack(p.spec.profile)
   ?(await RT2.teardown({projectId:id,revision:p.live.revision,kind:'ship',exec,keepData:false}),{stopped:true,volumeKept:'tcl-ship-'+id+'-pg / -data'})
   :await stopDeployment({projectId:id,revision:p.live.revision,exec});
  p.deployments.push({revision:p.live.revision,status:'STOPPED',at:iso(),port:p.port});p.live=null;save();audit('ship.stopped',{id});return {...r,project:summary(p)};
 }
 async function status(id){
  const p=find(id);if(!p.live)return {live:null};
  return {live:p.live,container:await containerState(id,p.live.revision,{exec}),logs:await deploymentLogs({projectId:id,revision:p.live.revision,exec})};
 }

 // ------------------------------- Evidence ---------------------------------
 function evidence(id,n){
  const p=find(id),r=rev(p,n);
  const packet={schema:'TCL_SHIP_EVIDENCE_V1',generatedAt:iso(),project:{id:p.id,title:p.spec.title,profile:p.spec.profile},
   specSha256:r.specSha256,designSha256:r.designSha256,revision:{n:r.n,kind:r.kind,parent:r.parent,digest:r.digest,files:r.digests},
   generation:{provider:r.provider,model:r.model,cloud:r.cloud},staticGates:r.gates,containerVerification:{status:r.verification?.status,imageId:r.verification?.imageId||null,at:r.verification?.at||null,gates:r.verification?.gates||[]},
   deployments:(p.deployments||[]).filter(d=>d.revision===r.n),
   platformOwned:RT2.isFullStack(p.spec.profile)?{dockerfileSha256:sha(RT2.dockerfile(p.spec.profile,{projectId:p.id,revision:r.n,digest:r.digest})),baseImage:RT2.runtimeImage(p.spec.profile),services:RT2.PROFILES[p.spec.profile].services.map(x=>RT2.IMAGES[x])}
    :{dockerfileSha256:sha(dockerfile(p.spec.profile,{projectId:p.id,revision:r.n,digest:r.digest})),baseImage:BASE_IMAGE},
   security:r.security?{scannedAt:r.security.scannedAt,findings:r.security.findings.length,simulationChecks:r.security.simulation?.results?.length||0,sbomComponents:r.security.sbom?.components?.length||0}:null,
   ...(r.deps?{dependencies:{lockSha256:r.deps.lockSha256,registry:r.deps.registry,packages:(r.deps.resolved||[]).map(d=>({name:d.name,version:d.version,integrity:d.integrity})),audit:{status:r.deps.audit?.status,counts:r.deps.audit?.counts||null},advisories:Array.isArray(r.deps.audit?.advisories)?r.deps.audit.advisories.slice(0,30):[],installScriptsSkipped:r.deps.installScriptsSkipped}}:{}),
   ...(r.architectureSha256?{architectureSha256:r.architectureSha256}:{}),...(r.diagnostic?{diagnostic:r.diagnostic}:{}),
   notVerified:['Penetration testing','Load/performance testing','Visual/browser cross-device acceptance','Third-party legal, privacy or regulatory compliance','Production internet exposure (deployments are local only)'],
   note:'Contains hashes and results only — no source code, prompts or credentials. SHA-256 proves integrity, not publisher identity.'};
  packet.packetSha256=sha(JSON.stringify(packet));return packet;
 }
 function bundle(id,n){
  const p=find(id),r=rev(p,n);if(RT2.isFullStack(p.spec.profile))return releaseCandidate(id,n);const port=p.port||8080;
  const files={};for(const [k,v] of Object.entries({...r.files,...platformFiles(p.spec.profile,designOf(p))}))files['app/'+k]=v;
  Object.assign(files,{'Dockerfile':dockerfile(p.spec.profile,{projectId:p.id,revision:r.n,digest:r.digest}),'docker-compose.yml':composeFile({projectId:p.id,revision:r.n,port}),
   'TCL-EVIDENCE.json':JSON.stringify(evidence(id,n),null,2),'tcl-runtime/README.txt':'Platform runtime files are added by TCL at build time.\n','tcl-data/README.txt':'Persistent data volume.\n'});
  const buffer=zipWebsite(files,{maxFile:4*1024*1024});return {buffer,sha256:sha(buffer),filename:`TCL-Ship-${p.spec.title.replace(/[^A-Za-z0-9]+/g,'-').slice(0,40)}-r${r.n}.zip`};
 }
 // ------------------- v0.162: architecture, router, preview, RC -------------------
 const needFull=p=>{if(!RT2.isFullStack(p.spec.profile))throw hold('This action applies to full-stack profiles (React+Node+PostgreSQL, Python FastAPI).',400)};
 function updateArchitecture(id,input){const p=find(id);needFull(p);if(busy===id)throw hold('A job is running.');fs2.updateArchitecture(p,input);save();audit('ship.architecture_edited',{id,sha:p.arch.architectureSha256});return summary(p)}
 function approveArchitecture(id,digest){const p=find(id);needFull(p);fs2.approveArchitecture(p,digest);save();audit('ship.architecture_approved',{id,sha:digest});return summary(p)}
 async function architecturePlan(id,{provider,model}){const p=find(id);needFull(p);if(busy)throw hold('Another job is running.');
  if(p.specApproved!==p.spec.specSha256)throw hold('Approve the specification first.');await gateway.validateChoice(provider,model);
  const plan=fs2.architecturePlan(p,{provider,model});p.plan=plan;save();
  return {...plan,cloudNotice:PROVIDERS[provider].cloud?'Approving sends the specification and draft architecture ('+plan.disclosure.bytes.toLocaleString()+' bytes) to '+plan.disclosure.destination+'.':'Runs locally through Ollama.'}}
 async function startPreview(id,n){
  const p=find(id);needFull(p);if(busy)throw hold('Another job is running.');const r=rev(p,n);
  if(r.verification?.status!=='PASS')throw hold('Only a verified revision can be previewed.');
  busy=id;p.job={id:randomBytes(8).toString('hex'),kind:'preview',status:'RUNNING',stage:'PREVIEW',startedAt:iso(),finishedAt:null,log:[]};save();
  const done=guard((async()=>{try{
   jobLog(p,'Starting a disposable preview of r'+r.n+' (fresh database, 127.0.0.1 only)…');
   const pv=await fs2.runPreview(p,r);const minutes=state.settings.previewMinutes||30;
   p.preview={revision:r.n,url:pv.url,port:pv.port,admin:pv.admin||null,expiresAt:new Date(now()+minutes*60_000).toISOString()};p.job.status='PREVIEW';
   (p.previews??=[]).push({revision:r.n,url:pv.url,at:iso()});meter(p,'previews');if(p.previews.length>30)p.previews.splice(0,p.previews.length-30);
   jobLog(p,'Preview ready at '+pv.url+' — stops automatically after '+minutes+' minutes.');audit('ship.preview_started',{id,revision:r.n});
   clearTimeout(previewTimers.get(id));const t=setTimeout(()=>{stopPreview(id).catch(()=>{})},minutes*60_000);t.unref?.();previewTimers.set(id,t);
  }catch(e){p.job.status='HOLD';jobLog(p,'Preview HOLD: '+e.message)}finally{p.job.stage='DONE';p.job.finishedAt=iso();busy=null;safeSave()}})());
  return {job:p.job,done};
 }
 async function stopPreview(id){const p=find(id);if(!p.preview)return {stopped:false};
  await RT2.teardown({projectId:id,revision:p.preview.revision,kind:'preview',exec});clearTimeout(previewTimers.get(id));previewTimers.delete(id);
  p.preview=null;save();return {stopped:true,project:summary(p)}}
 function releaseCandidate(id,n){const p=find(id);needFull(p);const r=rev(p,n);const ev=evidence(id,r.n);const z=fs2.releaseCandidate(p,r,ev,files=>sc.signRelease(p,r,{...files,...appDocs(p,r)},ev));
  (p.rcExports??=[]).push({revision:r.n,sha256:z.sha256,at:iso()});if(p.rcExports.length>30)p.rcExports.splice(0,p.rcExports.length-30);save();audit('ship.rc_exported',{id,revision:r.n,sha256:z.sha256});return z}
 /** v0.222: enterprise acceptance assessment (15 mandatory requirements), signed. */
 function acceptance(id,n){const p=find(id);needFull(p);const r=rev(p,n);let decision=null;try{decision=sc.decision(p,r)}catch{}
  const a={...assessAcceptance({p,r,decision,docs:appDocs(p,r)}),at:iso()};
  const envelope=sc.signDeployment(p,{['acceptance-r'+r.n+'.json']:createHash('sha256').update(JSON.stringify(a.requirements)).digest('hex')},{type:'enterprise-acceptance',decision:a.decision,revision:{n:r.n,digest:r.digest},passed:a.passed,total:a.total});
  (p.acceptances??=[]).push({revision:r.n,decision:a.decision,passed:a.passed,at:a.at});if(p.acceptances.length>30)p.acceptances.splice(0,p.acceptances.length-30);save();
  audit('ship.acceptance_assessed',{id,revision:r.n,decision:a.decision,passed:a.passed});
  return {...a,markdown:acceptanceMarkdown(a),envelope}}
 function diagnostic(id,n){const r=rev(find(id),n);return r.diagnostic||null}
 function shipSettings(){const s=structuredClone(state.settings);if(s.e2eTools)s.e2eTools={version:s.e2eTools.version,lockSha256:s.e2eTools.lockSha256};return {...s,router:router.settings(),tasks:TASKS,signing:{fingerprint:sc.signing().fingerprint}}}
 function screenshots(id,n){const r=rev(find(id),n);return (r.screenshots||[]).map(s=>({name:s.name,sha256:s.sha256,dataUri:s.dataUri}))}
 function credentials(id,which){const p=find(id);
  const out=which==='preview'?(p.preview?.admin?{...p.preview.admin,url:p.preview.url,note:'Disposable preview administrator. Expires with the preview.'}:null)
   :which==='deployed'?(p.adminBootstrap?{email:p.adminBootstrap.email,password:p.adminBootstrap.password,url:p.live?.url||null,note:'First administrator of the deployed app. You must change this password at first sign-in; afterwards this initial password no longer works.'}:null):null;
  if(!out)throw hold('No administrator sign-in is available for '+which+'.',404);
  audit('ship.credentials_revealed',{id,which});return out}
 function updateShipSettings(input){
  if(input?.registry){const reg={...state.settings.registry};
   for(const k of ['npm','pip'])if(input.registry[k]!=null){const u=String(input.registry[k]).trim();if(!/^https:\/\/[A-Za-z0-9.-]+(?::\d+)?(?:\/[\w.~%+-]*)*\/?$/.test(u)&&!/^http:\/\/(?:host\.docker\.internal|172\.17\.0\.1)(?::\d+)?\//.test(u))throw hold('Registry must be an https:// URL (or a local mirror on host.docker.internal).',400);reg[k]=u}
   state.settings.registry=reg}
  if(input?.e2e&&typeof input.e2e.enabled==='boolean')state.settings.e2e={enabled:input.e2e.enabled};
  if(input?.security&&typeof input.security.simulation==='boolean')state.settings.security={...state.settings.security,simulation:input.security.simulation};
  if(input?.previewMinutes!=null)state.settings.previewMinutes=Math.max(5,Math.min(240,parseInt(input.previewMinutes,10)||30));
  if(input?.router)router.updateSettings(input.router);
  save();audit('ship.settings_updated',{registry:state.settings.registry});return shipSettings();
 }
 const sc=createSecurityCenter({root,find,rev,save:()=>save(),audit,exec,iso,readinessFor,isBusy:()=>busy,setBusy:v=>{busy=v},now,spawnFn});
 // Phase 183: collect security events from live full-stack apps every few minutes (never while a job runs).
 if(monitorMs>0){const t=setInterval(()=>{if(busy)return;for(const p of state.projects)if(p.live&&RT2.isFullStack(p.spec.profile))sc.collect(p.id).catch(()=>{})},monitorMs);t.unref?.()}
 // v0.198: controlled CI/CD release pipeline (GitHub → Actions → Railway staging → acceptance → approved production).
 const deployVault=cloud.vault||openDeployVault(privateDir);
 const vaults=new Map();const vaultFor=org=>{const k=org||'default';if(k==='default')return deployVault;if(!vaults.has(k))vaults.set(k,openDeployVault(privateDir,{namespace:k}));return vaults.get(k)};
 const connectors=(cfg,org='default')=>{const deployVaultOrg=vaultFor(org);
  const http=createCloudHttp({fetchFn:cloud.fetchFn||globalThis.fetch,allowLoopback:!!cloud.allowLoopback,sleep:cloud.sleep,
   record:x=>audit('release.http',{service:x.service,method:x.method,host:x.host,path:x.path.replace(/[a-f0-9]{40}/g,'{sha}').slice(0,120),status:x.status,ms:x.ms})});
  const getToken=s=>deployVaultOrg.getToken(s);
  return {http,github:createGitHub({http,getToken,owner:cfg.github.owner,repo:cfg.github.repo}),railway:createRailway({http,getToken,projectId:cfg.railway.projectId,serviceId:cfg.railway.serviceId}),
   cloudflare:cfg.cloudflare?createCloudflare({http,getToken,zoneName:cfg.cloudflare.zone}):null};
 };
 const release=createReleasePipeline({find,rev,save:()=>save(),audit,iso,now,sc,evidence:(id,n)=>evidence(id,n),connectors,isBusy:()=>busy,
  actor:cloud.actor,policies:cloud.policies,meter:(p,kind)=>meter(p,kind),sleep:cloud.sleep,pollMs:cloud.pollMs??15_000,healthAttempts:cloud.healthAttempts??24,ciGraceMs:cloud.ciGraceMs??240_000});
 release.recover(state.projects);save();
 release.connections=()=>deployVault.status();
 const security={overview:(id,n)=>sc.overview(id,n),triage:(id,fp,input,by)=>sc.triageFinding(id,fp,input,by),collect:id=>sc.collect(id),updateIncident:(id,inc,b)=>sc.updateIncident(id,inc,b),
  respond:(id,b)=>sc.respond(id,b),incidentReport:(id,inc)=>sc.incidentReport(id,inc),backup:id=>sc.backup(id),verifyBackup:(id,b)=>sc.verifyBackup(id,b),restore:(id,b,c)=>sc.restore(id,b,c),
  posture:id=>sc.posture(id),signing:()=>sc.signing(),sbom:(id,n)=>{const r=rev(find(id),n);if(!r.security?.sbom)throw hold('No SBOM for this revision.',404);return r.security.sbom}};
 async function localBenchmark(){if(busy)throw hold('A build is running; benchmark when it has finished (the test would slow it down).');
  const r=await benchmarkLocal({availability:()=>gateway.availability(),probe:m=>gateway.probe(m)});state.localBench=r;save();audit('ship.local_benchmark',{models:r.results.length,recommended:r.recommendation.model});return r}
 // v0.258: live apps for the My Apps monitor.
 function liveApps(){return state.projects.filter(p=>p.live&&p.live.port).map(p=>({id:p.id,orgId:p.orgId||'default',title:p.spec.title,url:p.live.url,port:p.live.port,revision:p.live.revision,fullStack:RT2.isFullStack(p.spec.profile),busy:busy===p.id}))}
 return {dockerKeep,media:mediaApi,exportSite,restyle,undoStyle,styleRevision,autoApprove,DEPLOY_CONFIRMATION,liveApps,cancel,localBenchmark,localBench:()=>state.localBench||null,aiCacheStats:()=>aiCache?aiCache.stats():null,aiCacheClear:()=>aiCache?aiCache.clear():null,orgOf:id=>{const p=state.projects.find(x=>x.id===id);return p?(p.orgId||'default'):null},acceptance,rotateStoreKey,release,security,list,get,create,updateSpec,approveSpec,remove,designPreview,files,buildPlan,startBuild,reverify,deployPlan,startDeploy,rollback,stop,status,evidence,bundle,
  updateArchitecture,approveArchitecture,architecturePlan,startPreview,stopPreview,releaseCandidate,diagnostic,shipSettings,updateShipSettings,
  routerUsage:()=>router.usage(),routerHealth:()=>router.health(),enginePolicy:()=>router.enginePolicy(),
  buildAdvice:(id,opts={})=>{const p=find(id);return router.advise(p.spec,opts);},assignOrg,screenshots,credentials,
  usage,readiness,busy:()=>busy};
}
