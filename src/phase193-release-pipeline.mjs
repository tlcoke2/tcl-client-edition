/** TCL v0.198.0 — Phases 193–198: controlled CI/CD release pipeline.
 *
 *   Verified revision → GitHub branch + pull request → automated tests (GitHub Actions)
 *   → security review → staging deployment (Railway) → acceptance testing + owner sign-off
 *   → explicit production approval → merge → production deployment → health check
 *   → automatic rollback if unhealthy.
 *
 * Guarantees
 *  - Only a VERIFIED revision whose security decision allows release can enter.
 *  - The repository tree is the signed export; GitHub's copy is read back and compared.
 *  - Staging and production deploy the exact tested commit (production checks that the
 *    merge commit has the identical tree).
 *  - Production needs the owner to type "DEPLOY r<N> TO PRODUCTION" (and
 *    "APPROVE DATA CHANGES" for destructive migrations); approvals bind to the commit and expire.
 *  - Credentials stay in the DPAPI vault; the pipeline never stores or logs them.
 *  - Every step is written to the job log, the audit log and the project's chained log;
 *    each production release produces a signed deployment record.
 */
import {randomBytes,createHash} from 'node:crypto';
import {cloudExport,migrationSafety,CI_CONTEXT} from './phase192-cloud-export.mjs';
import {runAcceptance} from './phase194-acceptance.mjs';
import {entityModel} from './phase1861-template.mjs';
import {OWNER,REPO,BRANCH} from './phase189-github.mjs';
import {RID} from './phase190-railway.mjs';
import {validHostname} from './phase188-cloud-http.mjs';
import {desiredFromRailway,DNS_CONFIRMATION} from './phase191-cloudflare.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const sha=x=>createHash('sha256').update(x).digest('hex');
export const STAGES=Object.freeze(['PREPARE','BRANCH','CI','SECURITY_REVIEW','STAGING','ACCEPTANCE','SIGN_OFF','APPROVAL','MERGE','PRODUCTION','DONE']);
export const ACCEPT_PHRASE='ACCEPT STAGING';
export const productionPhrase=n=>'DEPLOY r'+n+' TO PRODUCTION';
export const PROD_ROLLBACK_PHRASE='ROLLBACK PRODUCTION';
export const DATA_PHRASE='APPROVE DATA CHANGES';
export const APPROVAL_HOURS=24;
export const STATUS_CONTEXTS=Object.freeze({verification:'tcl/verification',security:'tcl/security',staging:'tcl/staging',acceptance:'tcl/acceptance',production:'tcl/production'});
const TERMINAL=new Set(['DONE','FAILED','CANCELLED','ROLLED_BACK','ROLLBACK_FAILED']);

export function validateConfig(input={}){
 const g=input.github||{},rw=input.railway||{},d=input.domains||{},cf=input.cloudflare||null;
 const out={github:{owner:String(g.owner||'').trim(),repo:String(g.repo||'').trim(),base:String(g.base||'main').trim()},
  railway:{projectId:String(rw.projectId||'').trim().toLowerCase(),serviceId:String(rw.serviceId||'').trim().toLowerCase(),
   stagingEnvironmentId:String(rw.stagingEnvironmentId||'').trim().toLowerCase(),productionEnvironmentId:String(rw.productionEnvironmentId||'').trim().toLowerCase(),
   databaseService:String(rw.databaseService||'Postgres').trim()},
  domains:{staging:String(d.staging||'').trim().toLowerCase().replace(/^https?:\/\//,'').replace(/\/.*$/,''),production:String(d.production||'').trim().toLowerCase().replace(/^https?:\/\//,'').replace(/\/.*$/,'')},
  cloudflare:cf&&cf.zone?{zone:String(cf.zone).trim().toLowerCase(),hostname:String(cf.hostname||'').trim().toLowerCase(),proxied:cf.proxied===true}:null,
  ciMinutes:Math.max(5,Math.min(90,parseInt(input.ciMinutes,10)||30)),deployMinutes:Math.max(5,Math.min(60,parseInt(input.deployMinutes,10)||20))};
 const errs=[];
 if(!OWNER.test(out.github.owner))errs.push('GitHub owner');if(!REPO.test(out.github.repo))errs.push('GitHub repository');if(!BRANCH.test(out.github.base))errs.push('base branch');
 for(const k of ['projectId','serviceId','stagingEnvironmentId','productionEnvironmentId'])if(!RID.test(out.railway[k]))errs.push('Railway '+k);
 if(out.railway.stagingEnvironmentId&&out.railway.stagingEnvironmentId===out.railway.productionEnvironmentId)errs.push('staging and production must be different Railway environments');
 if(!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(out.railway.databaseService))errs.push('Railway database service name');
 for(const k of ['staging','production'])if(out.domains[k]&&!validHostname(out.domains[k]))errs.push(k+' hostname');
 if(out.domains.staging&&out.domains.staging===out.domains.production)errs.push('staging and production hostnames must differ');
 if(out.cloudflare){if(!validHostname(out.cloudflare.zone))errs.push('Cloudflare zone');
  if(!validHostname(out.cloudflare.hostname)||!(out.cloudflare.hostname===out.cloudflare.zone||out.cloudflare.hostname.endsWith('.'+out.cloudflare.zone)))errs.push('Cloudflare hostname must be inside the zone')}
 if(errs.length)throw hold('Release settings are not valid: '+errs.join(', ')+'.',400);
 return out;
}

/**
 * @param ctx.find/rev/save/audit/iso/now   ship pipeline helpers
 * @param ctx.sc                            Security Center (decision, signRelease, signDeployment, record, signing)
 * @param ctx.evidence(id,n)                evidence packet builder
 * @param ctx.connectors(config)            → {github,railway,cloudflare|null,http}
 * @param ctx.isBusy()                      project id of a running local job, if any
 * @param ctx.sleep / pollMs                injectable for tests
 */
export function createReleasePipeline({find,rev,save,audit=()=>{},iso,now=()=>Date.now(),sc,evidence,connectors,isBusy=()=>null,actor=()=>null,policies=()=>({fourEyesProduction:false}),meter=()=>{},sleep=ms=>new Promise(r=>setTimeout(r,ms)),pollMs=15_000,healthAttempts=24,ciGraceMs=4*60_000}){
 const R=p=>(p.release??={config:null,runs:[],ledger:{staging:{},production:{}},production:[],dns:null,stagingAdmin:null,prodAdmin:null,prodBootstrapSet:false});
 const running=new Map();
 const guard=pr=>{pr.catch(e=>{try{console.error('[release] background error:',String(e?.message||e).slice(0,200))}catch{}});return pr};
 const runOf=(p,runId)=>{const r=R(p).runs.find(x=>x.id===runId);if(!r)throw hold('Release run not found.',404);return r};
 const log=(p,run,msg)=>{run.log.push({at:iso(),msg:String(msg).slice(0,500)});if(run.log.length>300)run.log.splice(0,run.log.length-300);try{save()}catch{}};
 const chain=(p,kind,data)=>{try{sc.record(p.id,kind,data)}catch{}};
 const conn=p=>{const c=R(p).config;if(!c)throw hold('Configure the release settings (GitHub, Railway) for this project first.',400);return connectors(c,p.orgId||'default')};
 const summaryRun=r=>{if(!r)return null;const {exportDigests,exportMigrations,...rest}=r;return {...rest,log:r.log.slice(-80)}};

 function summary(id){const p=find(id);const s=R(p);
  return {config:s.config,runs:s.runs.slice(-10).map(summaryRun).reverse(),production:s.production.slice(-10).reverse(),ledger:{staging:Object.keys(s.ledger.staging),production:Object.keys(s.ledger.production)},
   dns:s.dns?{hostname:s.dns.hostname,appliedAt:s.dns.appliedAt||null,plan:s.dns.plan||null}:null,hasProductionAdmin:!!s.prodAdmin,active:running.has(id),
   phrases:{accept:ACCEPT_PHRASE,rollback:PROD_ROLLBACK_PHRASE,data:DATA_PHRASE,dns:DNS_CONFIRMATION}};
 }
 function configure(id,input){
  const p=find(id);if(running.has(id))throw hold('A release is in progress; settings cannot change now.');
  R(p).config=validateConfig(input);save();audit('release.configured',{id,repo:R(p).config.github.owner+'/'+R(p).config.github.repo,railwayProject:R(p).config.railway.projectId});
  return summary(id);
 }
 /** Read-only checks of every connection — nothing is changed. */
 async function connectionCheck(id){
  const p=find(id);const c=conn(p);const cfg=R(p).config;const out={github:null,railway:null,cloudflare:null};
  try{const i=await c.github.info();out.github=i.exists?{ok:!i.archived&&(!i.permissions||i.permissions.push),repo:c.github.slug,private:i.private,defaultBranch:i.defaultBranch,
    note:i.private?null:'Repository is PUBLIC — generated source would be visible to everyone. A private repository is recommended.'}:{ok:false,repo:c.github.slug,missing:true,note:'Repository not found. TCL can create it as a private repository (needs Administration permission), or create it yourself.'}}
  catch(e){out.github={ok:false,error:String(e.message).slice(0,240)}}
  try{const pf=await c.railway.preflight();const pr=await c.railway.project();
   const envIds=pr.environments.map(e=>e.id);
   out.railway={ok:pf.ok&&pr.serviceFound&&envIds.includes(cfg.railway.stagingEnvironmentId)&&envIds.includes(cfg.railway.productionEnvironmentId),project:pr.name,
    serviceFound:pr.serviceFound,environments:pr.environments,schemaChecked:pf.checked,schemaMissing:pf.missing,
    note:!pf.ok?'Railway API changed: '+pf.missing.join(', ')+'. Update the Workbench before deploying.':null}}
  catch(e){out.railway={ok:false,error:String(e.message).slice(0,240)}}
  if(c.cloudflare){try{const v=await c.cloudflare.verify();const z=await c.cloudflare.zoneInfo();out.cloudflare={ok:v.active,zone:z.name,status:z.status}}catch(e){out.cloudflare={ok:false,error:String(e.message).slice(0,240)}}}
  audit('release.connection_check',{id,github:!!out.github?.ok,railway:!!out.railway?.ok,cloudflare:out.cloudflare?!!out.cloudflare.ok:null});
  return out;
 }
 async function createRepository(id,{confirmation}){
  if(confirmation!=='CREATE PRIVATE REPOSITORY')throw hold('Type CREATE PRIVATE REPOSITORY to create it.',403);
  const p=find(id);const c=conn(p);const i=await c.github.info();if(i.exists)return {created:false,repo:c.github.slug};
  const r=await c.github.createRepository({description:p.spec.title+' — managed by TCL'});audit('release.repo_created',{id,repo:c.github.slug});chain(p,'release.repo_created',{repo:c.github.slug});return r;
 }
 async function protectBase(id,{confirmation}){
  if(confirmation!=='PROTECT BRANCH')throw hold('Type PROTECT BRANCH to require TCL checks before merging.',403);
  const p=find(id);const c=conn(p);const cfg=R(p).config;
  const r=await c.github.protectBranch(cfg.github.base,[CI_CONTEXT,STATUS_CONTEXTS.verification,STATUS_CONTEXTS.security,STATUS_CONTEXTS.staging,STATUS_CONTEXTS.acceptance]);
  audit('release.branch_protected',{id,branch:cfg.github.base});return r;
 }

 // ---------------------------------- run ----------------------------------------------
 function start(id,{revision}){
  const p=find(id);const s=R(p);if(!s.config)throw hold('Configure the release settings first.',400);
  if(running.has(id))throw hold('A release is already in progress for this project.');
  if(isBusy()===id)throw hold('A local build or deployment is running for this project. Wait for it to finish.');
  const open=s.runs.find(r=>!TERMINAL.has(r.status));if(open)throw hold('Release run '+open.id.slice(0,8)+' is waiting ('+open.status+'). Finish or cancel it first.');
  const r=rev(p,revision);
  const who=actor();
  const run={id:randomBytes(8).toString('hex'),startedBy:who?{id:who.id,username:who.username}:null,revision:r.n,digest:r.digest,status:'RUNNING',stage:'PREPARE',startedAt:iso(),finishedAt:null,log:[],
   branch:null,pr:null,headSha:null,treeSha:null,treeDigest:null,mergeSha:null,ci:null,security:null,migrations:null,staging:null,acceptance:null,signOff:null,approval:null,production:null,evidence:null};
  s.runs.push(run);if(s.runs.length>30)s.runs.splice(0,s.runs.length-30);save();
  audit('release.started',{id,run:run.id,revision:r.n});meter(p,'releases');chain(p,'release.started',{run:run.id,revision:r.n,digest:r.digest});
  const done=guard(exclusive(id,()=>toStaging(p,run)));
  return {run:summaryRun(run),done};
 }
 async function exclusive(id,fn){running.set(id,true);try{return await fn()}finally{running.delete(id);try{save()}catch{}}}
 const fail=(p,run,msg,status='FAILED')=>{run.status=status;run.finishedAt=iso();log(p,run,'✗ '+msg);audit('release.failed',{id:p.id,run:run.id,stage:run.stage,reason:String(msg).slice(0,200)});chain(p,'release.failed',{run:run.id,stage:run.stage});};
 async function postStatus(c,run,key,state,description){if(!run.headSha)return;try{await c.github.setStatus(run.headSha,{state,context:STATUS_CONTEXTS[key],description})}catch(e){/* statuses are informative; never block on them */}}

 async function toStaging(p,run){
  let c;try{c=conn(p)}catch(e){return fail(p,run,e.message)}
  const cfg=R(p).config;let exp;
  try{
   // PREPARE — verified revision, security decision, signed export.
   const r=rev(p,run.revision);
   const d=sc.decision(p,r);run.security={allowed:d.allowed,counts:d.counts,at:iso()};
   if(!d.allowed)return fail(p,run,'Security decision blocks release ('+Object.entries(d.counts).filter(([,v])=>v).map(([k,v])=>v+' '+k).join(', ')+'). Triage findings in the Security Center.');
   const ev=evidence(p.id,r.n);
   exp=cloudExport({project:p,revision:r,sign:files=>sc.signRelease(p,r,files,ev)});
   run.treeDigest=exp.treeDigest;run.exportDigests=exp.digests;run.exportMigrations=exp.migrations;
   log(p,run,'Prepared repository tree for r'+r.n+': '+exp.fileCount+' files, signed (tree '+exp.treeDigest.slice(0,12)+'…).');
   // BRANCH — exact tree on a per-revision branch, read back and compared.
   run.stage='BRANCH';run.branch='tcl/r'+r.n+'-'+exp.treeDigest.slice(0,8);save();
   const push=await c.github.commitTree({files:exp.files,branch:run.branch,baseBranch:cfg.github.base,message:`TCL release r${r.n}: ${p.spec.title}\n\nRevision digest: ${r.digest}\nTree digest: ${exp.treeDigest}\nVerified by TCL Engineering Platform.`});
   run.headSha=push.commitSha;run.treeSha=push.treeSha;
   log(p,run,(push.reused?'Branch already held this exact tree: ':'Pushed ')+run.branch+' @ '+push.commitSha.slice(0,10)+' — GitHub copy verified file-by-file.');
   const fp=sc.signing().fingerprint;
   const pr=await c.github.openPullRequest({head:run.branch,base:cfg.github.base,title:`TCL release r${r.n} — ${p.spec.title}`.slice(0,200),
    body:`Automated release from the TCL Engineering Platform.\n\n- Revision: r${r.n} (\`${r.digest.slice(0,16)}…\`)\n- Tree digest: \`${exp.treeDigest}\`\n- Container verification: ${r.verification?.status}\n- Security decision: ${d.allowed?'allowed':'blocked'} (${JSON.stringify(d.counts)})\n- Signing key fingerprint: \`${fp}\` — compare with Security Center → Evidence in your Workbench.\n\nDo not merge manually: TCL merges after staging, acceptance and your explicit production approval.`});
   run.pr={number:pr.number,url:pr.url};log(p,run,'Pull request #'+pr.number+(pr.reused?' (existing)':' opened')+'.');
   await postStatus(c,run,'verification','success','r'+r.n+' verified in isolated containers');
   await postStatus(c,run,'security','success','Security decision: release allowed');
   chain(p,'release.branch',{run:run.id,branch:run.branch,commit:run.headSha,tree:run.treeSha,pr:pr.number});
   // CI — wait for GitHub Actions on the exact commit.
   run.stage='CI';save();log(p,run,'Waiting for GitHub Actions on '+run.headSha.slice(0,10)+'…');
   const ci=await waitForChecks(c,p,run,cfg);run.ci=ci;
   if(ci.state!=='success')return fail(p,run,ci.state==='timeout'?'GitHub Actions did not finish within '+cfg.ciMinutes+' minutes.':ci.state==='none'?'No GitHub Actions run was reported for this commit. Check that Actions is enabled for the repository.':'Automated tests failed: '+ci.failed.join(', '));
   log(p,run,'Automated tests passed ('+ci.passed+' check(s)).');
   // SECURITY REVIEW — decision re-checked now, tree re-verified, migration safety per environment.
   run.stage='SECURITY_REVIEW';save();
   const d2=sc.decision(p,rev(p,run.revision));if(!d2.allowed)return fail(p,run,'Security decision changed during the run (e.g. a risk acceptance expired). Release stopped.');
   const remote=await c.github.treeOf(run.treeSha);const local=Object.keys(exp.files);
   if(Object.keys(remote).length!==local.length)return fail(p,run,'Repository tree changed after push. Release stopped.');
   const ms={staging:migrationSafety(exp.files,R(p).ledger.staging),production:migrationSafety(exp.files,R(p).ledger.production)};run.migrations=ms;
   for(const env of ['staging','production'])if(!ms[env].ok)return fail(p,run,'Migration safeguard ('+env+'): '+(ms[env].edited.length?'already-applied migration(s) were edited: '+ms[env].edited.join(', '):'migration(s) removed: '+ms[env].missing.join(', '))+'. Add a new numbered migration instead.');
   log(p,run,'Security review passed. Pending migrations — staging: '+(ms.staging.pending.join(', ')||'none')+'; production: '+(ms.production.pending.join(', ')||'none')+(ms.production.destructive.length?' (DESTRUCTIVE: '+ms.production.destructive.join(', ')+')':'')+'.');
   // STAGING — configure, deploy the exact commit, wait, health-check.
   run.stage='STAGING';save();await postStatus(c,run,'staging','pending','Deploying to staging');
   const st=await deployEnv(c,p,run,'staging',{destructive:ms.staging.destructive});run.staging=st;
   if(!st.ok){await postStatus(c,run,'staging','failure','Staging deployment failed');return fail(p,run,'Staging deployment failed: '+st.reason)}
   R(p).ledger.staging={...R(p).ledger.staging,...Object.fromEntries(ms.staging.pending.map(n=>[n,exp.migrations[n]]))};
   await postStatus(c,run,'staging','success','Healthy at '+st.host);
   // ACCEPTANCE — automated checks, then the owner's sign-off.
   run.stage='ACCEPTANCE';save();
   const acc=await runAcceptance({request:(url,o)=>c.http.request('app',url,{...o,okStatuses:Array.from({length:500},(_,i)=>i+100),retries:1}),baseUrl:'https://'+st.host,
    entities:entityModel(p.spec),auth:!!p.spec.auth?.enabled,admin:R(p).stagingAdmin});
   run.acceptance=acc;
   await postStatus(c,run,'acceptance',acc.status==='PASS'?'success':'failure',acc.passed+' passed, '+acc.failed+' failed');
   chain(p,'release.acceptance',{run:run.id,status:acc.status,passed:acc.passed,failed:acc.failed});
   if(acc.status!=='PASS')return fail(p,run,'Acceptance tests failed: '+acc.checks.filter(x=>x.status==='FAIL').map(x=>x.id+' ('+x.detail+')').join('; '));
   run.stage='SIGN_OFF';run.status='AWAITING_ACCEPTANCE';
   log(p,run,'Staging is live at https://'+st.host+' and passed '+acc.passed+' acceptance checks. Review it, then type '+ACCEPT_PHRASE+' to sign off.');
   audit('release.awaiting_acceptance',{id:p.id,run:run.id});
  }catch(e){return fail(p,run,e.message)}
 }
 async function waitForChecks(c,p,run,cfg){
  const until=now()+cfg.ciMinutes*60_000,grace=now()+ciGraceMs;let last='';
  for(;;){
   if(run.status==='CANCELLED')return {state:'cancelled',failed:[],passed:0};
   const s=await c.github.checks(run.headSha,{ignoreContexts:Object.values(STATUS_CONTEXTS)});
   const line=s.state+' '+s.passed+'/'+s.total;if(line!==last){last=line;if(s.total)log(p,run,'Checks: '+s.passed+' passed, '+s.pending+' running, '+s.failed.length+' failed.')}
   if(s.state==='success'||s.state==='failure')return s;
   if(s.state==='none'&&now()>grace)return s;
   if(now()>until)return {...s,state:'timeout'};
   await sleep(pollMs);
  }
 }
 async function health(c,host){
  let last=0;
  for(let i=0;i<healthAttempts;i++){
   try{const r=await c.http.request('app','https://'+host+'/health',{okStatuses:[200,502,503,504,404],retries:0,timeout:8000});last=r.status;if(r.status===200&&r.json?.status==='ok')return {ok:true,attempts:i+1}}catch(e){last=e.providerStatus||0}
   await sleep(Math.min(pollMs,5000));
  }
  return {ok:false,lastStatus:last};
 }
 function envVars(p,env,{destructive=[]}={}){
  const s=R(p);const cfg=s.config;
  const vars={NODE_ENV:'production',TCL_COOKIE_SECURE:'1',DATABASE_URL:'${{'+cfg.railway.databaseService+'.DATABASE_URL}}',TCL_RELEASE_ENVIRONMENT:env,
   TCL_APPROVED_DESTRUCTIVE_MIGRATIONS:destructive.join(',')};
  if(p.spec.auth?.enabled){
   if(env==='staging'){s.stagingAdmin??={email:'acceptance-admin@staging.example.test',password:randomBytes(18).toString('base64url')+'7q'};
    Object.assign(vars,{TCL_BOOTSTRAP_ADMIN_EMAIL:s.stagingAdmin.email,TCL_BOOTSTRAP_ADMIN_PASSWORD:s.stagingAdmin.password,TCL_BOOTSTRAP_MUST_CHANGE:'0'})}
   else if(!s.prodBootstrapSet){s.prodAdmin??={email:'admin@'+(cfg.domains.production||'example.test'),password:randomBytes(18).toString('base64url')+'7q'};
    Object.assign(vars,{TCL_BOOTSTRAP_ADMIN_EMAIL:s.prodAdmin.email,TCL_BOOTSTRAP_ADMIN_PASSWORD:s.prodAdmin.password,TCL_BOOTSTRAP_MUST_CHANGE:'1'})}
  }
  return vars;
 }
 async function deployEnv(c,p,run,env,{destructive=[],commit=run.headSha}={}){
  const cfg=R(p).config;const envId=env==='staging'?cfg.railway.stagingEnvironmentId:cfg.railway.productionEnvironmentId;
  let host=cfg.domains[env];
  if(!host){const dom=await c.railway.ensureServiceDomain(envId);host=dom.domain;if(dom.created)log(p,run,'Created Railway domain '+host+' for '+env+'.')}
  if(!validHostname(host))return {ok:false,reason:'No valid hostname for '+env};
  c.http.allowAppHost(host);
  const vars=envVars(p,env,{destructive});const set=await c.railway.setVariables(envId,vars);
  if(env==='production'&&vars.TCL_BOOTSTRAP_ADMIN_PASSWORD)R(p).prodBootstrapSet=true;
  log(p,run,'Configured '+env+' variables: '+set.set.join(', ')+' (values not logged).');
  await c.railway.setHealthcheck(envId,'/health').catch(e=>log(p,run,'Note: could not set the Railway health-check path ('+String(e.message).slice(0,100)+'); TCL still checks health itself.'));
  const before=(await c.railway.deployments(envId).catch(()=>[])).find(d=>d.status==='SUCCESS')||null;
  const {deploymentId}=await c.railway.deploy(envId,commit);
  log(p,run,'Railway '+env+' deployment '+deploymentId.slice(0,8)+' started for commit '+commit.slice(0,10)+'.');
  const w=await c.railway.waitFor(deploymentId,{timeoutMs:cfg.deployMinutes*60_000,intervalMs:Math.min(pollMs,10_000),sleep,onStatus:s=>log(p,run,env+' deployment: '+s)});
  const out={ok:false,env,host,deploymentId,previousDeploymentId:before?.id||null,status:w.status,at:iso(),commit};
  if(!w.ok)return {...out,reason:'Railway reports '+w.status+' (build or migration failure — see the Railway deployment logs).'};
  const h=await health(c,host);out.health=h;
  if(!h.ok)return {...out,reason:'Health check https://'+host+'/health did not pass (last HTTP '+h.lastStatus+').'};
  log(p,run,env+' healthy at https://'+host+' after '+h.attempts+' check(s).');
  return {...out,ok:true};
 }

 // ------------------------------ owner decisions ------------------------------------
 function accept(id,runId,{confirmation}){
  const p=find(id);const run=runOf(p,runId);
  if(run.status!=='AWAITING_ACCEPTANCE')throw hold('This run is not waiting for acceptance.');
  if(confirmation!==ACCEPT_PHRASE)throw hold('Type '+ACCEPT_PHRASE+' to sign off staging.',403);
  const who=actor();run.signOff={at:iso(),commit:run.headSha,by:who?.username||null};run.stage='APPROVAL';run.status='AWAITING_APPROVAL';
  run.approvalRequest={phrase:productionPhrase(run.revision),commit:run.headSha,treeDigest:run.treeDigest,expiresAt:new Date(now()+APPROVAL_HOURS*3600_000).toISOString(),
   destructive:run.migrations?.production?.destructive||[],pending:run.migrations?.production?.pending||[],
   previous:R(p).production.filter(x=>x.status==='LIVE').at(-1)||null};
  log(p,run,'Owner signed off staging. Production approval requested: type "'+run.approvalRequest.phrase+'"'+(run.approvalRequest.destructive.length?' and "'+DATA_PHRASE+'"':'')+' within '+APPROVAL_HOURS+' hours.');
  audit('release.staging_accepted',{id,run:runId});chain(p,'release.staging_accepted',{run:runId,commit:run.headSha});save();
  return summaryRun(run);
 }
 function approve(id,runId,{confirmation,dataConfirmation=''}){
  const p=find(id);const run=runOf(p,runId);
  if(run.status!=='AWAITING_APPROVAL')throw hold('This run is not waiting for production approval.');
  if(running.has(id))throw hold('Another release step is running.');
  const req=run.approvalRequest;
  if(now()>Date.parse(req.expiresAt)){fail(p,run,'Production approval expired. Start a new release.','CANCELLED');save();throw hold('The approval window expired. Start a new release run.')}
  if(confirmation!==req.phrase)throw hold('Type exactly: '+req.phrase,403);
  if(req.destructive.length&&dataConfirmation!==DATA_PHRASE)throw hold('This release contains destructive migrations ('+req.destructive.join(', ')+'). Also type '+DATA_PHRASE+'.',403);
  if(run.headSha!==req.commit||run.treeDigest!==req.treeDigest)throw hold('The commit changed after sign-off. Approval refused.');
  const who=actor();
  // Administrative approval policy: four-eyes for production.
  if(policies().fourEyesProduction&&who&&run.startedBy&&who.id===run.startedBy.id)throw hold('Policy: production must be approved by someone other than the person who started this release ('+run.startedBy.username+').',403);
  run.approval={at:iso(),phrase:req.phrase,commit:req.commit,destructiveApproved:req.destructive,by:who?.username||null,fourEyes:!!policies().fourEyesProduction};run.status='RUNNING';run.stage='MERGE';
  audit('release.production_approved',{id,run:runId,commit:req.commit,destructive:req.destructive});chain(p,'release.production_approved',{run:runId,commit:req.commit,tree:run.treeDigest});
  log(p,run,'Production deployment approved by the owner.');save();
  const done=guard(exclusive(id,()=>toProduction(p,run)));
  return {run:summaryRun(run),done};
 }
 async function toProduction(p,run){
  let c;try{c=conn(p)}catch(e){return fail(p,run,e.message)}
  const cfg=R(p).config;
  try{
   // Re-check: security decision, PR head, required checks.
   const d=sc.decision(p,rev(p,run.revision));if(!d.allowed)return fail(p,run,'Security decision no longer allows release.');
   const pr=await c.github.pull(run.pr.number);
   if(pr.headSha!==run.headSha)return fail(p,run,'The pull request head changed since testing. Release stopped.');
   let mergeSha;
   if(pr.merged){mergeSha=pr.mergeCommitSha;log(p,run,'Pull request was already merged.')}
   else{const m=await c.github.merge(run.pr.number,{sha:run.headSha,title:'TCL release r'+run.revision+' (#'+run.pr.number+')'});mergeSha=m.sha}
   const mergedTree=await c.github.commitTreeSha(mergeSha);
   if(mergedTree!==run.treeSha)return fail(p,run,'The merge commit does not have the tested tree ('+cfg.github.base+' moved during the release). Start a new release from the latest base.');
   run.mergeSha=mergeSha;log(p,run,'Merged #'+run.pr.number+' into '+cfg.github.base+' @ '+mergeSha.slice(0,10)+' (tree identical to the tested commit).');
   // PRODUCTION
   run.stage='PRODUCTION';save();
   const res=await deployEnv(c,p,run,'production',{destructive:run.approval.destructiveApproved,commit:mergeSha});
   run.production=res;
   if(!res.ok){
    log(p,run,'Production deployment did not become healthy: '+res.reason);
    if(res.previousDeploymentId){
     log(p,run,'Rolling back to the previous healthy production deployment '+res.previousDeploymentId.slice(0,8)+'…');
     try{await c.railway.rollback(res.previousDeploymentId);const h=await health(c,res.host);
      run.production.rolledBack={to:res.previousDeploymentId,healthy:h.ok,at:iso()};
      R(p).production.push({run:run.id,revision:run.revision,commit:mergeSha,deploymentId:res.deploymentId,status:'FAILED_ROLLED_BACK',at:iso()});
      await postStatus(c,{headSha:mergeSha},'production','failure','Unhealthy; rolled back');
      return fail(p,run,'Production rolled back to the previous deployment ('+(h.ok?'healthy':'STILL UNHEALTHY — act now')+'). Database changes from new migrations are not reverted.',h.ok?'ROLLED_BACK':'ROLLBACK_FAILED');
     }catch(e){return fail(p,run,'Automatic rollback failed: '+e.message+'. Use Railway to restore service now.','ROLLBACK_FAILED')}
    }
    R(p).production.push({run:run.id,revision:run.revision,commit:mergeSha,deploymentId:res.deploymentId,status:'FAILED',at:iso()});
    return fail(p,run,'Production failed and there is no previous production deployment to roll back to.');
   }
   const ms=run.migrations.production;
   R(p).ledger.production={...R(p).ledger.production,...Object.fromEntries(ms.pending.map(n=>[n,run.exportMigrations[n]]))};
   for(const x of R(p).production)if(x.status==='LIVE')x.status='SUPERSEDED';
   const record={run:run.id,revision:run.revision,digest:run.digest,commit:mergeSha,tree:run.treeSha,deploymentId:res.deploymentId,previousDeploymentId:res.previousDeploymentId,host:res.host,status:'LIVE',at:iso(),migrations:ms.pending};
   R(p).production.push(record);if(R(p).production.length>50)R(p).production.splice(0,R(p).production.length-50);
   await postStatus(c,{headSha:mergeSha},'production','success','Live at '+res.host);
   const envelope=sc.signDeployment(p,run.exportDigests,{type:'production-deployment',project:{id:p.id,title:p.spec.title},revision:{n:run.revision,digest:run.digest},
    repository:{slug:c.github.slug,commit:mergeSha,tree:run.treeSha,pullRequest:run.pr.number},railway:{project:cfg.railway.projectId,environment:cfg.railway.productionEnvironmentId,deployment:res.deploymentId,previous:res.previousDeploymentId},
    host:res.host,health:res.health,ci:{passed:run.ci?.passed,checks:(run.ci?.runs||[]).map(x=>x.name+':'+x.conclusion)},acceptance:{passed:run.acceptance?.passed,failed:run.acceptance?.failed},
    approvals:{stagingSignOff:run.signOff,production:run.approval},migrations:ms.pending});
   run.evidence={keyid:envelope.signatures?.[0]?.keyid?.slice(0,16)||null,sha256:sha(JSON.stringify(envelope))};R(p).lastDeploymentEnvelope=envelope;
   run.stage='DONE';run.status='DONE';run.finishedAt=iso();meter(p,'productionReleases');
   log(p,run,'✓ Production is live at https://'+res.host+'. Signed deployment record created.');
   audit('release.production_live',{id:p.id,run:run.id,commit:mergeSha,deployment:res.deploymentId});chain(p,'release.production_live',{run:run.id,commit:mergeSha,deployment:res.deploymentId});
  }catch(e){return fail(p,run,e.message)}
 }
 function cancel(id,runId){const p=find(id);const run=runOf(p,runId);if(TERMINAL.has(run.status))return summaryRun(run);
  if(running.has(id)&&run.stage!=='CI')throw hold('This step cannot be interrupted safely; wait for it to finish.');
  run.status='CANCELLED';run.finishedAt=iso();log(p,run,'Cancelled by the owner. Nothing further will be deployed from this run.');audit('release.cancelled',{id,run:runId});save();return summaryRun(run)}
 /** Owner-initiated rollback to the previous healthy production release. */
 async function rollbackProduction(id,{confirmation}){
  if(confirmation!==PROD_ROLLBACK_PHRASE)throw hold('Type '+PROD_ROLLBACK_PHRASE+' to roll production back.',403);
  const p=find(id);if(running.has(id))throw hold('A release step is running.');const s=R(p);
  const live=s.production.filter(x=>x.status==='LIVE').at(-1);if(!live)throw hold('There is no live production release recorded by TCL.');
  const target=live.previousDeploymentId;if(!target)throw hold('No earlier production deployment is available to roll back to.');
  const c=conn(p);
  return exclusive(id,async()=>{
   await c.railway.rollback(target);c.http.allowAppHost(live.host);const h=await health(c,live.host);
   live.status='ROLLED_BACK';s.production.push({run:live.run,revision:null,commit:null,deploymentId:target,status:h.ok?'LIVE':'UNHEALTHY',at:iso(),rollbackOf:live.deploymentId,previousDeploymentId:null,host:live.host});save();
   audit('release.production_rolled_back',{id,from:live.deploymentId,to:target,healthy:h.ok});chain(p,'release.production_rolled_back',{from:live.deploymentId,to:target,healthy:h.ok});
   return {rolledBackTo:target,healthy:h.ok,note:'Code rolled back. Database migrations applied by the newer release remain in place.'};
  });
 }
 // ----------------------------------- DNS ---------------------------------------------
 async function dnsPlan(id){
  const p=find(id);const c=conn(p);const cfg=R(p).config;if(!c.cloudflare||!cfg.cloudflare)throw hold('Add a Cloudflare zone and hostname to the release settings first.',400);
  const host=cfg.cloudflare.hostname;const cd=await c.railway.addCustomDomain(cfg.railway.productionEnvironmentId,host);
  const desired=desiredFromRailway(cd.dnsRecords,{hostname:host,zone:cfg.cloudflare.zone});
  if(!desired.length)throw hold('Railway did not return DNS requirements for '+host+' yet. Try again in a minute.');
  const plan=await c.cloudflare.plan({hostname:host,desired,proxied:cfg.cloudflare.proxied});
  const prev=R(p).dns?.hostname===host?R(p).dns:null;R(p).dns={hostname:host,plan,appliedAt:prev?.appliedAt||null,snapshot:prev?.snapshot||null};save();audit('release.dns_planned',{id,hostname:host,changes:plan.changes.length,blocked:plan.blocked.length});
  return plan;
 }
 async function dnsApply(id,{digest,confirmation}){
  const p=find(id);const c=conn(p);const s=R(p);if(!s.dns?.plan)throw hold('Create a DNS plan first.');
  if(s.dns.plan.digest!==digest)throw hold('The DNS plan changed. Review the latest plan.');
  const res=await c.cloudflare.apply(s.dns.plan,{confirmation});
  s.dns={...s.dns,appliedAt:iso(),snapshot:res.snapshot};save();
  audit('release.dns_applied',{id,hostname:s.dns.hostname,changes:res.applied.length});chain(p,'release.dns_applied',{hostname:s.dns.hostname,digest:res.digest,changes:res.applied.map(a=>a.action+' '+a.type+' '+a.name)});
  return {applied:res.applied.map(a=>({action:a.action,type:a.type,name:a.name})),hostname:s.dns.hostname};
 }
 async function dnsRevert(id,{confirmation}){
  if(confirmation!=='REVERT DNS')throw hold('Type REVERT DNS to undo TCL\'s DNS changes.',403);
  const p=find(id);const c=conn(p);const s=R(p);if(!s.dns?.snapshot?.length)throw hold('No TCL DNS changes to revert.');
  const done=await c.cloudflare.revert(s.dns.snapshot);s.dns={...s.dns,snapshot:null,appliedAt:null};save();audit('release.dns_reverted',{id,changes:done.length});return {reverted:done};
 }
 function productionAdmin(id){const p=find(id);const s=R(p);if(!s.prodAdmin)throw hold('No production administrator has been created.',404);audit('release.prod_admin_revealed',{id});
  return {...s.prodAdmin,url:s.config?.domains?.production?'https://'+s.config.domains.production:null,note:'First administrator of production. You must change this password at first sign-in.'}}
 function deploymentEvidence(id){const p=find(id);const e=R(p).lastDeploymentEnvelope;if(!e)throw hold('No signed production deployment record yet.',404);return e}
 // Restart safety: a run that was mid-step when the Workbench stopped is marked interrupted.
 function recover(projects){for(const p of projects)for(const run of (p.release?.runs||[]))if(run.status==='RUNNING'){run.status='INTERRUPTED';run.finishedAt=iso();run.log.push({at:iso(),msg:'Workbench restarted during '+run.stage+'. Start a new release; nothing further will be deployed from this run.'})}}
 return {summary,configure,connectionCheck,createRepository,protectBase,start,accept,approve,cancel,rollbackProduction,dnsPlan,dnsApply,dnsRevert,productionAdmin,deploymentEvidence,recover,active:id=>running.has(id)};
}
