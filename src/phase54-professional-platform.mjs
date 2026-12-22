/** TCL v0.54.0 — permissioned engineering control centre (Phases 52–54).
 * Strictly local, read-only tool discovery + encrypted, review-only release packets.
 * Never executes generated code, contacts a cloud provider, or writes original projects.
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createRequire} from 'node:module';
import {createHash,randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
import {spawn} from 'node:child_process';

const require=createRequire(import.meta.url);
const digest=x=>createHash('sha256').update(x).digest('hex');
const allowedTargets=Object.freeze(['local','github','railway','cloudflare']);
const AAD=Buffer.from('TCL-PHASE54-REVIEW-STORE-V1');
const MAX_RECORDS=35;

export const ENGINEERING_CAPABILITIES=Object.freeze([
 {id:'co-designer',name:'Conversational AI Co-Designer',group:'AI & design',route:'#design-copilot',permission:'LOCAL_MODEL_CONSENT',scope:'Local Ollama inference and reviewed website/source suggestions; never automatic production changes'},
 {id:'react-build',name:'React/TypeScript Builder',group:'Build & QA',route:'#design-copilot',permission:'BUILD_CONSENT',scope:'Separate build workspace; npm registry download requires additional explicit consent'},
 {id:'browser-smoke',name:'Browser smoke testing',group:'Build & QA',route:'#design-copilot',permission:'BROWSER_TEST_CONSENT',scope:'Requires local Chromium/Playwright; no browser PASS when unavailable'},
 {id:'fullstack-lab',name:'Authenticated Full-Stack Lab',group:'Applications',route:'#fullstack',permission:'EXPORT_CONSENT',scope:'Synthetic localhost-only Node/SQLite prototype; not enterprise IAM'},
 {id:'security',name:'Defensive Security Centre',group:'Security',route:'#security',permission:'MANUAL_ACTION',scope:'Read-only audit and authorised defensive checks'},
 {id:'mission',name:'Engineering Mission Desk',group:'Automation',route:'#mission-desk',permission:'EXPLICIT_APPROVAL',scope:'Reviewed plans and isolated work; no implicit source overwrite'},
 {id:'repository',name:'Repository Change Review',group:'Source control',route:'#repo-review',permission:'EXPLICIT_APPROVAL',scope:'Local review copies; no automatic GitHub push'},
 {id:'release',name:'Release Review Console',group:'Release assurance',route:'#professional',permission:'REVIEW_PACKET_APPROVAL',scope:'Encrypted local plans and verifiable offline evidence; no publication'}
]);

function visibleExecutable(binary,envPath=process.env.PATH||''){
 const suffixes=process.platform==='win32'?['.exe','.cmd','.bat','']:[''];
 for(const folder of envPath.split(path.delimiter)){
  if(!folder||folder.length>500)continue;
  for(const ext of suffixes){
   const file=path.join(folder,binary+ext);
   try{if(fs.statSync(file).isFile())return true;}catch{}
  }
 }
 return false;
}
export function toolPresence(envPath=process.env.PATH||''){
 const has=bin=>visibleExecutable(bin,envPath);
 let playwright=false;
 try{require.resolve('playwright');playwright=true;}catch{}
 return Object.freeze({
  node:{state:'AVAILABLE',detail:'Running Node.js '+process.versions.node,verified:true},
  npm:{state:has('npm')?'INSTALLED_UNVERIFIED':'NOT_FOUND',detail:'npm executable presence; build not executed',verified:false},
  git:{state:has('git')?'INSTALLED_UNVERIFIED':'NOT_FOUND',detail:'Git CLI presence; no remote authentication or repository access checked',verified:false},
  docker:{state:has('docker')?'INSTALLED_UNVERIFIED':'NOT_FOUND',detail:'Docker CLI presence only; daemon/isolation unverified',verified:false},
  ollama:{state:has('ollama')?'INSTALLED_UNVERIFIED':'NOT_FOUND',detail:'Ollama executable presence only; installed local models checked separately',verified:false},
  playwright:{state:playwright?'PACKAGE_FOUND_BROWSER_UNVERIFIED':'NOT_FOUND',detail:'Playwright package resolution; Chromium browser execution not proven',verified:false},
  github:{state:'NOT_CONNECTED',detail:'No GitHub publishing authority checked or provisioned',verified:false},
  railway:{state:'NOT_CONNECTED',detail:'No Railway deployment authority checked or provisioned',verified:false},
  cloudflare:{state:'NOT_CONNECTED',detail:'No Cloudflare deployment authority checked or provisioned',verified:false}
 });
}

function limitModels(arr){return (Array.isArray(arr)?arr:[]).slice(0,30).flatMap(x=>{const name=typeof x==='string'?x:x?.name;return typeof name==='string'&&name.length<180&&!/:cloud$/i.test(name)?[name]:[]})}
export async function localCapabilityReport({localModelsFn,base}={}){
 const tools=toolPresence();let models=[];
 let localModelState='NOT_PROBED';
 if(localModelsFn){
  try{models=limitModels(await localModelsFn());localModelState=models.length?'AVAILABLE_LOCAL_MODELS':'NO_INSTALLED_LOCAL_MODELS';}
  catch{localModelState='LOCAL_SERVICE_UNREACHABLE';}
 }
 const categories=ENGINEERING_CAPABILITIES.map(x=>({...x,state:x.id==='co-designer'?(models.length?'AVAILABLE_WITH_CONSENT':'HOLD_MODEL'):x.id==='browser-smoke'?(tools.playwright.state==='NOT_FOUND'?'HOLD_BROWSER':'REQUIRES_REAL_BROWSER_TEST'):x.id==='release'?'AVAILABLE_REVIEW_ONLY':'AVAILABLE_WITH_CONSENT'}));
 return {
  version:'0.54.0',mode:'AUTHENTICATED_LOCAL_WORKBENCH',generatedAt:new Date().toISOString(),
  host:'127.0.0.1',node:process.versions.node,platform:os.platform(),
  tools,localModelState,localModels:models,categories,
  notice:'Tool discovery is read-only. A CLI present on PATH does not establish a passing build, working Docker sandbox, secure cloud access, or production readiness. No remote services were contacted.',
  authentication:'Existing localhost session cookie is required for these endpoints; enterprise SSO/MFA and multi-user RBAC are NOT implemented.'
 };
}

const safeName=s=>typeof s==='string'&&s.length>=1&&s.length<=120&&!/[\x00-\x1f]/.test(s);
export function selectedTargets(targets){
 if(!Array.isArray(targets)||targets.length===0||targets.length>4||targets.some(t=>!allowedTargets.includes(t))||new Set(targets).size!==targets.length)throw Error('Invalid release destinations; choose only the allowed targets.');
 return [...targets].sort();
}

const inspectedNames=['package.json','package-lock.json','npm-shrinkwrap.json','pnpm-lock.yaml','yarn.lock','Dockerfile','railway.json','vite.config.ts','vite.config.js','tsconfig.json'];
export function projectFingerprint(dir){
 if(typeof dir!=='string'||!path.isAbsolute(dir)||!fs.statSync(dir).isDirectory()||fs.lstatSync(dir).isSymbolicLink())throw Error('Invalid trusted project directory.');
 const entries=[];
 for(const n of inspectedNames){
  const p=path.join(dir,n);
  try{
   const stat=fs.lstatSync(p);
   if(stat.isSymbolicLink())throw Error('Symlink in project release metadata: '+n);
   if(!stat.isFile())continue;
   if(stat.size>4_000_000)throw Error('Project release metadata too large: '+n);
   entries.push({file:n,sha256:digest(fs.readFileSync(p)),bytes:stat.size});
  }catch(e){if(e.code==='ENOENT')continue;throw e;}
 }
 if(!entries.length)entries.push({file:'NO_RECOGNISED_BUILD_MANIFEST',sha256:'',bytes:0});
 // Bind review approval to a bounded fingerprint of common application source,
 // without reading credentials, hidden directories or user-uploaded datasets.
 const SOURCE_DIRS=['src','app','pages','lib','public','test','tests'];
 const BLOCKED=/(?:secret|credential|password|token|private|patient|medical[_-]?record|\.env|keyfile)/i;
 const ALLOWED=/\.(?:js|mjs|cjs|jsx|ts|tsx|css|html|json|md)$/i;
 let sourceCount=0,totalBytes=0;
 function scan(dir,rel,depth){
  if(depth>7)throw Error('HOLD: source review exceeds supported directory depth.');
  for(const item of fs.readdirSync(dir,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){
   if(item.name.startsWith('.')||BLOCKED.test(item.name)||item.name==='node_modules'||item.name==='dist'||item.name==='build')continue;
   const abs=path.join(dir,item.name),r=rel+'/'+item.name;
   if(item.isSymbolicLink())throw Error('HOLD: linked source path requires an independent audit: '+r);
   if(item.isDirectory()){scan(abs,r,depth+1);continue;}
   if(!item.isFile()||!ALLOWED.test(item.name))continue;
   const size=fs.statSync(abs).size;sourceCount++;totalBytes+=size;
   if(sourceCount>500||totalBytes>30_000_000||size>2_000_000)throw Error('HOLD: source review exceeds bounded 500-file/30MB limit. Use a scoped release review.');
   entries.push({file:r,sha256:digest(fs.readFileSync(abs)),bytes:size});
  }
 }
 for(const segment of SOURCE_DIRS){const folder=path.join(dir,segment);try{const st=fs.lstatSync(folder);if(st.isSymbolicLink())throw Error('HOLD: linked source root refused: '+segment);if(st.isDirectory())scan(folder,segment,0)}catch(e){if(e.code!=='ENOENT')throw e;}}
 const token=digest(JSON.stringify(entries));
 return {digest:token,sourceFiles:sourceCount,files:entries.slice(0,10).map(({file,bytes})=>({file,bytes})),lockfile:entries.some(e=>/^(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock)$/.test(e.file)),packageManifest:entries.some(e=>e.file==='package.json'),dockerfile:entries.some(e=>e.file==='Dockerfile')};
}
function recentPass(runs,projectId,mode,maxAgeMs=24*3600*1000){
 const r=(runs||[]).filter(x=>x.projectId===projectId&&x.mode===mode&&x.status==='passed')
  .sort((a,b)=>String(b.finishedAt||'').localeCompare(String(a.finishedAt||'')))[0];
 if(!r||!r.finishedAt||!(Date.now()-Date.parse(r.finishedAt)<=maxAgeMs))return null;
 return {runId:r.id,finishedAt:r.finishedAt,mode:r.mode};
}
export function evaluateReleasePlan({project,targets,runs=[],snapshot}={}){
 if(!project||!safeName(project.name)||!safeName(project.id))throw Error('A registered project is required.');
 const choices=selectedTargets(targets);
 const snap=snapshot||projectFingerprint(project.path);
 const passedQuality=recentPass(runs,project.id,'quality');
 const passedSecurity=recentPass(runs,project.id,'security-review');
 const gates=[
  {id:'project',label:'Registered project and trusted root',status:'PASS',detail:'Selected project is registered within a configured trusted root.'},
  {id:'manifest',label:'Identifiable application manifest',status:snap.packageManifest?'PASS':'HOLD',detail:snap.packageManifest?'package.json fingerprint recorded.':'No package.json found. Supply an application manifest before release.'},
  {id:'source',label:'Bounded source snapshot',status:snap.sourceFiles>0?'PASS':'HOLD',detail:snap.sourceFiles>0?`SHA-256 checks recorded for ${snap.sourceFiles} allowlisted source files; excludes images/data, hidden paths, secrets and external dependencies.`:'No eligible source files found in conventional source folders; full source verification is not proven.'},
  {id:'dependency',label:'Pinned dependencies and supply-chain review',status:'HOLD',detail:snap.lockfile?'Lockfile present but package advisories, provenance and licence review are still NOT_TESTED.':'No lockfile found; security provenance and reproducibility remain unproven.'},
  {id:'quality',label:'Recent local QA execution',status:passedQuality?'PASS':'HOLD',detail:passedQuality?`Recorded local QA execution: ${passedQuality.runId}. Scope limited to the selected run mode.`:'No recent passed quality run for this project. Real browser, build and app-specific tests are not inferred.'},
  {id:'security',label:'Recent static security review',status:passedSecurity?'PASS':'HOLD',detail:passedSecurity?`Heuristic source review ${passedSecurity.runId}; not a penetration test.`:'No recent source review evidence. No security approval inferred.'},
  {id:'identity',label:'Production authentication, MFA, RBAC and secret handling',status:'MANUAL',detail:'Requires environment-specific identity, key handling, and independent security review.'},
  {id:'deploy',label:'Cloud account connection, staging smoke test and rollback',status:choices.some(t=>t!=='local')?'HOLD':'MANUAL',detail:'No cloud provider is connected or called by this module. Release requires independent explicit change approval.'}
 ];
 return {targets:choices,gates,status:'REVIEW_ONLY',readyForDeployment:false,qaEvidence:passedQuality,securityEvidence:passedSecurity,projectFingerprint:snap.digest,projectIndicators:snap.files,sourceFiles:snap.sourceFiles,createdAt:new Date().toISOString(),notice:'This is a local engineering review plan, NOT an attested production build, verified cloud connection, or deployment approval.'};
}

export function openReleaseConsole(privateDir){
 fs.mkdirSync(privateDir,{recursive:true,mode:0o700});
 const keyPath=path.join(privateDir,'phase54-review.key'),file=path.join(privateDir,'phase54-review.enc');
 const keyExists=fs.existsSync(keyPath),fileExists=fs.existsSync(file);
 if(fileExists&&!keyExists)throw Error('HOLD: encrypted release records exist but encryption key is missing. Restore the key from a trusted backup.');
 if(!keyExists)fs.writeFileSync(keyPath,randomBytes(32),{flag:'wx',mode:0o600});
 const key=fs.readFileSync(keyPath);if(key.length!==32)throw Error('HOLD: release record encryption key invalid.');
 function load(){
  if(!fs.existsSync(file))return [];
  let envelope;try{envelope=JSON.parse(fs.readFileSync(file,'utf8'));}catch{throw Error('HOLD: encrypted release store is malformed.');}
  if(envelope?.v!==1||!['iv','tag','ciphertext'].every(x=>typeof envelope[x]==='string'))throw Error('HOLD: encrypted release store schema invalid.');
  try{
   const decipher=createDecipheriv('aes-256-gcm',key,Buffer.from(envelope.iv,'base64url'));
   decipher.setAAD(AAD);decipher.setAuthTag(Buffer.from(envelope.tag,'base64url'));
   const records=JSON.parse(Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext,'base64url')),decipher.final()]).toString('utf8'));
   if(!Array.isArray(records)||records.length>MAX_RECORDS)throw Error('wrong type');return records;
  }catch{throw Error('HOLD: release records failed AES-GCM verification. Never reset or overwrite on failure.');}
 }
 function save(records){
  const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(AAD);
  const ciphertext=Buffer.concat([cipher.update(JSON.stringify(records),'utf8'),cipher.final()]);
  const body=JSON.stringify({v:1,iv:iv.toString('base64url'),tag:cipher.getAuthTag().toString('base64url'),ciphertext:ciphertext.toString('base64url')});
  const tmp=file+'.'+randomBytes(6).toString('hex')+'.tmp';
  try{fs.writeFileSync(tmp,body,{flag:'wx',mode:0o600});fs.renameSync(tmp,file);}catch(e){try{fs.rmSync(tmp,{force:true})}catch{}throw e;}
 }
 function get(id){if(typeof id!=='string'||!/^[a-f0-9]{24}$/.test(id))throw Error('Invalid release plan identifier.');const p=load().find(x=>x.id===id);if(!p)throw Error('Release review plan not found.');return p;}
 function list(){return load().map(({id,title,createdAt,status,targets,planDigest,projectId})=>({id,title,createdAt,status,targets,planDigest,projectId}));}
 function create({project,targets,runs}){
  const inspection=evaluateReleasePlan({project,targets,runs});
  const id=randomBytes(12).toString('hex');
  const title=project.name;const projectId=project.id;
  const content={id,title,projectId,createdAt:inspection.createdAt,targets:inspection.targets,status:'REVIEW_ONLY',projectFingerprint:inspection.projectFingerprint,projectIndicators:inspection.projectIndicators,sourceFiles:inspection.sourceFiles,gates:inspection.gates,qaEvidence:inspection.qaEvidence,securityEvidence:inspection.securityEvidence,notice:inspection.notice};
  content.planDigest=digest(JSON.stringify(content));
  const records=load();records.unshift(content);save(records.slice(0,MAX_RECORDS));
  return content;
 }
 function verifyCurrent(plan,project){
  if(!project||project.id!==plan.projectId)throw Error('The registered project is no longer available.');
  return projectFingerprint(project.path).digest===plan.projectFingerprint;
 }
 function approve({id,digestSubmitted,confirmation,consent,project}){
  if(confirmation!=='APPROVE OFFLINE REVIEW PACKET'||consent!==true)throw Error('Explicit offline review packet consent required. No deployment approval is possible here.');
  const records=load(),idx=records.findIndex(x=>x.id===id);if(idx<0)throw Error('Release review plan not found.');
  const p=records[idx];
  if(p.status!=='REVIEW_ONLY')throw Error('Review packet already approved; create a new snapshot for further changes.');
  if(typeof digestSubmitted!=='string'||!new RegExp('^[a-f0-9]{64}$').test(digestSubmitted)||digestSubmitted!==p.planDigest)throw Error('Review plan integrity changed; approval refused.');
  if(!verifyCurrent(p,project))throw Error('Project build metadata changed since plan creation. Prepare a new review.');
  const approved={...p,status:'PACKET_APPROVED',reviewApprovedAt:new Date().toISOString(),approvalScope:'OFFLINE_REVIEW_ONLY'};
  records[idx]=approved;save(records);return approved;
 }
 function exportPlan(id,project){
  const p=get(id);if(p.status!=='PACKET_APPROVED')throw Error('Explicit review packet approval required before export.');
  if(!verifyCurrent(p,project))throw Error('Project metadata changed; packet export HOLD. Prepare a new review.');
  const packet={type:'TCL_OFFLINE_RELEASE_REVIEW',schemaVersion:1,createdAt:new Date().toISOString(),plan:p,readiness:'NOT_PRODUCTION_APPROVED',cloudDeploymentPerformed:false,permissions:'NO_REMOTE_OPERATIONS',manualNextSteps:['Validate complete build and dependency inventory.','Run security, accessibility and end-to-end testing in controlled environment.','Obtain owner and independent reviewer sign-offs.','Establish versioned backups, secrets and staging rollback.','Configure cloud provider connections separately using least-privilege credentials.']};
  return {packet,sha256:digest(JSON.stringify(packet))};
 }
 // Load once at startup to fail closed if the encrypted store is corrupted.
 load();
 return {list,get,create,approve,verifyCurrent,exportPlan};
}
