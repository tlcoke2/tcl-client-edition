/** TCL Engineering Platform 0.11.0: independent source snapshot and offline Node tests.
 * Never writes to the selected repository. Only vetted, bounded source/test files
 * are read, and all test execution is delegated to the restricted Docker executor.
 * An optional local Git branch is created ONLY inside a separate verified copy.
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createHash,createHmac,randomBytes,timingSafeEqual} from 'node:crypto';
import {spawn} from 'node:child_process';
import {dockerPreviewExecutor} from './phase4.mjs';
import {assertReplacementSource} from './repository-review.mjs';

const ID=/^[a-f0-9]{24}$/;
const MAX_FILES=150,MAX_BYTES=2_000_000,MAX_SINGLE=100_000,MAX_DEPTH=6;
const blockedDir=new Set(['.git','.private','.backups','.github','node_modules','dist','build','coverage','.next','.cache','out','.venv','venv','logs','artifacts','evidence','backups','uploads','patients','patient-data','clinical-data','data','keys','secrets','credentials','certs','certificates']);
const forbiddenName=/(?:^|[._-])(?:env|secret|credential|password|token|private|key|config)(?:[._-]|$)|(?:^|\/)package-lock\.json$/i;
const secretData=/-----BEGIN [^-]*PRIVATE KEY-----|\b(?:sk-proj-|gh[pousr]_|xox[baprs]-)[A-Za-z0-9_\-]{8,}|\b(?:api_key|client_secret|private_key|jwt_secret|database_url)\s*[:=]\s*['"][^'"\n]{8,}['"]/i;
const forbiddenExecution=/\b(?:eval\s*\(|new\s+Function\s*\(|(?:node:)?child_process\b|(?:fetch|XMLHttpRequest)\s*\(|https?:\/\/|NODE_TLS_REJECT_UNAUTHORIZED\s*=|rejectUnauthorized\s*:\s*false)/i;
const sha=b=>createHash('sha256').update(b).digest('hex');
const stop=s=>{throw new Error(s)};
const eligible=(rel)=>{
 if(typeof rel!=='string'||!rel||rel.includes('\\')||path.posix.isAbsolute(rel)||rel.split('/').some(x=>!x||x==='.'||x==='..'||x.startsWith('.')||blockedDir.has(x.toLowerCase())||forbiddenName.test(x)||!/^[\w .()@+\-]+$/.test(x)))return false;
 const ext=path.posix.extname(rel).toLowerCase();return ['.js','.mjs','.cjs'].includes(ext);
};
const isTest=p=>/(?:^|\/)(?:test|tests|__tests__)\/[^/]+\.(?:test|spec)\.(?:js|mjs|cjs)$|(?:^|\/)[^/]+\.(?:test|spec)\.(?:js|mjs|cjs)$/.test(p);
function atomic(file,bytes){const tmp=file+'.'+randomBytes(4).toString('hex')+'.tmp';fs.writeFileSync(tmp,bytes,{mode:0o600,flag:'wx'});try{fs.renameSync(tmp,file)}catch(e){fs.rmSync(tmp,{force:true});throw e}}
function walkSource(repo){const real=fs.realpathSync.native(repo),collected=[];let total=0;
 function walk(folder,depth){if(depth>MAX_DEPTH)stop('Source tree depth limit exceeded. Use a smaller Node project.');
  for(const e of fs.readdirSync(folder,{withFileTypes:true})){
   if(e.isSymbolicLink())continue;
   const src=path.join(folder,e.name),rel=path.relative(real,src).replaceAll('\\','/');
   if(e.isDirectory()){
    if(e.name.startsWith('.')||blockedDir.has(e.name.toLowerCase())||!/^[\w .()@+\-]+$/.test(e.name))continue;
    walk(src,depth+1);continue;
   }
   if(!e.isFile()||!eligible(rel))continue;
   const stat=fs.lstatSync(src);if(stat.isSymbolicLink()||stat.size>MAX_SINGLE)stop('Source snapshot cannot include large or linked files: '+rel);
   const content=fs.readFileSync(src);if(content.includes(0)||secretData.test(content.toString('utf8')))stop('Source snapshot contains a potential credential or binary data. Remove protected material from the test workspace: '+rel);
   total+=content.length;if(total>MAX_BYTES||collected.length>=MAX_FILES)stop('Snapshot too large. Choose a smaller, dependency-free Node project.');
   collected.push({rel,absolute:src,content,hash:sha(content)});
  }
 }
 walk(real,0);collected.sort((a,b)=>a.rel.localeCompare(b.rel));return {files:collected,total};
}
export function prepareRepositoryWorkspace({projectPath,candidate,storageRoot}){
 if(!ID.test(candidate?.id||''))stop('Invalid review identifier.');
 const srcRoot=fs.realpathSync.native(projectPath);
 const source=walkSource(srcRoot);
 if(!source.files.length)stop('No safe Node source files found.');
 if(!Array.isArray(candidate.changes)||candidate.changes.length>4||(!candidate.baselineOnly&&!candidate.changes.length)||(candidate.baselineOnly&&candidate.changes.length))stop('Expected one to four reviewed modifications, or an explicit unchanged baseline candidate.');
 const indexed=new Map(source.files.map(x=>[x.rel,x]));
 const touched=new Set();
 if(candidate.baselineOnly){
  const baseline=candidate.baselineSource;
  if(!baseline||!eligible(baseline.path)||isTest(baseline.path)||!indexed.has(baseline.path)||indexed.get(baseline.path).hash!==baseline.sha256)stop('Baseline source hash or path does not match the existing repository; no test workspace created.');
 }
 for(const change of candidate.changes){
  if(!eligible(change.path)||isTest(change.path)||!indexed.has(change.path)||touched.has(change.path))stop('Only existing selected implementation paths can be changed.');
  touched.add(change.path);
  const old=indexed.get(change.path);
  if(old.hash!==change.beforeSha256||sha(change.after)!==change.afterSha256)stop('Proposed source or repository file hash changed. Create a fresh review.');
  if(forbiddenExecution.test(change.after)||secretData.test(change.after)||change.after.includes('\0')||Buffer.byteLength(change.after)>MAX_SINGLE)stop('Proposed implementation contains a restricted pattern. Manual security review required.');
  // Defence in depth: reject malformed pre-v0.11.1 saved proposals before creating a copy.
  assertReplacementSource(change.path,old.content.toString('utf8'),change.after);
 }
 const tests=source.files.filter(x=>isTest(x.rel));
 // Save test hashes and never allow proposed changes to affect them.
 const destination=path.join(storageRoot,candidate.id,'workspace');
 if(fs.existsSync(path.join(storageRoot,candidate.id)))stop('A repository lab already exists for this proposal. Use its previous report or make a new proposal.');
 fs.mkdirSync(destination,{recursive:true,mode:0o700});
 try{
  for(const item of source.files){const dest=path.join(destination,...item.rel.split('/'));fs.mkdirSync(path.dirname(dest),{recursive:true,mode:0o700});fs.writeFileSync(dest,item.content,{flag:'wx',mode:0o644});}
  // Preserve the source project's ES module mode, without importing scripts or dependencies.
  let type='commonjs';try{const p=JSON.parse(fs.readFileSync(path.join(srcRoot,'package.json'),'utf8'));if(p.type==='module')type='module'}catch{}
  fs.writeFileSync(path.join(destination,'package.json'),JSON.stringify({name:'tcl-isolated-review',private:true,type},null,2)+'\n',{flag:'wx',mode:0o644});
  for(const change of candidate.changes){const target=path.join(destination,...change.path.split('/'));fs.writeFileSync(target,change.after,{mode:0o644});}
  // Detect drift while snapshotting; never alter the originals.
  for(const item of source.files){if(sha(fs.readFileSync(item.absolute))!==item.hash)stop('Source changed while creating the snapshot; verification cancelled.');}
  const plan={syntaxFiles:(candidate.baselineOnly?[candidate.baselineSource.path]:candidate.changes.map(x=>x.path)).filter(x=>/\.(?:js|mjs|cjs)$/.test(x)),tests:tests.map(x=>x.rel),issues:[]};
  const digests=Object.fromEntries(source.files.map(x=>[x.rel,sha(fs.readFileSync(path.join(destination,...x.rel.split('/'))))]));
  digests['package.json']=sha(fs.readFileSync(path.join(destination,'package.json')));
  return {destination,filesCopied:source.files.length,bytesCopied:source.total,plan,digests,testHashes:Object.fromEntries(tests.map(x=>[x.rel,x.hash])),sourceFingerprint:sha(JSON.stringify(source.files.map(x=>[x.rel,x.hash])))};
 }catch(e){fs.rmSync(path.join(storageRoot,candidate.id),{recursive:true,force:true});throw e;}
}
function compareDigests(dir,digests){
 const files=walkSource(dir); // package.json excluded by inventory
 const actual=Object.fromEntries(files.files.map(x=>[x.rel,x.hash]));
 const intended=Object.fromEntries(Object.entries(digests).filter(([k])=>k!=='package.json'));
 return JSON.stringify(Object.entries(actual).sort())===JSON.stringify(Object.entries(intended).sort())&&sha(fs.readFileSync(path.join(dir,'package.json')))===digests['package.json'];
}
function runGit(args,{cwd,env,timeout=15000}={}){return new Promise(resolve=>{
 const c=spawn('git',args,{cwd,env,windowsHide:true,shell:false,stdio:['ignore','pipe','pipe']});let out='',ended=false;
 const end=(code,err)=>{if(ended)return;ended=true;clearTimeout(timer);resolve({exitCode:code??127,error:err||null,output:out.slice(-1800)})};
 const timer=setTimeout(()=>{c.kill('SIGKILL');end(124,'Git timed out')},timeout);
 c.stdout.on('data',b=>out+=String(b).slice(0,500));c.stderr.on('data',b=>out+=String(b).slice(0,500));c.on('error',e=>end(127,e.message));c.on('close',code=>end(code));
 })}
export function openRepositoryLab(privateDir,{executor=dockerPreviewExecutor,gitExecutor=runGit}={}){
 const folder=path.join(privateDir,'repository-labs');fs.mkdirSync(folder,{recursive:true,mode:0o700});
 const keyfile=path.join(folder,'report-hmac.key');
 if(!fs.existsSync(keyfile)){
  if(fs.readdirSync(folder).some(x=>ID.test(x)))stop('Lab integrity key missing; refusing to trust existing reports.');
  fs.writeFileSync(keyfile,randomBytes(32),{mode:0o600,flag:'wx'});
 }
 const key=fs.readFileSync(keyfile);if(key.length!==32)stop('Lab integrity key damaged.');
 const active=new Set();
 function sign(report){return createHmac('sha256',key).update(JSON.stringify(report)).digest('hex')}
 function safeReport(report){const {hmac,...publicReport}=report;return publicReport}
 function readRaw(id){if(!ID.test(id||''))stop('Invalid lab ID.');const file=path.join(folder,id,'report.json');if(!fs.existsSync(file))return null;
  const o=JSON.parse(fs.readFileSync(file,'utf8'));const {hmac,...body}=o;
  if(typeof hmac!=='string'||!/^[a-f0-9]{64}$/.test(hmac)||!timingSafeEqual(Buffer.from(sign(body)),Buffer.from(hmac)))stop('Lab report integrity failed. Changes cannot be trusted.');
  return o;
 }
 function get(id){const raw=readRaw(id);if(!raw)return null;const {hmac,workspaceDigests,...rest}=raw;return rest;}
 function persist(id,report){const f=path.join(folder,id,'report.json');atomic(f,Buffer.from(JSON.stringify({...report,hmac:sign(report)},null,2)));}
 async function verify(candidate,{onProgress=()=>{}}={}){
  if(!ID.test(candidate?.id||''))stop('Review ID invalid.');if(active.has(candidate.id))stop('Review already being verified.');active.add(candidate.id);
  try{
   onProgress('Creating a separate, size-bounded source snapshot. Existing project remains untouched.');
   const prepared=prepareRepositoryWorkspace({projectPath:candidate.projectPath,candidate,storageRoot:folder});
   let result={ok:false,disposition:'HOLD_NO_TESTS',checks:[],message:'No existing Node unit tests were found. Add tests in a separate development review and retry; this release does not invent tests.'};
   if(prepared.plan.tests.length>0&&prepared.plan.syntaxFiles.length>0){
    onProgress('Running existing, unchanged tests inside the cached offline Docker image; never executing source on the Windows host.');
    result=await executor(prepared.destination,prepared.plan,{onProgress});
   }else if(!prepared.plan.syntaxFiles.length)result={...result,disposition:'HOLD_UNSUPPORTED_TOOLCHAIN',message:'Only existing JavaScript/Node implementations are supported. TypeScript, React builds and other toolchains remain HOLD.'};
   const afterTests=prepared.plan.tests.every(p=>sha(fs.readFileSync(path.join(prepared.destination,...p.split('/'))))===prepared.testHashes[p]);
   const unmodified=compareDigests(prepared.destination,prepared.digests);
   if(!afterTests||!unmodified){result={ok:false,disposition:'HOLD_WORKSPACE_INTEGRITY',checks:[],message:'Source or regression tests changed during verification. Refusing PASS.'};}
   const report={workspaceDigests:prepared.digests,kind:'TCL_REPOSITORY_LAB',version:'0.12.0',reviewId:candidate.id,projectName:candidate.projectName,createdAt:new Date().toISOString(),status:result.ok?'PASS':'HOLD',disposition:result.disposition,
    mode:candidate.baselineOnly?'BASELINE_ONLY':'CODE_CHANGE',verifiedSourceFiles:prepared.filesCopied,verifiedSourceBytes:prepared.bytesCopied,testsDiscovered:prepared.plan.tests.length,testsPreserved:afterTests,workspaceIntact:unmodified,
    changes:candidate.changes.map(x=>({path:x.path,beforeSha256:x.beforeSha256,afterSha256:x.afterSha256})),
    checks:result.checks||[],message:candidate.baselineOnly?`BASELINE ONLY — original unchanged source tested; NOT proof of requested feature completeness. ${result.message||''}`:(result.message||''),sourceFingerprint:prepared.sourceFingerprint,
    workspacePath:prepared.destination,localBranch:null,scope:candidate.baselineOnly?'BASELINE ONLY: original Node source and existing tests. NO proposed code change and NO verification of feature completeness.':'Offline Node syntax and existing unit tests only; no dependencies installed, no real deployment, no clinical validation.'};
   persist(candidate.id,report);onProgress(`Verification ${report.status}: ${report.disposition}; original repository unchanged.`);return get(candidate.id);
  }catch(e){
   const file=path.join(folder,candidate.id,'report.json');
   if(fs.existsSync(path.dirname(file))&&!fs.existsSync(file))persist(candidate.id,{kind:'TCL_REPOSITORY_LAB',version:'0.12.0',reviewId:candidate.id,createdAt:new Date().toISOString(),status:'HOLD',disposition:'HOLD_LAB_FAILURE',message:String(e.message||e).slice(0,350),workspacePath:null,localBranch:null,checks:[]});
   throw e;
  }finally{active.delete(candidate.id)}
 }
 async function branch(id,{confirmation}={}){
  if(confirmation!=='CREATE ISOLATED GIT BRANCH')stop('Explicit local Git branch authorisation required.');
  const report=readRaw(id);if(report?.mode==='BASELINE_ONLY')stop('Unchanged baseline test evidence cannot create a code-change branch.');if(!report||report.status!=='PASS'||report.localBranch)stop('A complete, passing offline report without an existing branch is required.');
  const work=path.join(folder,id,'workspace');if(report.workspacePath!==work||!fs.existsSync(work)||fs.existsSync(path.join(work,'.git')))stop('Review workspace missing or modified.');
  if(!compareDigests(work,report.workspaceDigests||{}))stop('Verified workspace changed since testing. Refusing local Git branch.');
  const {hmac,...manifest}={...report,localBranch:null};
  // Re-evaluate manifest digests recorded during verification independently before initializing Git.
  // The source workspace is a different directory than the registered project.
  const branch='review/tcl-'+id.slice(0,12),empty=path.join(folder,id,'empty-git-template');fs.mkdirSync(empty,{mode:0o700});
  const env={PATH:process.env.PATH||'',SystemRoot:process.env.SystemRoot||'',WINDIR:process.env.WINDIR||'',HOME:os.tmpdir(),GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:os.devNull,GIT_TEMPLATE_DIR:empty,GIT_TERMINAL_PROMPT:'0'};
  const result=await gitExecutor(['init','-q','--initial-branch='+branch,'--template='+empty],{cwd:work,env});
  if(result.exitCode!==0)stop('Could not initialise isolated local Git branch: '+(result.error||result.output||'Unknown error'));
  // An unborn branch is intentional: the user must inspect and explicitly commit.
  const updated={...manifest,localBranch:branch,branchCreatedAt:new Date().toISOString(),branchState:'UNBORN_NO_COMMIT',message:report.message};persist(id,updated);return get(id);
 }
 return {verify,get,branch};
}
