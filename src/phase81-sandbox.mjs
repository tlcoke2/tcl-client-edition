/** TCL v0.81.0 — Phases 79–81: offline, owner-authorised Docker verification.
 * No untrusted source is ever executed on the host, and Docker images are NEVER pulled.
 * A result is not a production certification. Original files are never modified.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash,randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';

const sha=b=>createHash('sha256').update(b).digest('hex');
const reject=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const IMAGE_POLICY=Object.freeze({
 'python-fastapi':{image:'python:3.13-slim',profile:'PYTHON_STDLIB_UNIT',args:['python','-B','-m','unittest','discover','-s','tests','-v'],scope:'SQLite unit tests only; FastAPI, external dependencies, HTTP endpoints and browser NOT_TESTED'},
 'python-cli':{image:'python:3.13-slim',profile:'PYTHON_STDLIB_UNIT',args:['python','-B','-m','unittest','discover','-s','tests','-v'],scope:'Python standard-library unit tests; generated CLI use cases require further acceptance'},
 'go-http':{image:'golang:1.23-alpine',profile:'GO_COMPILE',args:['go','test','./...'],scope:'Go package build only when no test files exist; HTTP service NOT_TESTED'},
 'rust-cli':{image:'rust:1.85-slim',profile:'RUST_COMPILE',args:['rustc','--edition=2021','--emit=metadata','-o','/tmp/main.rmeta','src/main.rs'],scope:'Rust main source compilation only; Cargo integration and runtime NOT_TESTED'},
 'node-typescript':{image:'node:22-alpine',profile:'NODE_SYNTAX',args:['node','--check','server.mjs'],scope:'Node JavaScript syntax only; TypeScript, API runtime and HTTP behaviour NOT_TESTED'}
});
export const ISOLATED_PROFILES=IMAGE_POLICY;
const DOCKER_TIMEOUT_MS=70_000;
function envForDocker(){
 // Docker CLI may need user context and Docker Desktop configuration, but it
 // must never inherit application/provider credentials from the Node process.
 const names=['PATH','Path','SystemRoot','WINDIR','COMSPEC','HOME','USERPROFILE','APPDATA','LOCALAPPDATA',
   'DOCKER_HOST','DOCKER_CONTEXT','DOCKER_CONFIG','DOCKER_CERT_PATH','DOCKER_TLS_VERIFY','XDG_RUNTIME_DIR'];
 const clean={};for(const n of names)if(typeof process.env[n]==='string')clean[n]=process.env[n];
 return clean;
}
function runCheck(args,{inspector=spawnSync}={}){
 const p=inspector('docker',args,{encoding:'utf8',timeout:6500,maxBuffer:6000,windowsHide:true,env:envForDocker()});
 return {ok:!p.error&&p.status===0,output:String(p.stdout||'').trim(),reason:String(p.error?.message||p.stderr||'').trim().slice(0,200)};
}
export function dockerReadiness(stack,{inspector=spawnSync}={}){
 if(!Object.hasOwn(IMAGE_POLICY,stack))throw reject('Unsupported local sandbox profile.',400);
 const profile=IMAGE_POLICY[stack];
 const context=runCheck(['context','inspect','--format','{{.Endpoints.docker.Host}}'],{inspector});
 const host=context.output;
 // An SSH/TCP remote Docker context would transmit copied source to another
 // machine. The TCL verifier is strictly local, regardless of whether that
 // remote engine has network=none for its containers.
 if(!context.ok)return {status:'HOLD',reasonCode:'DOCKER_CONTEXT_UNAVAILABLE',reason:'Docker CLI/local context not available. Start Docker Desktop and select a local Linux-container context.',image:profile.image,profile:profile.profile,scope:profile.scope};
 if(!(/^(?:npipe:\/\/|unix:\/\/)/.test(host)) ||
     (process.env.DOCKER_HOST && !/^(?:npipe:\/\/|unix:\/\/)/.test(process.env.DOCKER_HOST)))
  return {status:'HOLD',reasonCode:'NONLOCAL_DOCKER_CONTEXT',reason:'Docker context and DOCKER_HOST must point to a local named pipe (Windows) or Unix socket. Remote SSH/TCP daemons are not permitted.',image:profile.image,profile:profile.profile,scope:profile.scope};
 const engine=runCheck(['info','--format','{{.ServerVersion}}'],{inspector});
 if(!engine.ok)return {status:'HOLD',reasonCode:'DOCKER_ENGINE_UNAVAILABLE',reason:'Docker Desktop daemon is unavailable. Start Docker Desktop and use Verify Tool Readiness.',image:profile.image,profile:profile.profile,scope:profile.scope};
 const image=runCheck(['image','inspect','--format','{{.Id}}',profile.image],{inspector});
 if(!image.ok)return {status:'HOLD',reasonCode:'LOCAL_IMAGE_MISSING',reason:`Required image ${profile.image} is not installed locally. Download it separately using docker pull ${profile.image} after reviewing its source. The Workbench never downloads an image.`,image:profile.image,profile:profile.profile,scope:profile.scope};
 if(!/^sha256:[a-f0-9]{64}$/.test(image.output))return {status:'HOLD',reasonCode:'UNVERIFIED_IMAGE_ID',reason:'Docker image identifier is invalid; refuse container execution.',image:profile.image,profile:profile.profile,scope:profile.scope};
 return {status:'READY',reasonCode:'SANDBOX_AVAILABLE',reason:'Local Docker engine and selected image are available. No execution has yet occurred.',image:profile.image,imageId:image.output,engineVersion:engine.output.slice(0,60),profile:profile.profile,scope:profile.scope};
}
function filteredOutput(s){
 return String(s||'').slice(-5000)
  .replace(/\bsk-[A-Za-z0-9_-]{12,}\b/g,'[REDACTED_KEY]')
  .replace(/(api[_ -]?key|authorization|password|token)\s*[:=]\s*[^\s,;]+/gi,'$1=[REDACTED]');
}
function diagnose({status,stderr='',stdout='',timedOut=false,profile}){
 const content=String(stderr+'\n'+stdout).slice(-6500).toLowerCase();
 if(timedOut)return {reasonCode:'TIMEOUT',nextAction:'Inspect the test for long-running operations; retry only after review.'};
 if(status===0 && profile==='PYTHON_STDLIB_UNIT' && !/ran\s+\d+\s+tests?/.test(content))return {reasonCode:'TEST_SUMMARY_MISSING',nextAction:'Python did not report executed unit tests; check the test discovery path.'};
 if(status===0 && profile==='PYTHON_STDLIB_UNIT' && (/ran\s+0\s+tests?/.test(content)||!/(?:^|\n)\s*ok\s*(?:\n|$)/.test(content)))return {reasonCode:'TESTS_NOT_PROVEN',nextAction:'No verified passing unit-test summary was produced.'};
 if(status===0)return {reasonCode:'PASSED',nextAction:'Review the evidence and manually accept remaining tests before any release.'};
 if(/no module named|module not found|cannot find module/.test(content))return {reasonCode:'MISSING_DEPENDENCY',nextAction:'Do not install dependencies automatically. Review and pin them in a dedicated, approved sandbox image.'};
 if(/syntaxerror|syntax error|expected .*found/.test(content))return {reasonCode:'SOURCE_SYNTAX',nextAction:'Return to the Coding Agent for a reviewed correction; generate a new candidate and rerun verification.'};
 if(/assertionerror|failed \(|failures=|error: test failed/.test(content))return {reasonCode:'TEST_ASSERTION',nextAction:'Inspect the failed assertion and ask the Coding Agent for an isolated repair proposal.'};
 return {reasonCode:'CONTAINER_TEST_FAILED',nextAction:'Review the limited container output; repair the separate candidate before rerunning.'};
}
export function buildDockerArguments({imageId,stack,sourceDirectory,containerName}){
 if(!/^sha256:[a-f0-9]{64}$/.test(imageId))throw reject('Image identifier is not pinned.');
 if(!Object.hasOwn(IMAGE_POLICY,stack))throw reject('Unknown execution profile.');
 if(!/^tcl-verify-[a-f0-9]{24}$/.test(containerName))throw reject('Invalid isolated container name.');
 if(!path.isAbsolute(sourceDirectory)||/[\r\n\0,]/.test(sourceDirectory))throw reject('Unsafe temporary source path.');
 const p=IMAGE_POLICY[stack];
 return ['run','--rm','--pull=never','--name',containerName,'--network=none',
  '--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=64',
  '--memory=384m','--memory-swap=384m','--cpus=1','--user=65534:65534',
  '--workdir=/workspace','--tmpfs=/tmp:rw,nosuid,nodev,size=128m',
  '--mount',`type=bind,source=${sourceDirectory},target=/workspace,readonly`,
  '--env=HOME=/tmp','--env=TMPDIR=/tmp','--env=PYTHONDONTWRITEBYTECODE=1',
  '--env=PYTHONNOUSERSITE=1','--env=GOTOOLCHAIN=local','--env=GOPROXY=off',
  '--env=GOSUMDB=off','--env=GOCACHE=/tmp/go-cache','--env=GOPATH=/tmp/go-path',
  '--env=CARGO_HOME=/tmp/cargo','--env=CARGO_TARGET_DIR=/tmp/target',
  imageId,...p.args];
}
export function runDocker(args,{launcher=spawn,containerName,timeoutMs=DOCKER_TIMEOUT_MS}={}){
 return new Promise(resolve=>{
  let child;let output='',errors='',done=false,timedOut=false,tooLarge=false;
  const finish=(result)=>{if(done)return;done=true;clearTimeout(timer);resolve(result)};
  const endBuffer=(base,value)=>{const data=base+String(value);if(Buffer.byteLength(data,'utf8')>45_000)tooLarge=true;return data.slice(-45_000)};
  const timeout=()=>{
   if(done)return;timedOut=true;
   try{child?.kill('SIGKILL')}catch{}
   // Run an independent forced cleanup to ensure Docker does not leave a
   // detached container after the CLI process is terminated.
   try{const cleaner=spawn('docker',['rm','-f',containerName],{env:envForDocker(),windowsHide:true,stdio:'ignore'});cleaner.on('error',()=>{});cleaner.unref?.()}catch{}
   finish({status:null,stdout:filteredOutput(output),stderr:filteredOutput(errors),timedOut:true,tooLarge});
  };
  const timer=setTimeout(timeout,timeoutMs);
  try{
   child=launcher('docker',args,{env:envForDocker(),windowsHide:true,stdio:['ignore','pipe','pipe']});
   child.stdout?.on('data',x=>output=endBuffer(output,x));child.stderr?.on('data',x=>errors=endBuffer(errors,x));
   child.once('error',e=>finish({status:null,stdout:filteredOutput(output),stderr:filteredOutput(e.message),timedOut,tooLarge}));
   child.once('close',code=>finish({status:code,stdout:filteredOutput(output),stderr:filteredOutput(errors),timedOut,tooLarge}));
  }catch(e){finish({status:null,stdout:'',stderr:filteredOutput(e.message),timedOut,tooLarge})}
 });
}
function writeStagedFiles(files){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'tcl-verify-'));
 try{
  // The disposable tree contains only verified candidate SOURCE. No .private,
  // git metadata, credentials, host project directories, or home mounts.
  fs.chmodSync(dir,0o755);
  let total=0;
  for(const [rel,content] of Object.entries(files)){
   if(typeof rel!=='string'||!/^([a-zA-Z0-9_.-]+\/)*[a-zA-Z0-9_.-]+$/.test(rel)||
       rel.split('/').some(x=>x==='.'||x==='..'||x.startsWith('.'))||typeof content!=='string')throw reject('Unapproved source path or source bytes.');
   total+=Buffer.byteLength(content);if(total>150_000||Object.keys(files).length>16)throw reject('Candidate exceeded bounded execution scope.');
   const dest=path.join(dir,...rel.split('/'));fs.mkdirSync(path.dirname(dest),{recursive:true,mode:0o755});fs.writeFileSync(dest,content,{flag:'wx',mode:0o644});
  }
  return dir;
 }catch(e){fs.rmSync(dir,{recursive:true,force:true});throw e}
}
function atomicWrite(file,raw){const tmp=file+'.'+randomBytes(4).toString('hex')+'.tmp';fs.writeFileSync(tmp,raw,{mode:0o600,flag:'wx'});try{fs.renameSync(tmp,file)}catch(e){fs.rmSync(tmp,{force:true});throw e}}
export function openSandboxVerifier(privateDir,{builder,now=()=>Date.now(),inspector=spawnSync,runner=runDocker,onFinish=()=>{}}={}){
 if(!builder||typeof builder.source!=='function')throw Error('Source-bound polyglot builder required.');
 const dir=path.join(privateDir,'sandbox-evidence');if(fs.existsSync(dir)&&fs.lstatSync(dir).isSymbolicLink())throw reject('Symlinked private sandbox evidence folder denied.');fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyPath=path.join(dir,'key.bin'),filePath=path.join(dir,'runs.enc');
 if(!fs.existsSync(keyPath)){if(fs.existsSync(filePath))throw reject('Existing encrypted execution evidence key missing — HOLD.');fs.writeFileSync(keyPath,randomBytes(32),{mode:0o600,flag:'wx'});}
 for(const p of [keyPath,filePath])if(fs.existsSync(p)&&fs.lstatSync(p).isSymbolicLink())throw reject('Symlinked encrypted evidence denied.');
 const key=fs.readFileSync(keyPath);if(key.length!==32)throw reject('Invalid encrypted evidence key — HOLD.');
 let evidence=[];let currentHash=fs.existsSync(filePath)?sha(fs.readFileSync(filePath)):null;
 const check=()=>{if((fs.existsSync(filePath)?sha(fs.readFileSync(filePath)):null)!==currentHash)throw reject('Encrypted evidence changed externally — HOLD.');};
 if(fs.existsSync(filePath))try{
  const raw=fs.readFileSync(filePath);if(raw.length<29||raw.length>2_000_000)throw Error('bad length');
  const dec=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));dec.setAuthTag(raw.subarray(12,28));
  evidence=JSON.parse(Buffer.concat([dec.update(raw.subarray(28)),dec.final()]).toString());
  if(!Array.isArray(evidence)||evidence.length>30)throw Error('bad records');
 }catch{throw reject('Encrypted verification evidence integrity HOLD; no silent reset.');}
 const save=()=>{check();if(evidence.length>25)evidence=evidence.slice(-25);const body=Buffer.from(JSON.stringify(evidence));if(body.length>1_500_000)throw reject('Encrypted verification capacity exceeded.');const iv=randomBytes(12),enc=createCipheriv('aes-256-gcm',key,iv);const data=Buffer.concat([enc.update(body),enc.final()]);const raw=Buffer.concat([iv,enc.getAuthTag(),data]);atomicWrite(filePath,raw);currentHash=sha(raw)};
 // Crash recovery is explicit. A process restart must never turn an unfinished
 // job into a verified success.
 if(evidence.some(x=>x.status==='RUNNING')){evidence=evidence.map(x=>x.status==='RUNNING'?{...x,status:'HOLD',reasonCode:'INTERRUPTED',nextAction:'Prepare a fresh owner-approved verification plan.',finishedAt:new Date(now()).toISOString()}:x);save();}
 const plans=new Map();let busy=false;
 function readiness(stack){return dockerReadiness(stack,{inspector})}
 function prepare(candidateId){
  check();if(busy)throw reject('Another sandbox verification is already running.');
  const src=builder.source(candidateId);if(src.candidate.status!=='REVIEW_READY')throw reject('Only verified, separate review candidates may be tested.');
  if(sha(JSON.stringify(src.files))!==src.candidate.sha256)throw reject('Source digest mismatch; no execution.');
  const scope=readiness(src.candidate.stack);if(scope.status!=='READY')return {status:'HOLD',...scope,candidateId};
  const id=randomBytes(12).toString('hex'),expires=now()+300_000,digest=sha(JSON.stringify({id,expires,candidateId,sourceSha256:src.candidate.sha256,imageId:scope.imageId,stack:src.candidate.stack}));
  const record={id,digest,candidateId,sourceSha256:src.candidate.sha256,imageId:scope.imageId,stack:src.candidate.stack,expires};plans.set(id,record);
  return {status:'READY',id,digest,candidateId,sourceSha256:record.sourceSha256,imageId:record.imageId,image:scope.image,stack:record.stack,profile:scope.profile,scope:scope.scope,expiresAt:new Date(expires).toISOString(),restrictions:['No host execution; Docker container with network disabled and read-only source','No image pulls, dependency installation, original project edits or cloud calls','Final result limited to tests/compilation selected by fixed technology profile']};
 }
 function getJob(id){check();if(!/^[a-f0-9]{24}$/.test(id||''))throw reject('Invalid job ID.',400);const e=evidence.find(x=>x.id===id);if(!e)throw reject('Verification job not found.',404);return structuredClone(e)}
 function list(){check();return evidence.map(x=>({id:x.id,candidateId:x.candidateId,stack:x.stack,status:x.status,reasonCode:x.reasonCode,startedAt:x.startedAt,finishedAt:x.finishedAt,profile:x.profile})).reverse();}
 function start({id,digest,consent,confirmation}){
  if(consent!==true||confirmation!=='RUN OFFLINE SANDBOX TESTS')throw reject('Explicit owner approval for local container execution required.',403);
  check();if(busy)throw reject('Sandbox already running.');const p=plans.get(id);
  if(!p||p.digest!==digest||p.expires<=now())throw reject('Plan missing, changed, expired or already used.');
  const src=builder.source(p.candidateId);if(src.candidate.sha256!==p.sourceSha256||sha(JSON.stringify(src.files))!==p.sourceSha256)throw reject('Candidate source changed. Re-prepare verification.');
  const environment=readiness(p.stack);if(environment.status!=='READY'||environment.imageId!==p.imageId)throw reject('Docker daemon/image changed since approval; re-prepare verification.');
  plans.delete(id);busy=true;
  const job={id:randomBytes(12).toString('hex'),candidateId:p.candidateId,stack:p.stack,sourceSha256:p.sourceSha256,imageId:p.imageId,profile:IMAGE_POLICY[p.stack].profile,scope:IMAGE_POLICY[p.stack].scope,status:'RUNNING',reasonCode:'STARTED',startedAt:new Date(now()).toISOString(),finishedAt:null,command:'FIXED_OFFLINE_CONTAINER_PROFILE',stdout:'',stderr:'',nextAction:'Verification running. No cloud providers contacted.'};
  evidence.push(job);try{save()}catch(e){busy=false;evidence.pop();throw e}
  // Async by design: the HTTP request returns immediately while the UI polls.
  queueMicrotask(async()=>{
   let stage=null;
   try{
    stage=writeStagedFiles(src.files);
    const containerName='tcl-verify-'+job.id;
    const args=buildDockerArguments({stack:p.stack,imageId:p.imageId,sourceDirectory:stage,containerName});
    const result=await runner(args,{containerName,timeoutMs:DOCKER_TIMEOUT_MS});
    const d=diagnose({...result,profile:job.profile});
    job.status=(d.reasonCode==='PASSED'&&!result.tooLarge)?'PASS':'HOLD';
    job.reasonCode=result.tooLarge?'EXCESSIVE_OUTPUT':d.reasonCode;
    job.nextAction=result.tooLarge?'Limit generated test output before retrying.':d.nextAction;
    job.stdout=filteredOutput(result.stdout);job.stderr=filteredOutput(result.stderr);
    // Second binding check prevents external tampering while a job is running.
    if(builder.source(p.candidateId).candidate.sha256!==p.sourceSha256){job.status='HOLD';job.reasonCode='SOURCE_CHANGED';job.nextAction='Review immutable source record before any new test.';}
   }catch(e){job.status='HOLD';job.reasonCode='EXECUTION_EXCEPTION';job.nextAction='Inspect local Docker readiness and the isolated test plan before retrying.';job.stderr=filteredOutput(e.message)}
   finally{
    if(stage)try{fs.rmSync(stage,{recursive:true,force:true,maxRetries:3,retryDelay:150})}catch{job.status='HOLD';job.reasonCode='TEMP_CLEANUP_FAILED';job.nextAction='Inspect temporary verification folder on host.'}
    job.finishedAt=new Date(now()).toISOString();busy=false;
    try{save()}catch(e){job.status='HOLD';job.reasonCode='EVIDENCE_SAVE_FAILED';job.nextAction='Encrypted evidence could not be saved; no passing evidence available.';}
    try{onFinish({id:job.id,candidateId:job.candidateId,status:job.status,reasonCode:job.reasonCode})}catch{}
   }
  });
  return {id:job.id,status:job.status,candidateId:job.candidateId,profile:job.profile};
 }
 return {readiness,prepare,start,list,getJob};
}
