/** TCL v0.120.0 — Phases 115–120: real, opt-in, source-bound Docker acceptance.
 * 115: immutable runtime preflight; 116: Node loopback HTTP; 117: FastAPI ASGI;
 * 118: optional Playwright static smoke; 119: encrypted, immutable test receipts;
 * 120: one-screen mission integration. Neither certification nor unattended repair.
 * No project code executes on the host. No images are downloaded, no external
 * network is enabled, and no provider credentials are passed to containers.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {createCipheriv,createDecipheriv,createHash,randomBytes} from 'node:crypto';

const sha=x=>createHash('sha256').update(x).digest('hex');
const deny=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const ID=/^[a-f0-9]{24}$/;
const SHA=/^[a-f0-9]{64}$/;
const PATH=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_.-]+$/;
const PROFILES=Object.freeze({
 'node-http':{image:'node:22-alpine',entry:'node-http.mjs',cmd:['node','/tcl-harness/node-http.mjs'],scope:'Real localhost /health HTTP request to a separately executed Node API inside an offline container.'},
 'python-fastapi':{image:'tcl-fastapi-qa:local',entry:'fastapi-http.py',cmd:['python','-B','/tcl-harness/fastapi-http.py'],scope:'Real FastAPI ASGI TestClient GET /health within an offline container; database CRUD and authentication NOT_TESTED.'},
 'playwright-static':{image:'tcl-playwright-qa:local',entry:'browser-static.mjs',cmd:['node','/tcl-harness/browser-static.mjs'],scope:'Chromium loads a static index.html file in an offline container; backend and authenticated browser flows NOT_TESTED.'},
});
export const RUNTIME_PROFILES=PROFILES;
const HARNESS=Object.freeze({
 'node-http.mjs':`import {spawn} from 'node:child_process';
const child=spawn(process.execPath,['/workspace/server.mjs'],{env:{PATH:process.env.PATH||'',PORT:'18788',HOME:'/tmp'},cwd:'/workspace',stdio:'ignore'});
let done=false;const end=(code)=>{if(done)return;done=true;try{child.kill('SIGKILL')}catch{}process.exitCode=code};
const timer=setTimeout(()=>end(3),9000);
for(let i=0;i<50&&!done;i++){if(child.exitCode!==null){break;}
 try{const abort=AbortSignal.timeout(700),res=await fetch('http://127.0.0.1:18788/health',{signal:abort});
  if(res.status!==200){end(4);break;}
  const body=await res.json();if(!body||body.status!=='ok'){end(5);break;}
  console.log('TCL_RUNTIME_PASS:node-http');end(0);break;
 }catch{}await new Promise(r=>setTimeout(r,120));}
clearTimeout(timer);if(!done)end(6);
`,
 'fastapi-http.py':`import sys
sys.path.insert(0, '/workspace')
from fastapi.testclient import TestClient
from app.main import app
with TestClient(app) as client:
    response=client.get('/health',timeout=6)
    assert response.status_code==200, 'GET /health must return HTTP 200'
    assert response.json().get('status')=='ok', '/health must return status ok'
print('TCL_RUNTIME_PASS:python-fastapi')
`,
 'browser-static.mjs':`import {chromium} from '/opt/tcl-qa/node_modules/playwright/index.mjs';
const browser=await chromium.launch({headless:true,args:['--no-sandbox','--disable-gpu']});
try{const page=await browser.newPage({viewport:{width:1280,height:800}});
 const response=await page.goto('file:///workspace/index.html',{waitUntil:'load',timeout:9000});
 const state=await page.evaluate(()=>({title:document.title,body:document.body?.innerText?.trim().length||0}));
 if(!state||state.body<10)throw Error('Static page has no meaningful visible body');
 console.log('TCL_RUNTIME_PASS:playwright-static');
}finally{await browser.close();}
`
});
const cleanReason=s=>String(s||'').slice(-400).replace(/\bsk-[A-Za-z0-9_-]{12,}\b/g,'[REDACTED]')
 .replace(/(?:password|authorization|token|api[_-]?key)\s*[:=]\s*[^\s,;]+/gi,'credential=[REDACTED]').replace(/[\r\n\0]/g,' ');
function checkFiles(files){
 if(!files||typeof files!=='object'||Array.isArray(files))throw deny('Immutable source map required.',400);
 const entries=Object.entries(files);if(!entries.length||entries.length>90)throw deny('Source count outside bounded runtime test scope.',400);
 let bytes=0;
 for(const [name,value]of entries){
  if(!PATH.test(name)||name.startsWith('.')||name.split('/').some(x=>x.startsWith('.')||x==='node_modules'||x==='__pycache__')||
   typeof value!=='string'||Buffer.byteLength(value)>85_000||/\x00/.test(value))throw deny('Unsafe runtime source file.',400);
  bytes+=Buffer.byteLength(value);if(bytes>480_000)throw deny('Runtime test source too large.',413);
 }
 return {bytes,count:entries.length};
}
function fileGate(files,profile){
 const {bytes,count}=checkFiles(files);
 if(!Object.hasOwn(PROFILES,profile))throw deny('Unknown fixed local-runtime test profile.',400);
 if(profile==='node-http'&&!Object.hasOwn(files,'server.mjs'))throw deny('Node HTTP test requires server.mjs.',409);
 if(profile==='python-fastapi'&&!(Object.hasOwn(files,'app/main.py')&&Object.hasOwn(files,'app/__init__.py')))throw deny('FastAPI test requires app/main.py and app/__init__.py.',409);
 if(profile==='playwright-static'&&!(Object.hasOwn(files,'index.html')&&/<html\b/i.test(files['index.html'])))throw deny('Browser smoke test requires a static index.html.',409);
 return {bytes,count};
}
function dockerEnv(){const out={};for(const k of ['PATH','Path','SystemRoot','WINDIR','COMSPEC','HOME','USERPROFILE','APPDATA','LOCALAPPDATA','DOCKER_HOST','DOCKER_CONTEXT','DOCKER_CONFIG','DOCKER_CERT_PATH','DOCKER_TLS_VERIFY'])if(process.env[k])out[k]=process.env[k];return out;}
function inspect(args,{inspector=spawnSync}={}){
 const p=inspector('docker',args,{encoding:'utf8',timeout:7000,maxBuffer:8000,windowsHide:true,env:dockerEnv()});
 return {ok:!p.error&&p.status===0,value:String(p.stdout||'').trim()};
}
export function runtimeReadiness(profile,{inspector=spawnSync}={}){
 if(!Object.hasOwn(PROFILES,profile))throw deny('Unknown fixed runtime profile.',400);
 const p=PROFILES[profile],hold=(reasonCode,notice)=>({status:'HOLD',reasonCode,notice,image:p.image,scope:p.scope});
 const ctx=inspect(['context','inspect','--format','{{.Endpoints.docker.Host}}'],{inspector});
 if(!ctx.ok)return hold('DOCKER_CONTEXT_UNAVAILABLE','Start Docker Desktop with a LOCAL Linux-container context.');
 if(!/^(npipe:\/\/|unix:\/\/)/.test(ctx.value)||process.env.DOCKER_HOST&&!/^(npipe:\/\/|unix:\/\/)/.test(process.env.DOCKER_HOST))return hold('REMOTE_DOCKER_DENIED','Remote Docker engines are forbidden.');
 if(!inspect(['info','--format','{{.ServerVersion}}'],{inspector}).ok)return hold('DOCKER_ENGINE_OFFLINE','Local Docker daemon is unavailable.');
 const img=inspect(['image','inspect','--format','{{.Id}}',p.image],{inspector});
 if(!img.ok)return hold('IMAGE_MISSING',`Local image ${p.image} must be provided explicitly; no image download will be attempted.`);
 if(!/^sha256:[a-f0-9]{64}$/.test(img.value))return hold('IMAGE_ID_INVALID','Docker image could not be pinned to a SHA-256 ID.');
 return {status:'READY',reasonCode:'LOCAL_IMAGE_PINNED',image:p.image,imageId:img.value,scope:p.scope,notice:'Ready for one separately approved isolated execution; no tests have run.'};
}
export function makeDockerArgs({profile,imageId,sourceDir,harnessDir,containerName}){
 if(!Object.hasOwn(PROFILES,profile)||!/^sha256:[a-f0-9]{64}$/.test(imageId)||!/^tcl-accept-[a-f0-9]{24}$/.test(containerName))throw deny('Invalid pinned runtime test command.');
 for(const dir of [sourceDir,harnessDir])if(!path.isAbsolute(dir)||/[\r\n\x00,]/.test(dir))throw deny('Unsafe Docker bind mount source path.');
 const p=PROFILES[profile];return ['run','--rm','--pull=never','--name',containerName,'--network=none','--read-only',
  '--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=96','--memory=512m','--memory-swap=512m','--cpus=1',
  '--user=65534:65534','--workdir=/workspace','--tmpfs=/tmp:rw,nosuid,nodev,size=96m',
  '--mount',`type=bind,source=${sourceDir},target=/workspace,readonly`,
  '--mount',`type=bind,source=${harnessDir},target=/tcl-harness,readonly`,
  '--env=HOME=/tmp','--env=PYTHONDONTWRITEBYTECODE=1','--env=PYTHONNOUSERSITE=1',imageId,...p.cmd];
}
function safeTree(files){const root=fs.mkdtempSync(path.join(os.tmpdir(),'tcl120-run-'));
 try{const sourceDir=path.join(root,'source'),harnessDir=path.join(root,'harness');fs.chmodSync(root,0o755);fs.mkdirSync(sourceDir,{mode:0o755});fs.mkdirSync(harnessDir,{mode:0o755});
  for(const [name,value]of Object.entries(files)){const dest=path.join(sourceDir,...name.split('/'));fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,value,{flag:'wx',mode:0o444});}
  for(const [name,text]of Object.entries(HARNESS))fs.writeFileSync(path.join(harnessDir,name),text,{flag:'wx',mode:0o444});
  // On Windows, Docker Desktop's userns mount mapping may require its default
  // file sharing permissions; no ACL is broadened on the original project.
  return {root,sourceDir,harnessDir};
 }catch(e){fs.rmSync(root,{recursive:true,force:true});throw e}
}
export async function runRuntimeTest({files,profile,imageId},{launcher=spawn,timeoutMs=65_000}={}){
 fileGate(files,profile);
 const dir=safeTree(files),name='tcl-accept-'+randomBytes(12).toString('hex');
 const args=makeDockerArgs({profile,imageId,sourceDir:dir.sourceDir,harnessDir:dir.harnessDir,containerName:name});
 try{
  const execution=await new Promise(resolve=>{
   let child=null,stdout='',stderr='',finished=false,overrun=false,timer;
   const done=(code,error='')=>{if(finished)return;finished=true;clearTimeout(timer);resolve({code,stdout,stderr,error,overrun});};
   timer=setTimeout(()=>{overrun=true;try{child?.kill('SIGKILL')}catch{}
    try{const cleaner=spawn('docker',['rm','-f',name],{env:dockerEnv(),windowsHide:true,stdio:'ignore'});cleaner.on('error',()=>{});cleaner.unref?.()}catch{}
    done(null,'TIMEOUT');},timeoutMs);
   try{child=launcher('docker',args,{env:dockerEnv(),windowsHide:true,stdio:['ignore','pipe','pipe']});
    child.stdout?.on('data',b=>{stdout=(stdout+String(b)).slice(-9000)});
    child.stderr?.on('data',b=>{stderr=(stderr+String(b)).slice(-9000)});
    child.once('error',e=>done(null,e.message));child.once('close',code=>done(code));
   }catch(e){done(null,e.message)}
  });
  const marker='TCL_RUNTIME_PASS:'+profile;
  const clean=(s)=>cleanReason(s).slice(-360);
  const passed=execution.code===0&&!execution.overrun&&execution.stdout.split(/\r?\n/).some(line=>line.trim()===marker);
  return {status:passed?'PASS':'HOLD',reasonCode:passed?'ISOLATED_RUNTIME_ACCEPTED':execution.overrun?'TEST_TIMEOUT':execution.code===0?'PROOF_MARKER_MISSING':'RUNTIME_TEST_FAILED',
   profile,imageId,exitCode:execution.code,stdoutTail:clean(execution.stdout),stderrTail:clean(execution.stderr||execution.error),
   scope:PROFILES[profile].scope,checks:{runtime:profile==='node-http'||profile==='python-fastapi'?(passed?'PASS':'HOLD'):'NOT_TESTED',
   http:profile==='node-http'||profile==='python-fastapi'?(passed?'PASS':'HOLD'):'NOT_TESTED',
   browser:profile==='playwright-static'?(passed?'PASS':'HOLD'):'NOT_TESTED',security:'NOT_CERTIFIED',release:'NOT_CERTIFIED'}};
 }finally{fs.rmSync(dir.root,{recursive:true,force:true,maxRetries:4,retryDelay:100})}
}
function encryptedHistory(privateDir){
 const dir=path.join(privateDir,'phase120-runtime');if(fs.existsSync(dir)&&fs.lstatSync(dir).isSymbolicLink())throw deny('Unsafe runtime history folder.');fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyFile=path.join(dir,'key.bin'),encFile=path.join(dir,'history.enc');
 for(const f of [keyFile,encFile])if(fs.existsSync(f)&&(fs.lstatSync(f).isSymbolicLink()||!fs.lstatSync(f).isFile()))throw deny('Unsafe runtime history file.');
 if(!fs.existsSync(keyFile)){if(fs.existsSync(encFile))throw deny('Missing runtime history key. Restore from backup; no automatic reset.');fs.writeFileSync(keyFile,randomBytes(32),{flag:'wx',mode:0o600});}
 const key=fs.readFileSync(keyFile);if(key.length!==32)throw deny('Invalid runtime history key.');
 let oldHash=fs.existsSync(encFile)?sha(fs.readFileSync(encFile)):null,records=[];
 if(oldHash)try{const b=fs.readFileSync(encFile);if(b.length<29||b.length>360_000)throw Error('Encrypted runtime history length invalid.');
   const dec=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));dec.setAuthTag(b.subarray(12,28));records=JSON.parse(Buffer.concat([dec.update(b.subarray(28)),dec.final()]).toString('utf8'));
   if(!Array.isArray(records)||records.length>32||records.some(r=>!ID.test(r.id)||!ID.test(r.revisionId)||!SHA.test(r.sourceSha256)))throw Error('Invalid runtime history schema.');
  }catch{throw deny('Encrypted runtime history corrupted or modified. HOLD; no reset.');}
 const check=()=>{if((fs.existsSync(encFile)?sha(fs.readFileSync(encFile)):null)!==oldHash)throw deny('Runtime history modified outside this process. HOLD.');};
 const save=()=>{check();const body=Buffer.from(JSON.stringify(records));if(body.length>350_000)throw deny('Runtime history capacity exceeded. Export and preserve a backup.');
  const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv),encoded=Buffer.concat([c.update(body),c.final()]);const raw=Buffer.concat([iv,c.getAuthTag(),encoded]);
  const tmp=encFile+'.'+randomBytes(5).toString('hex')+'.tmp';fs.writeFileSync(tmp,raw,{mode:0o600,flag:'wx'});try{fs.renameSync(tmp,encFile)}catch(e){fs.rmSync(tmp,{force:true});throw e}oldHash=sha(raw);
 };
 return {records,save,check};
}
export function openRuntimeAcceptance(privateDir,{studio,clock=Date.now,readiness=runtimeReadiness,run=runRuntimeTest,audit=()=>{}}={}){
 if(!studio||typeof studio.get!=='function'||typeof studio.source!=='function')throw deny('Immutable review studio is required.');
 const store=encryptedHistory(privateDir),plans=new Map(),active=new Set();
 const verify=revisionId=>{if(!ID.test(revisionId||''))throw deny('Valid immutable revision ID required.',400);
  const rev=studio.get(revisionId),src=studio.source(revisionId);
  if(!SHA.test(src.sha256)||src.sha256!==rev.sourceSha256)throw deny('Revision source integrity mismatch. HOLD.');
  return {rev,src};
 };
 const pub=r=>structuredClone(r);
 const get=id=>{store.check();if(!ID.test(id||''))throw deny('Invalid runtime record ID.',400);const r=store.records.find(x=>x.id===id);if(!r)throw deny('Runtime record not found.',404);
  const {src}=verify(r.revisionId);if(src.sha256!==r.sourceSha256)throw deny('Runtime evidence points to changed source. HOLD.');return pub(r);
 };
 function prepare({revisionId,profile}={}){
  store.check();if(!Object.hasOwn(PROFILES,profile))throw deny('Select a supported runtime test profile.',400);
  const {rev,src}=verify(revisionId),bounds=fileGate(src.files,profile),state=readiness(profile);
  const id=randomBytes(12).toString('hex'),expires=clock()+300_000;
  const digest=sha(JSON.stringify({id,revisionId,sourceSha256:src.sha256,profile,imageId:state.imageId||null,expires}));
  if(state.status==='READY')plans.set(id,{id,digest,expires,revisionId,sourceSha256:src.sha256,profile,imageId:state.imageId});
  return {id,digest,revisionId,sourceSha256:src.sha256,profile,expiresAt:new Date(expires).toISOString(),
   status:state.status,readiness:state,bounds,scope:PROFILES[profile].scope,
   notice:'One separately approved test in a local, offline Docker container; no automatic dependency install, cloud request or deployment.'};
 }
 function start({id,digest,consent,confirmation}={}){
  if(consent!==true||confirmation!=='RUN ONE LOCAL RUNTIME ACCEPTANCE')throw deny('Explicit owner consent required for one runtime test.',403);
  store.check();const p=plans.get(id);if(!p||p.digest!==digest||clock()>p.expires)throw deny('Runtime plan expired, modified or already consumed.');
  const {src}=verify(p.revisionId);if(src.sha256!==p.sourceSha256)throw deny('Source changed since preflight. HOLD.');
  if(active.size)throw deny('Another local runtime test is running. HOLD.');
  if(store.records.length>=32)throw deny('Runtime evidence capacity reached. Export and archive before continuing.');
  // Re-check Docker image pin immediately before the operation; avoid mutable
  // image tags or a different local daemon between approval and execution.
  const ready=readiness(p.profile);if(ready.status!=='READY'||ready.imageId!==p.imageId)throw deny('Docker readiness or image digest changed. HOLD.');
  plans.delete(id);const record={id,revisionId:p.revisionId,sourceSha256:p.sourceSha256,profile:p.profile,imageId:p.imageId,
   createdAt:new Date(clock()).toISOString(),status:'RUNNING',result:null};
  store.records.unshift(record);try{store.save()}catch(e){store.records.shift();throw e}
  active.add(id);audit('runtime.acceptance_started',{id,revisionId:p.revisionId,profile:p.profile,sourceSha256:p.sourceSha256});
  Promise.resolve().then(()=>run({files:src.files,profile:p.profile,imageId:p.imageId})).then(result=>{
   record.result=result;record.status=result.status==='PASS'?'PASS':'HOLD';
  }).catch(e=>{record.result={status:'HOLD',reasonCode:'EXECUTION_ERROR',notice:cleanReason(e.message)};record.status='HOLD';})
   .finally(()=>{record.finishedAt=new Date(clock()).toISOString();try{store.save();audit('runtime.acceptance_finished',{id,status:record.status,reasonCode:record.result?.reasonCode})}catch(e){console.error('Runtime acceptance evidence save HOLD:',e.message)}active.delete(id)});
  return pub(record);
 }
 // Interrupted runs from an earlier process cannot be declared PASS.
 for(const r of store.records)if(r.status==='RUNNING'){r.status='INTERRUPTED';r.result={status:'HOLD',reasonCode:'INTERRUPTED_AFTER_RESTART'};r.finishedAt=new Date(clock()).toISOString();store.save();}
 function list(){store.check();return store.records.map(r=>({id:r.id,revisionId:r.revisionId,sourceSha256:r.sourceSha256,profile:r.profile,status:r.status,reasonCode:r.result?.reasonCode||null,createdAt:r.createdAt}));}
 function evidence(id){const result=get(id);const data=JSON.stringify({kind:'TCL_LOCAL_RUNTIME_ACCEPTANCE',schema:1,version:'0.120.0',evidence:result,limits:{production:'NOT_CERTIFIED',security:'NOT_CERTIFIED',liveEndToEnd:'NOT_TESTED'}},null,2)+'\n';return {buffer:Buffer.from(data),sha256:sha(data),filename:`TCL-Runtime-Acceptance-${id}.json`};}
 function repairBrief(id){const r=get(id);if(r.status!=='HOLD')throw deny('Only genuine runtime HOLD results can generate a repair brief.');return {status:'REVIEW_ONLY',revisionId:r.revisionId,sourceSha256:r.sourceSha256,profile:r.profile,diagnosis:r.result?.reasonCode,
  instruction:`Use the local AI Repair Assistant to investigate the ${r.profile} verification HOLD for immutable revision ${r.revisionId}. Reason code ${r.result?.reasonCode}. Propose a minimal separate source revision; preserve all existing tests, API contracts, security boundaries and credentials. Re-run owner-approved isolated tests on the new revision. Do not deploy.`};}
 return {prepare,start,get,list,evidence,repairBrief};
}
