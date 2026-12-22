/** TCL v0.114.0 · Phases 109–114: immutable local full-stack contract review.
 * Read-only, bounded source scanning. A review is NOT runtime/HTTP/browser
 * testing. No source execution, package installation, network, cloud or deployment.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
const sha=data=>createHash('sha256').update(data).digest('hex');
const err=(m,statusCode=409)=>Object.assign(new Error(m),{statusCode});
const ID=/^[a-f0-9]{24}$/, HASH=/^[a-f0-9]{64}$/;
const FILE=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_.-]+$/;
const normalizeRoute=p=>{
 if(typeof p!=='string'||!p.startsWith('/')||p.length>180||/[\x00-\x1f\\]/.test(p))return null;
 const cleaned=p.split('?')[0].replace(/\{[A-Za-z_][\w]*\}/g,':param').replace(/<[^>]{1,50}>/g,':param').replace(/\/+/g,'/').replace(/\/$/,'')||'/';
 return cleaned;
};
const safePath=p=>typeof p==='string'&&p.length<150&&FILE.test(p)&&!p.startsWith('.')&&!p.split('/').some(x=>x.startsWith('.')||/^(?:node_modules|\.git|\.private)$/i.test(x));
const flags=Object.freeze({
 http:'NOT_TESTED',browser:'NOT_TESTED',runtime:'NOT_TESTED',integration:'NOT_TESTED',security:'NOT_CERTIFIED',release:'NOT_CERTIFIED'
});
export function analyzeSourceContracts(files,{maxFiles=90,maxBytes=480_000}={}){
 if(!files||typeof files!=='object'||Array.isArray(files))throw err('Source map missing.',400);
 const names=Object.keys(files);
 if(!names.length||names.length>maxFiles)throw err('Source file count outside bounded static contract-review scope.',400);
 let bytes=0;
 for(const n of names){if(!safePath(n)||typeof files[n]!=='string')throw err('Unsupported or unsafe source path.',400);
  bytes+=Buffer.byteLength(files[n]);if(bytes>maxBytes||Buffer.byteLength(files[n])>95_000)throw err('Source exceeds bounded contract-review size. Split project; no silent truncation.',413);
 }
 const api=[],client=[],findings=[],testFiles=[];
 const add=(code,file,detail,severity='REVIEW')=>{if(findings.length<45)findings.push({code,file,severity,detail})};
 for(const filename of names.sort()){
  const body=files[filename];
  const ext=path.extname(filename).toLowerCase();
  if(/(?:^|\/)(?:test|tests|spec)(?:\/|$)/i.test(filename)||/\.(?:test|spec)\.(?:py|js|ts|tsx|jsx)$/i.test(filename))testFiles.push(filename);
  if(ext==='.py'){
   // A conservative source-literal scan only; no Python import or execution.
   // Router include_router(prefix=...) and dynamically constructed paths cannot be resolved.
   const route=/@\s*(?:[A-Za-z_]\w*\.)?(get|post|put|patch|delete|options|head|api_route)\(\s*(['"])(\/[\w{}\/.-]{0,160})\2/g;
   for(const m of body.matchAll(route)){const p=normalizeRoute(m[3]);if(p&&api.length<85)api.push({file:filename,method:m[1]==='api_route'?'UNKNOWN':m[1].toUpperCase(),path:p,extraction:'DECORATOR_LITERAL_ONLY'});}
   // Do not claim FastAPI runtime readiness merely because a decorator exists.
   if(/\binclude_router\s*\(|\bAPIRouter\s*\(/.test(body))add('PYTHON_ROUTER_PREFIX_UNRESOLVED',filename,'Router prefix and include_router composition require runtime verification.');
  }
  if(['.js','.jsx','.ts','.tsx','.mjs','.html'].includes(ext)){
   for(const m of body.matchAll(/\bfetch\s*\(\s*(['"])(\/[\w{}\/.$?:-]{0,160})\1/g)){
    const p=normalizeRoute(m[2]);if(p&&client.length<110)client.push({file:filename,method:'GET_OR_DYNAMIC',path:p,extraction:'FETCH_LITERAL_ONLY'});
   }
   for(const m of body.matchAll(/\b(?:axios|client|api)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*(['"])(\/[\w{}\/.$?:-]{0,160})\2/g)){
    const p=normalizeRoute(m[3]);if(p&&client.length<110)client.push({file:filename,method:m[1].toUpperCase(),path:p,extraction:'CLIENT_LITERAL_ONLY'});
   }
  }
  // Indicator-only findings: do not label safe absent code as insecure nor
  // expose matching values or snippets, which may include actual credentials.
  if(/\b(?:secret|password|api_key|access_token)\s*[:=]\s*['"][^'"\r\n]{8,}['"]/i.test(body))add('CREDENTIAL_LITERAL_REVIEW',filename,'A possible credential literal was detected. Value intentionally omitted.','HOLD');
  if(/\beval\s*\(|\bexec\s*\(/.test(body)&&['.py','.js','.ts','.tsx','.jsx'].includes(ext))add('DYNAMIC_EXECUTION_REVIEW',filename,'Dynamic execution syntax detected; manual security review required.','HOLD');
 }
 const routeKeys=new Set(api.map(x=>x.path));
 for(const c of client){
  if(!c.path.startsWith('/api/'))continue;
  if(api.length===0){add('BACKEND_API_NOT_OBSERVED',c.file,'Client API call found but no literal Python FastAPI routes were observed in this selected source scope.');break;}
  if(!routeKeys.has(c.path))add('UNRESOLVED_CLIENT_API_ROUTE',c.file,`Client route ${c.path} is not present among statically observed Python routes. Dynamic routers or external API may explain the mismatch.`,'HOLD');
 }
 if(api.length===0)add('PYTHON_ENDPOINTS_NOT_PROVEN','(project)','No literal Python API route decorators were detected. This does not prove absence of backend endpoints.');
 if(client.length===0)add('CLIENT_CALLS_NOT_PROVEN','(project)','No literal fetch/axios API calls were detected. Dynamic URLs and other HTTP clients are outside this scan.');
 if(testFiles.length===0)add('APPLICATION_TESTS_NOT_OBSERVED','(project)','No recognised local test filenames were observed; real test execution remains required.');
 const blocked=findings.filter(f=>f.severity==='HOLD');
 const scope={sourceFiles:names.length,sourceBytes:bytes,pythonRoutes:api.length,clientCalls:client.length,discoveredTests:testFiles.length};
 return {kind:'TCL_STATIC_FULLSTACK_CONTRACT_REVIEW',schema:1,status:blocked.length?'REVIEW_HOLD':'REVIEW_ONLY',scope,pythonApiRoutes:api,frontendCalls:client,discoveredTestFiles:testFiles,findings,checks:{...flags},
  recommendedChecks:['Run the existing independent, owner-approved Docker verification for eligible immutable revisions.',
   'For FastAPI use a separate dependency-pinned local ASGI test image and real HTTP/authorization integration tests; not run here.',
   'Run Playwright browser tests in a separately authorised isolated environment with synthetic data; not run here.',
   'Manually review access control, tenancy, secrets, auditability and data protection before release.'],
  limitations:['Static source-literal extraction only; decorators may be comments, dynamic routers and prefixes are unresolved.',
   'Methods for fetch calls may be dynamic; reported method is GET_OR_DYNAMIC.',
   'No FastAPI import, Python execution, HTTP request, browser launch, model call, container launch or network access.',
   'Results are not a security assessment, clinical validation or release acceptance.']};
}
function secureHistory(privateDir){
 const dir=path.join(privateDir,'phase114-contracts');
 if(fs.existsSync(dir)&&fs.lstatSync(dir).isSymbolicLink())throw err('Symlinked contract history rejected.');
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyFile=path.join(dir,'key.bin'),dataFile=path.join(dir,'records.enc');
 for(const f of [keyFile,dataFile])if(fs.existsSync(f)&&(!fs.lstatSync(f).isFile()||fs.lstatSync(f).isSymbolicLink()))throw err('Unsafe contract-history file.');
 if(!fs.existsSync(keyFile)){
  if(fs.existsSync(dataFile))throw err('Contract history encryption key missing; restore backup. No reset.');
  fs.writeFileSync(keyFile,randomBytes(32),{flag:'wx',mode:0o600});
 }
 const key=fs.readFileSync(keyFile);if(key.length!==32)throw err('Contract-history encryption key invalid.');
 let last=fs.existsSync(dataFile)?sha(fs.readFileSync(dataFile)):null, records=[];
 if(last)try{
  const raw=fs.readFileSync(dataFile);if(raw.length<29||raw.length>350_000)throw Error('Corrupt encrypted record size.');
  const d=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));d.setAuthTag(raw.subarray(12,28));
  records=JSON.parse(Buffer.concat([d.update(raw.subarray(28)),d.final()]).toString('utf8'));
  if(!Array.isArray(records)||records.length>24||records.some(r=>!ID.test(r.id)||!ID.test(r.revisionId)||!HASH.test(r.sourceSha256)||!HASH.test(r.analysisSha256)))throw Error('Corrupt record schema.');
 }catch{throw err('Encrypted contract-review history failed integrity validation. HOLD; no reset.');}
 const check=()=>{if((fs.existsSync(dataFile)?sha(fs.readFileSync(dataFile)):null)!==last)throw err('Contract-review history externally changed. HOLD.');};
 const save=()=>{
  check();const body=Buffer.from(JSON.stringify(records));if(body.length>300_000)throw err('Contract review history capacity exceeded. Export first.');
  const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);
  // GCM authentication tag exists only after final().
  const encrypted=Buffer.concat([c.update(body),c.final()]);
  const sealed=Buffer.concat([iv,c.getAuthTag(),encrypted]);const tmp=dataFile+'.'+randomBytes(4).toString('hex')+'.tmp';
  fs.writeFileSync(tmp,sealed,{flag:'wx',mode:0o600});try{fs.renameSync(tmp,dataFile)}catch(e){fs.rmSync(tmp,{force:true});throw e}last=sha(sealed);
 };
 const get=id=>{check();if(!ID.test(id||''))throw err('Invalid contract review ID.',400);const r=records.find(x=>x.id===id);if(!r)throw err('Contract review not found.',404);return r;};
 return {records,save,check,get};
}
export function openContractReview(privateDir,{studio,cycles=null,audit=()=>{},clock=Date.now}={}){
 if(!studio||typeof studio.get!=='function'||typeof studio.source!=='function')throw err('Verified immutable revision source dependency unavailable.');
 const store=secureHistory(privateDir),plans=new Map(),now=()=>new Date(clock()).toISOString();
 const verifySource=revisionId=>{
  if(!ID.test(revisionId||''))throw err('Select an approved immutable source revision.',400);
  const r=studio.get(revisionId),s=studio.source(revisionId);
  if(!HASH.test(s.sha256)||r.sourceSha256!==s.sha256)throw err('Revision source integrity mismatch. HOLD.');
  return {revision:r,source:s};
 };
 const publicReport=r=>({id:r.id,revisionId:r.revisionId,sourceSha256:r.sourceSha256,createdAt:r.createdAt,status:r.analysis.status,analysisSha256:r.analysisSha256,cycleId:r.cycleId||null,
  analysis:structuredClone(r.analysis)});
 function prepare({revisionId,cycleId=null}={}){
  store.check();const {source}=verifySource(revisionId);
  if(cycleId!==null){if(!cycles||!ID.test(cycleId))throw err('Invalid associated verification cycle.',400);const cy=cycles.get(cycleId);
   if(cy.revisionId!==revisionId||cy.sourceSha256!==source.sha256)throw err('Cycle and source revision are not bound. HOLD.');}
  const analysis=analyzeSourceContracts(source.files);
  const id=randomBytes(12).toString('hex'),expires=clock()+300_000,analysisSha256=sha(JSON.stringify(analysis));
  const digest=sha(JSON.stringify({id,revisionId,sourceSha256:source.sha256,analysisSha256,cycleId,expires}));
  plans.set(id,{id,revisionId,sourceSha256:source.sha256,analysisSha256,analysis,cycleId,expires,digest});
  return {id,revisionId,sourceSha256:source.sha256,analysisSha256,digest,expiresAt:new Date(expires).toISOString(),analysis,status:'AWAITING_REVIEW_APPROVAL',notice:'No application code executed; owner approval required to save an encrypted local report.'};
 }
 function approve({id,digest,consent,confirmation}={}){
  if(consent!==true||confirmation!=='SAVE LOCAL CONTRACT REVIEW')throw err('Owner consent required to store a local contract report.',403);
  store.check();const p=plans.get(id);if(!p||p.digest!==digest||clock()>p.expires)throw err('Prepared contract report expired, changed or already used.');
  const {source}=verifySource(p.revisionId);if(source.sha256!==p.sourceSha256)throw err('Immutable review source changed. HOLD.');
  if(store.records.length>=24)throw err('Encrypted contract-review capacity reached; export reports before proceeding.');
  if(sha(JSON.stringify(p.analysis))!==p.analysisSha256)throw err('Contract analysis modified. HOLD.');
  plans.delete(id);const record={id:p.id,revisionId:p.revisionId,sourceSha256:p.sourceSha256,cycleId:p.cycleId,createdAt:now(),analysisSha256:p.analysisSha256,analysis:p.analysis};
  store.records.unshift(record);try{store.save()}catch(e){store.records.shift();throw e}
  audit('contract.review_saved',{id:record.id,revisionId:record.revisionId,sourceSha256:record.sourceSha256,status:record.analysis.status});
  return publicReport(record);
 }
 const read=id=>{const r=store.get(id);const {source}=verifySource(r.revisionId);
  if(source.sha256!==r.sourceSha256||sha(JSON.stringify(r.analysis))!==r.analysisSha256)throw err('Contract report source/analysis integrity HOLD.');return publicReport(r)};
 const list=()=>{store.check();return store.records.map(r=>({id:r.id,revisionId:r.revisionId,sourceSha256:r.sourceSha256,createdAt:r.createdAt,status:r.analysis.status,analysisSha256:r.analysisSha256,cycleId:r.cycleId||null}));};
 const evidence=id=>{const report=read(id),payload=JSON.stringify({kind:'TCL_LOCAL_CONTRACT_REVIEW_EVIDENCE',schema:1,version:'0.114.0',generatedAt:now(),report},null,2)+'\n';return {buffer:Buffer.from(payload),sha256:sha(payload),filename:`TCL-Contract-Review-${id}.json`};};
 return {prepare,approve,read,list,evidence};
}
