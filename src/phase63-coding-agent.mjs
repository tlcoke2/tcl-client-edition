/** TCL v0.63 — local-first coding agent. It interprets natural English through a
 * registered Ollama model and stores independently versioned source candidates.
 * Generated code is DATA, never executed as part of this workflow. */
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {zipWebsite} from './phase26-web-platform.mjs';
const hash=value=>createHash('sha256').update(value).digest('hex');
const clock=()=>new Date().toISOString();
const idOK=id=>/^[a-f0-9]{24}$/.test(id||'');
function invalid(message,code='INVALID_INPUT'){const e=new Error(message);e.code=code;return e;}
const text=(v,max)=>{if(typeof v!=='string')throw invalid('Expected plain English instructions.');const s=v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,' ').trim();if(s.length>max)throw invalid('Instructions exceed the bounded local coding budget.');return s;};
const ALLOWED=/\.(?:html|css|js|mjs|cjs|json|md|ts|tsx|jsx|py|sql|txt|svg)$/i;
export function validateFilePath(name){
 if(typeof name!=='string'||name.length>115||name.includes('\\')||name.includes(':')||name.startsWith('/')||name.includes('//')||!ALLOWED.test(name)||!/^[a-zA-Z0-9_.@+/-]+$/.test(name))throw invalid('Unsafe source filename '+String(name).slice(0,110));
 const parts=name.split('/');if(parts.some(p=>!p||p==='.'||p==='..'||p.startsWith('.')||p.endsWith('.')||p.length>64))throw invalid('Protected/hidden or traversing source path.');
 if(parts.some(p=>/^(?:node_modules|\.git|\.private|dist|build|coverage|config|secrets?|\.env|\.npmrc|\.ssh|certs?)$/i.test(p)))throw invalid('Protected source location.');
 if(/(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|settings\.json|credentials\.json|dockerfile|readme\.txt)$/i.test(name))throw invalid('Managed manifest/credential path is not accepted.');
 return name;
}
export function validateCandidate(raw){
 if(!raw||typeof raw!=='object'||Array.isArray(raw)||!Array.isArray(raw.files)||raw.files.length<1||raw.files.length>16)throw invalid('The local model must return 1–16 source files.');
 const out={},seen=new Set();let total=0;
 for(const file of raw.files){
  if(!file||typeof file!=='object'||Array.isArray(file))throw invalid('Invalid source file object.');
  const name=validateFilePath(file.path);const key=name.toLowerCase();if(seen.has(key))throw invalid('Duplicate source file path.');seen.add(key);
  if(typeof file.content!=='string'||file.content.length>42_000||file.content.includes('\u0000'))throw invalid('Invalid or oversized source content.');
  total+=Buffer.byteLength(file.content);if(total>145_000)throw invalid('Source exceeds 145 KB verified-candidate budget.');
  out[name]=file.content;
 }
 // This is a structural gate, NOT a security scanner; the source must never be
 // executed here, including HTML scripts, postinstall hooks or imported code.
 const checks=[];
 for(const [name,value] of Object.entries(out)){
  if(/\.(?:m?js|cjs)$/i.test(name)){
   const args=['--check','--input-type='+(name.endsWith('.cjs')?'commonjs':'module')];
   const r=spawnSync(process.execPath,args,{input:value,encoding:'utf8',timeout:5000,maxBuffer:100_000,windowsHide:true,env:{NODE_OPTIONS:''}});
   if(r.error||r.status!==0)throw invalid('JavaScript syntax HOLD ('+name+'): '+String(r.stderr||r.error||'').slice(0,350),'HOLD');
   checks.push({file:name,stage:'NODE_SYNTAX_ONLY',status:'PASS'});
  }else if(name.endsWith('.py')){
   // First-class Python generation: AST parsing and compile(), never exec()/import.
   const parser='import ast,sys; s=sys.stdin.read(); ast.parse(s,filename="candidate.py"); compile(s,"candidate.py","exec"); print("OK")';
   let r=spawnSync('python',['-I','-S','-B','-c',parser],{input:value,encoding:'utf8',timeout:5000,maxBuffer:100_000,windowsHide:true,env:{...process.env,PYTHONNOUSERSITE:'1',PYTHONDONTWRITEBYTECODE:'1'}});
   if(r.error?.code==='ENOENT')r=spawnSync('py',['-3','-I','-S','-B','-c',parser],{input:value,encoding:'utf8',timeout:5000,maxBuffer:100_000,windowsHide:true,env:{...process.env,PYTHONNOUSERSITE:'1',PYTHONDONTWRITEBYTECODE:'1'}});
   if(r.error?.code==='ENOENT')checks.push({file:name,stage:'PYTHON_SYNTAX',status:'NOT_TESTED',reason:'Python 3 unavailable; code never executed.'});
   else if(r.error||r.status!==0)throw invalid('Python syntax HOLD ('+name+'): '+String(r.stderr||r.error||'').slice(0,350),'HOLD');
   else checks.push({file:name,stage:'PYTHON_COMPILE_ONLY',status:'PASS'});
  }else checks.push({file:name,stage:'SOURCE_CONTRACT_ONLY',status:'NOT_EXECUTED'});
 }
 return {files:out,checks,digests:Object.fromEntries(Object.entries(out).map(([k,v])=>[k,hash(v)])),size:total,scope:'STRUCTURE_AND_JS_SYNTAX_ONLY',requiresIndependentCompilation:true};
}
export function validateRequest(input){
 if(!input||typeof input!=='object'||Array.isArray(input))throw invalid('Invalid coding request.');
 const title=text(input.title,80),instruction=text(input.instruction,3500),model=text(input.model,120);
 if(title.length<3||instruction.length<20||!(/^[A-Za-z0-9_.:/-]{2,120}$/).test(model)||/:cloud$/i.test(model))throw invalid('Provide a title, clear instructions and a registered local-only model.');
 if(input.projectId!==undefined&&!idOK(input.projectId))throw invalid('Invalid existing coding project.');
 return {title,instruction,model,projectId:input.projectId||null};
}
function parseModelResponse(content){
 if(typeof content!=='string'||content.length>175_000)throw invalid('Local model output too large or invalid.','HOLD');
 let response;try{response=JSON.parse(content)}catch{throw invalid('Local model did not return valid source JSON. No files were written. Simplify the task.','HOLD')}
 return validateCandidate(response);
}
export async function generateLocalCode(spec,{fetchFn=fetch,modelsFn,signal=AbortSignal.timeout(240_000)}={}){
 if(typeof modelsFn!=='function'||!(await modelsFn()).includes(spec.model))throw invalid('Installed local model is unavailable; no cloud fallback.','HOLD');
 const system='You are a local coding assistant. Produce complete, original, review-only source code files based on user instructions. Output ONLY compact JSON {"files":[{"path":"index.html","content":"..."}]}. No markdown fences. Include the actual code in each content string. Maximum 16 files, no external network dependencies, secrets, harmful actions, package installers or deployment commands. This environment does not execute code. For a static website, produce self-contained index.html and styles.css with working navigation via safe relative links, but do not rely on remote images, fonts, scripts or CDNs. For backend/app requests including Python/FastAPI, Go or Rust, return source files and a README.md explaining prerequisites and untested steps. Python source syntax may be verified but never executed. Never claim tests ran.';
 const msg=spec.context?`Project refinement: ${spec.instruction}\nExisting verified source JSON (review-only, up to budget):\n${JSON.stringify(spec.context)}`:`New project: ${spec.title}\nInstructions: ${spec.instruction}`;
 let response;
 try{response=await fetchFn('http://127.0.0.1:11434/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({model:spec.model,stream:false,format:'json',messages:[{role:'system',content:system},{role:'user',content:msg}],options:{temperature:0.15,num_predict:5500,num_ctx:8192}}),signal});}
 catch(e){throw invalid('Local Ollama connection failed or timed out. No source changed: '+(signal.aborted?'deadline exceeded':'connection unavailable'),'HOLD')}
 if(!response.ok)throw invalid('Local Ollama returned HTTP '+response.status+'. No source changed.','HOLD');
 let data;try{data=await response.json()}catch{throw invalid('Local Ollama returned invalid HTTP JSON.','HOLD')}
 if(data.done_reason==='length')throw invalid('Model output was truncated. Narrow the request or select a larger coding model.','HOLD');
 return parseModelResponse(data?.message?.content);
}
function saveAtomic(file,buffer){const tmp=file+'.'+randomBytes(4).toString('hex')+'.tmp';fs.writeFileSync(tmp,buffer,{mode:0o600,flag:'wx'});try{fs.renameSync(tmp,file)}catch(e){fs.rmSync(tmp,{force:true});throw e}}
export function openCodingAgent(privateRoot){
 const root=path.join(privateRoot,'coding-agent');if(fs.existsSync(root)&&fs.lstatSync(root).isSymbolicLink())throw invalid('Symlinked coding-agent directory denied.','HOLD');fs.mkdirSync(root,{recursive:true,mode:0o700});
 const keyPath=path.join(root,'key.bin'),dataPath=path.join(root,'projects.enc');
 if(!fs.existsSync(keyPath)){if(fs.existsSync(dataPath))throw invalid('Coding agent encryption key missing: data HOLD.','HOLD');fs.writeFileSync(keyPath,randomBytes(32),{mode:0o600,flag:'wx'});}
 if(fs.lstatSync(keyPath).isSymbolicLink()||(fs.existsSync(dataPath)&&fs.lstatSync(dataPath).isSymbolicLink()))throw invalid('Symlinked agent store denied.','HOLD');
 const key=fs.readFileSync(keyPath);if(key.length!==32)throw invalid('Invalid coding-agent key length.','HOLD');
 let cipherHash=fs.existsSync(dataPath)?hash(fs.readFileSync(dataPath)):null;
 const check=()=>{const exists=fs.existsSync(dataPath);if((exists?hash(fs.readFileSync(dataPath)):null)!==cipherHash)throw invalid('Coding agent encrypted data changed externally: integrity HOLD.','HOLD');};
 const load=()=>{check();if(!fs.existsSync(dataPath))return[];const raw=fs.readFileSync(dataPath);if(raw.length<29||raw.length>4_000_000)throw invalid('Encrypted coding database malformed.','HOLD');try{const d=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));d.setAuthTag(raw.subarray(12,28));const parsed=JSON.parse(Buffer.concat([d.update(raw.subarray(28)),d.final()]).toString('utf8'));if(!Array.isArray(parsed)||parsed.length>20)throw Error();return parsed;}catch{throw invalid('Coding-agent decryption/integrity HOLD. No data reset.','HOLD')}};
 const entries=load();const save=()=>{check();const data=Buffer.from(JSON.stringify(entries));if(data.length>3_000_000)throw invalid('Coding-agent storage limit reached. Export/archive older projects first.','HOLD');const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv),enc=Buffer.concat([c.update(data),c.final()]),raw=Buffer.concat([iv,c.getAuthTag(),enc]);saveAtomic(dataPath,raw);cipherHash=hash(raw)};
 let changed=false;for(const p of entries){if(p.status==='RUNNING'){p.status='INTERRUPTED';p.note='Local model generation was interrupted. No new candidate was committed.';changed=true;}}
 if(changed)save();
 const find=id=>{check();if(!idOK(id))throw invalid('Invalid project ID.');const p=entries.find(x=>x.id===id);if(!p)throw invalid('Coding project not found.');return p};
 const summarize=p=>({id:p.id,title:p.title,model:p.model,status:p.status,note:p.note,version:p.revisions.length,digest:p.revisions.at(-1)?.digest||null,files:p.revisions.at(-1)?Object.keys(p.revisions.at(-1).files):[],at:p.at,history:p.revisions.map(r=>({version:r.version,digest:r.digest,at:r.at,scope:r.scope})),planDigest:p.pending?.digest||null});
 function list(){check();return entries.map(summarize)}
 function get(id){const p=find(id);return summarize(p)}
 function prepare(input){const spec=validateRequest(input);let p;
  if(spec.projectId){p=find(spec.projectId);if(p.status==='RUNNING'||p.status==='AWAITING_APPROVAL')throw invalid('Previous job must finish before creating a revision.','HOLD');}
  else{if(entries.length>=20)throw invalid('Coding-project limit reached. Export older projects.','HOLD');p={id:randomBytes(12).toString('hex'),title:spec.title,model:spec.model,status:'DRAFT',at:clock(),note:'',pending:null,revisions:[]};entries.unshift(p)}
  const pending={instruction:spec.instruction,title:spec.title,model:spec.model,at:clock(),baseDigest:p.revisions.at(-1)?.digest||null};pending.digest=hash(JSON.stringify({projectId:p.id,...pending}));p.pending=pending;p.model=spec.model;p.status='AWAITING_APPROVAL';p.note='Inspect plan digest, then approve this LOCAL source-generation run.';save();return {...summarize(p),planDigest:pending.digest};
 }
 function begin(id,digest){const p=find(id);if(p.status!=='AWAITING_APPROVAL'||!p.pending||digest!==p.pending.digest)throw invalid('Plan changed or already executed; no AI action.','HOLD');p.status='RUNNING';p.note='Local model generating independently versioned source; no original repository changes.';save();return {...p.pending,context:p.revisions.at(-1)?.files||null,id:p.id};}
 function complete(id,candidate){const p=find(id);if(p.status!=='RUNNING'||!p.pending)throw invalid('No active approved coding task.','HOLD');const validated=validateCandidate({files:Object.entries(candidate.files).map(([path,content])=>({path,content}))});
  const version=p.revisions.length+1;const revision={version,files:validated.files,checks:validated.checks,digests:validated.digests,scope:validated.scope,at:clock(),instructionsHash:hash(p.pending.instruction)};
  revision.digest=hash(JSON.stringify({version,files:revision.digests,instructionsHash:revision.instructionsHash}));
  p.revisions.push(revision);p.pending=null;p.status='REVIEW_READY';p.note='Source created and static/syntax checks completed. Compilation, runtime tests and security audit remain outstanding.';save();return summarize(p);
 }
 function fail(id,reason){const p=find(id);if(p.status==='RUNNING'){p.status='HOLD';p.note=text(String(reason||'Model generation failed'),330);p.pending=null;save()}return summarize(p)}
 function revision(id,version){const p=find(id),r=p.revisions.find(x=>x.version===Number(version||p.revisions.length));if(!r)throw invalid('Requested version missing.');for(const [n,d] of Object.entries(r.digests))if(hash(r.files[n])!==d)throw invalid('Stored source digest HOLD.','HOLD');return r}
 function source(id,version){const r=revision(id,version);return {version:r.version,files:r.files,digest:r.digest,checks:r.checks,notice:'Source review only; no generated code is executed here.'}}
 function preview(id,version){const r=revision(id,version);if(!('index.html' in r.files))return {available:false,reason:'No index.html. This source requires a separately authorised build/runtime to preview.'};
  let html=r.files['index.html'];const css=r.files['styles.css']||'';
  // Opaque-origin iframe; remove active elements and outbound resources. The
  // runtime is intentionally noninteractive. Do not pretend this is end-to-end QA.
  html=html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi,'').replace(/<script\b[^>]*\/\s*>/gi,'').replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe\s*>/gi,'').replace(/<object\b[^>]*>[\s\S]*?<\/object\s*>/gi,'').replace(/<form\b[^>]*>[\s\S]*?<\/form\s*>/gi,'');
  html=html.replace(/\son[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi,'');
  html=html.replace(/\s(?:src|href|action|srcset)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi,(attr)=>/^\s+href\s*=\s*["'](?:#|\.?\.?\/)/i.test(attr)?attr:'');
  html=html.replace(/<link\b[^>]*>/gi,'').replace(/<meta[^>]*http-equiv\s*=\s*["']?refresh[^>]*>/gi,'');
  html=html.replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi,'');
  const safeCss=css.replace(/@import[^;]+;/gi,'').replace(/url\s*\([^)]*\)/gi,'none');
  const csp=`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'">`;
  const style=`${csp}<style>${safeCss.replace(/<\/style/gi,'<\\/style')}</style>`;
  html=html.replace(/<head[^>]*>/i,m=>m+style);if(!/<head\b/i.test(html))html=style+html;
  return {available:true,html,page:'index.html',version:r.version,scope:'STATIC_SCRIPT_DISABLED_SANDBOX_PREVIEW',notice:'Static, script-disabled preview. This is not a functional application test.'};
 }
 function archive(id){const r=revision(id),files={...r.files,'TCL-CODING-AGENT-REVIEW.json':JSON.stringify({schema:'TCL_CODE_REVIEW_V1',version:r.version,scope:r.scope,sha256:r.digests,pending:['Compilation','Runtime tests','Dependency review','Application security','Browser acceptance','Owner deployment approval']},null,2)};
  const buffer=zipWebsite(files);return {buffer,filename:'TCL-Code-Review-'+id+'-v'+r.version+'.zip',sha256:hash(buffer)};
 }
 return {list,get,prepare,begin,complete,fail,source,preview,archive};
}
