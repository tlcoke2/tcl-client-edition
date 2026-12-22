/** TCL v0.150.0 — Phases 147–149: candidate validation, security gates,
 * isolated container verification and local Docker deployment with rollback.
 *
 * Trust model
 *  - Model-generated source is untrusted DATA. It is never executed on the host.
 *  - It runs only inside a local, pinned, offline container: --network=none,
 *    read-only root, all capabilities dropped, no-new-privileges, non-root user,
 *    memory/CPU/PID limits and a hard timeout.
 *  - The Dockerfile, static server, verifier, health check and package.json are
 *    PLATFORM-OWNED. The model cannot write them, add dependencies or change how
 *    the container is built. Generated apps use the Node standard library only.
 *  - Deployments bind to 127.0.0.1 only. A failed health check rolls back.
 */
import {mediaFiles} from './phase271-media.mjs';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import {spawn,spawnSync} from 'node:child_process';
import {createHash,createHmac,randomBytes} from 'node:crypto';

const sha=b=>createHash('sha256').update(b).digest('hex');
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
export const BASE_IMAGE='node:22-alpine';
export const PORT_RANGE=Object.freeze([18100,18999]);
const MAX_FILES=40,MAX_FILE=120_000,MAX_TOTAL=600_000;
const ALLOWED_EXT=/\.(?:html|css|js|mjs|json|md|svg|txt|webmanifest)$/i;
const RESERVED=/^(?:tokens\.css|package\.json|package-lock\.json|dockerfile|\.dockerignore|docker-compose\.ya?ml|compose\.ya?ml|tcl-[^/]*)$/i;
const PROTECTED_SEGMENT=/^(?:node_modules|\.git|\.private|\.env.*|config|secrets?|certs?|credentials?|\.ssh|data|tcl)$/i;

// ------------------------------- Validation ---------------------------------
export function validatePath(name){
 if(typeof name!=='string'||name.length<1||name.length>120||name.includes('\\')||name.includes(':')||name.startsWith('/')||name.includes('//')||!/^[A-Za-z0-9_./-]+$/.test(name))throw hold('Unsafe file path: '+String(name).slice(0,100),422);
 const parts=name.split('/');
 if(parts.length>4||parts.some(p=>!p||p==='.'||p==='..'||p.startsWith('.')||p.length>64||PROTECTED_SEGMENT.test(p)))throw hold('Protected, hidden or traversing path: '+name,422);
 if(!ALLOWED_EXT.test(name))throw hold('File type not permitted: '+name,422);
 if(RESERVED.test(parts.at(-1))&&parts.length===1)throw hold('Platform-owned file cannot be generated: '+name,422);
 if(/^tcl-/i.test(parts.at(-1)))throw hold('tcl-* names are reserved for the platform: '+name,422);
 return name;
}
export function validateCandidate(raw,profile,{lockedTests=null}={}){
 if(!raw||typeof raw!=='object'||!Array.isArray(raw.files))throw hold('Model output must be JSON {"files":[{"path","content"}]}.',422);
 if(raw.files.length<1||raw.files.length>MAX_FILES)throw hold('Model must return 1–'+MAX_FILES+' files.',422);
 const files={},seen=new Set();let total=0;
 for(const f of raw.files){
  const name=validatePath(f?.path);const key=name.toLowerCase();
  if(seen.has(key))throw hold('Duplicate path '+name,422);seen.add(key);
  if(typeof f.content!=='string'||f.content.includes('\u0000'))throw hold('Invalid content for '+name,422);
  const size=Buffer.byteLength(f.content);if(size>MAX_FILE)throw hold(name+' exceeds '+MAX_FILE/1000+' KB.',422);
  total+=size;if(total>MAX_TOTAL)throw hold('Candidate exceeds '+MAX_TOTAL/1000+' KB total.',422);
  files[name]=f.content;
 }
 if(profile==='static-web'&&!files['index.html'])throw hold('Static website must include index.html.',422);
 if(profile==='node-web-app'){
  if(!files['server.mjs'])throw hold('Web application must include server.mjs.',422);
  if(!files['public/index.html'])throw hold('Web application must include public/index.html.',422);
 }
 if(lockedTests){
  // Test-weakening guard: a repair may not delete, add or alter locked tests.
  const now=Object.keys(files).filter(isTestFile).sort(),locked=Object.keys(lockedTests).sort();
  if(JSON.stringify(now)!==JSON.stringify(locked))throw hold('Test-lock HOLD: repairs may not add, remove or rename tests ('+locked.join(', ')+').',422);
  for(const t of locked)if(sha(files[t])!==sha(lockedTests[t]))throw hold('Test-lock HOLD: '+t+' was modified. Repairs must fix the application, not the tests.',422);
 }
 const digests=Object.fromEntries(Object.entries(files).sort().map(([k,v])=>[k,sha(v)]));
 return {files,digests,size:total,digest:sha(JSON.stringify(digests))};
}
export const isTestFile=n=>/^tests\/[^/]+\.test\.mjs$/.test(n);

// ------------------------------ Static gates --------------------------------
const SECRET_RES=[/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/\b(?:sk-(?:ant-|proj-)?|ghp_|github_pat_|xox[bpas]-|AKIA)[A-Za-z0-9_-]{12,}/,
 /\b(?:password|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*["'][^"'\s]{8,}["']/i];
const EXTERNAL_URL=/\b(?:https?:)?\/\/(?!(?:localhost|127\.0\.0\.1|www\.w3\.org|schema\.org)\b)[a-z0-9-]+(?:\.[a-z0-9-]+)+/i;
const UNSAFE_SERVER=[['child_process',/\bchild_process\b/],['eval',/\beval\s*\(/],['new Function',/\bnew\s+Function\s*\(/],['vm module',/['"](?:node:)?vm['"]/],
 ['worker_threads',/['"](?:node:)?worker_threads['"]/],['native addon',/process\.dlopen|\.node['"]/],['outbound http client',/\b(?:https?\.request|https?\.get|fetch)\s*\(\s*['"`]https?:\/\/(?!(?:127\.0\.0\.1|localhost)[:/'"`])/],
 ['dynamic require',/\brequire\s*\(/],['raw sockets',/['"](?:node:)?(?:net|dgram|tls)['"]/]];
function lineOf(text,index){return text.slice(0,index).split('\n').length}
export function staticGates(files,profile,{media=[]}={}){
 const gates=[];const add=(gate,status,details=[])=>gates.push({gate,status,details:details.slice(0,12)});
 // 1. Secrets
 const secrets=[];for(const [n,c] of Object.entries(files))for(const re of SECRET_RES){const m=re.exec(c);if(m)secrets.push(n+':'+lineOf(c,m.index))}
 add('SECRET_SCAN',secrets.length?'FAIL':'PASS',secrets.map(s=>'Possible credential at '+s));
 // 2. External resources / trackers (privacy and supply-chain)
 const ext=[];for(const [n,c] of Object.entries(files)){if(n.endsWith('.md')||n.endsWith('.txt'))continue;
  const scan=n.endsWith('.svg')?c.replace(/xmlns(?::\w+)?=["'][^"']*["']/g,''):c;
  const m=EXTERNAL_URL.exec(scan.replace(/<a\b[^>]*>/gi,''));if(m)ext.push(n+':'+lineOf(scan,m.index)+' '+m[0].slice(0,60))}
 add('NO_EXTERNAL_RESOURCES',ext.length?'FAIL':'PASS',ext.map(e=>'External resource '+e+' — bundle it locally instead.'));
 // 3. Browser CSP compatibility (script-src 'self'; style-src 'self')
 const csp=[],style=[];
 for(const [n,c] of Object.entries(files)){if(!n.endsWith('.html'))continue;
  for(const m of c.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi))if(m[1].trim()&&!/type=["']application\/(?:ld\+)?json["']/i.test(m[0]))csp.push(n+':'+lineOf(c,m.index)+' inline <script> — move to a .js file');
  for(const m of c.matchAll(/\son[a-z]+\s*=\s*["']/gi))csp.push(n+':'+lineOf(c,m.index)+' inline event handler — use addEventListener');
  for(const m of c.matchAll(/javascript:/gi))csp.push(n+':'+lineOf(c,m.index)+' javascript: URL');
  for(const m of c.matchAll(/<style\b[^>]*>/gi))style.push(n+':'+lineOf(c,m.index)+' <style> block — move to a .css file');
  for(const m of c.matchAll(/\sstyle\s*=\s*["']/gi))style.push(n+':'+lineOf(c,m.index)+' style attribute');
 }
 add('CSP_COMPATIBLE_SCRIPTS',csp.length?'FAIL':'PASS',csp);
 add('CSP_COMPATIBLE_STYLES',style.length?'WARN':'PASS',style.map(s=>s+' is ignored under the strict CSP'));
 // 4. Internal links and assets resolve
 const webRoot=profile==='node-web-app'?'public/':'';const broken=[];
 for(const [n,c] of Object.entries(files)){if(!n.endsWith('.html')||!n.startsWith(webRoot))continue;
  for(const m of c.matchAll(/\s(?:href|src)\s*=\s*["']([^"'#?]+)(?:[#?][^"']*)?["']/gi)){
   const ref=m[1].trim();if(!ref||/^(?:mailto:|tel:|data:|https?:|\/\/|\/api\/|\/health)/i.test(ref))continue;
   const base=ref.startsWith('/')?ref.slice(1):path.posix.join(path.posix.dirname(n.slice(webRoot.length)),ref);
   let target=webRoot+path.posix.normalize(base);if(target.endsWith('/')||target===webRoot+'.')target=target.replace(/\.?$/,'')+'index.html';
   if(!(target in files)&&!(target==='tokens.css'||target===webRoot+'tokens.css')&&!media.some(m=>target===webRoot+'media/'+m))broken.push(n+' → '+ref);
  }}
 add('INTERNAL_LINKS',broken.length?'FAIL':'PASS',broken.map(b=>'Missing target '+b));
 // 5. Server-side API safety (node profile)
 if(profile==='node-web-app'){
  const unsafe=[];for(const [n,c] of Object.entries(files)){if(!/\.m?js$/.test(n)||n.startsWith('public/'))continue;
   for(const [label,re] of UNSAFE_SERVER){const m=re.exec(c);if(m)unsafe.push(n+':'+lineOf(c,m.index)+' uses '+label)}}
  add('SERVER_API_SAFETY',unsafe.length?'FAIL':'PASS',unsafe);
  const imports=[];for(const [n,c] of Object.entries(files)){if(!/\.m?js$/.test(n)||n.startsWith('public/'))continue;
   for(const m of c.matchAll(/\bfrom\s+['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]/g)){const spec=m[1]||m[2];
    if(!spec.startsWith('node:')&&!spec.startsWith('./')&&!spec.startsWith('../'))imports.push(n+' imports "'+spec+'" — only node: built-ins and relative files are allowed')}}
  add('ZERO_DEPENDENCIES',imports.length?'FAIL':'PASS',imports);
  const tests=Object.keys(files).filter(isTestFile);
  add('TESTS_PRESENT',tests.length?'PASS':'FAIL',tests.length?tests:['Add at least one tests/*.test.mjs using node:test']);
  const health=/['"`]\/health['"`]/.test(files['server.mjs']||'')||Object.entries(files).some(([n,c])=>/\.m?js$/.test(n)&&!n.startsWith('public/')&&!isTestFile(n)&&/['"`]\/health['"`]/.test(c));
  add('HEALTH_ENDPOINT',health?'PASS':'FAIL',health?[]:['server must answer GET /health']);
 }
 // 6. Syntax (parse only — the host never runs generated code)
 const syntax=[];for(const [n,c] of Object.entries(files)){if(!/\.m?js$/.test(n))continue;
  const r=spawnSync(process.execPath,['--check','--input-type=module'],{input:c,encoding:'utf8',timeout:8000,maxBuffer:200_000,windowsHide:true,env:{NODE_OPTIONS:''}});
  if(r.error||r.status!==0){
   // Browser scripts may be classic scripts; retry as commonjs-style parse.
   const r2=n.startsWith('public/')||profile==='static-web'?spawnSync(process.execPath,['--check','--input-type=commonjs'],{input:c,encoding:'utf8',timeout:8000,maxBuffer:200_000,windowsHide:true,env:{NODE_OPTIONS:''}}):r;
   if(r2.error||r2.status!==0)syntax.push(n+': '+String(r.stderr||r.error||'').split('\n').find(l=>/Error/.test(l))?.slice(0,180));
  }}
 add('SYNTAX',syntax.length?'FAIL':'PASS',syntax);
 return gates;
}
export const gatesPass=gates=>gates.every(g=>g.status!=='FAIL');

// ----------------------- Platform-owned runtime files -----------------------
export const SECURITY_HEADERS=Object.freeze({
 'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
 'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
 'Permissions-Policy':'camera=(), microphone=(), geolocation=(), payment=()','Cross-Origin-Opener-Policy':'same-origin','Cross-Origin-Resource-Policy':'same-origin'
});
export const STATIC_SERVER=`// TCL platform static server — zero dependencies, read-only, GET/HEAD only.
import http from 'node:http';import fs from 'node:fs';import path from 'node:path';
const root=path.resolve(process.argv[2]||'/app'),port=Number(process.env.PORT||8080);
const HEADERS=${JSON.stringify(SECURITY_HEADERS)};
const TYPES={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.svg':'image/svg+xml','.txt':'text/plain; charset=utf-8','.md':'text/plain; charset=utf-8','.webmanifest':'application/manifest+json'};
function send(res,status,body,type,head){res.writeHead(status,{...HEADERS,'Content-Type':type,'Cache-Control':type.startsWith('text/html')?'no-cache':'public, max-age=300'});res.end(head?undefined:body);}
http.createServer((req,res)=>{
 const head=req.method==='HEAD';if(req.method!=='GET'&&!head)return send(res,405,'Method not allowed','text/plain; charset=utf-8',head);
 let p;try{p=decodeURIComponent(new URL(req.url,'http://x').pathname)}catch{return send(res,400,'Bad request','text/plain; charset=utf-8',head)}
 if(p==='/health')return send(res,200,JSON.stringify({status:'ok'}),'application/json; charset=utf-8',head);
 if(p.includes('\\0')||p.split('/').some(s=>s.startsWith('.')))return send(res,404,'Not found','text/plain; charset=utf-8',head);
 let file=path.resolve(root,'.'+p);if(file!==root&&!file.startsWith(root+path.sep))return send(res,404,'Not found','text/plain; charset=utf-8',head);
 try{if(fs.statSync(file).isDirectory())file=path.join(file,'index.html')}catch{}
 const type=TYPES[path.extname(file).toLowerCase()];
 if(!type)return send(res,404,'Not found','text/plain; charset=utf-8',head);
 fs.readFile(file,(e,data)=>{if(e){const nf=path.join(root,'404.html');return fs.readFile(nf,(e2,d2)=>send(res,404,e2?'Not found':d2,e2?'text/plain; charset=utf-8':'text/html; charset=utf-8',head))}send(res,200,data,type,head)});
}).listen(port,'0.0.0.0',()=>console.log('TCL static server listening on '+port));
`;
export const HEALTHCHECK=`// TCL platform container health check.
import http from 'node:http';
const req=http.get({host:'127.0.0.1',port:Number(process.env.PORT||8080),path:'/health',timeout:4000},r=>{process.exit(r.statusCode===200?0:1)});
req.on('error',()=>process.exit(1));req.on('timeout',()=>{req.destroy();process.exit(1)});
`;
// Runs INSIDE the offline sandbox. Result lines are HMAC-signed with a nonce
// that arrives on stdin, so application output cannot forge a PASS.
export const VERIFIER=`// TCL platform verifier — runs only inside the isolated container.
import fs from 'node:fs';import path from 'node:path';import http from 'node:http';import {spawn,spawnSync} from 'node:child_process';import {createHmac} from 'node:crypto';
const nonce=fs.readFileSync(0,'utf8').trim();const profile=process.argv[2];const app='/workspace';const results=[];
const add=(gate,status,details=[])=>results.push({gate,status,details:details.slice(0,15).map(x=>String(x).slice(0,300))});
const baseEnv={PATH:process.env.PATH,HOME:'/tmp',TMPDIR:'/tmp',NODE_ENV:'test'};
function walk(d,out=[]){for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);if(e.isDirectory())walk(p,out);else out.push(path.relative(app,p).split(path.sep).join('/'))}return out}
const files=walk(app);
const syntax=[];for(const f of files.filter(f=>/\\.m?js$/.test(f))){const r=spawnSync(process.execPath,['--check',path.join(app,f)],{encoding:'utf8',timeout:15000,env:baseEnv});if(r.status!==0)syntax.push(f+': '+String(r.stderr).split('\\n').find(l=>/Error/.test(l)))}
add('CONTAINER_SYNTAX',syntax.length?'FAIL':'PASS',syntax);
if(profile==='node-web-app'){
 const tests=files.filter(f=>/^tests\\/[^/]+\\.test\\.mjs$/.test(f));
 if(!tests.length)add('UNIT_TESTS','FAIL',['No tests/*.test.mjs files']);
 else{fs.mkdirSync('/tmp/test-data',{recursive:true});
  const r=spawnSync(process.execPath,['--test','--test-reporter=tap',...tests],{cwd:app,encoding:'utf8',timeout:120000,maxBuffer:4e6,env:{...baseEnv,DATA_DIR:'/tmp/test-data'}});
  const out=String(r.stdout)+String(r.stderr);const pass=+(out.match(/^# pass (\\d+)/m)||[])[1]||0,fail=+(out.match(/^# fail (\\d+)/m)||[])[1]||0;
  const failing=[...out.matchAll(/^not ok \\d+ - (.+)$/gm)].map(m=>m[1]);
  const errs=[...out.matchAll(/^\\s+error: ['|]?-?\\s*(.+)$/gm)].map(m=>m[1]).slice(0,6);
  add('UNIT_TESTS',r.status===0&&pass>0&&fail===0?'PASS':'FAIL',r.error?['Timed out or crashed: '+r.error.message]:[pass+' passed, '+fail+' failed',...failing.map(f=>'FAILED: '+f),...errs]);}
}
function get(p,method='GET'){return new Promise(res=>{const q=http.request({host:'127.0.0.1',port:18080,path:p,method,timeout:5000},r=>{let b='';r.on('data',c=>{if(b.length<200000)b+=c});r.on('end',()=>res({status:r.statusCode,headers:r.headers,body:b}))});q.on('error',e=>res({status:0,error:e.message}));q.on('timeout',()=>{q.destroy();res({status:0,error:'timeout'})});q.end()})}
const serverArgs=profile==='node-web-app'?['server.mjs']:['/tcl/static-server.mjs',app];
fs.mkdirSync('/tmp/smoke-data',{recursive:true});
let log='';const child=spawn(process.execPath,serverArgs,{cwd:app,env:{...baseEnv,NODE_ENV:'production',PORT:'18080',DATA_DIR:'/tmp/smoke-data'},stdio:['ignore','pipe','pipe']});
child.stdout.on('data',d=>{log=(log+d).slice(-3000)});child.stderr.on('data',d=>{log=(log+d).slice(-3000)});
let health={status:0};for(let i=0;i<40&&health.status!==200;i++){await new Promise(r=>setTimeout(r,250));health=await get('/health');if(child.exitCode!==null)break}
add('STARTUP_HEALTH',health.status===200?'PASS':'FAIL',health.status===200?['GET /health → 200']:['Server did not answer /health with 200 (got '+(health.status||health.error)+')',...log.split('\\n').filter(Boolean).slice(-8)]);
if(health.status===200){
 const pages=profile==='node-web-app'?['/']:files.filter(f=>f.endsWith('.html')).map(f=>'/'+f);
 const bad=[],hdr=[];
 for(const p of pages){const r=await get(p);if(r.status!==200||!/text\\/html/.test(r.headers?.['content-type']||''))bad.push(p+' → '+r.status+' '+(r.headers?.['content-type']||''));
  const h=r.headers||{};if(!h['content-security-policy'])hdr.push(p+' missing Content-Security-Policy');if(h['x-content-type-options']!=='nosniff')hdr.push(p+' missing X-Content-Type-Options: nosniff');
  if(!h['x-frame-options']&&!/frame-ancestors/.test(h['content-security-policy']||''))hdr.push(p+' missing frame protection');if(!h['referrer-policy'])hdr.push(p+' missing Referrer-Policy')}
 add('PAGES_LOAD',bad.length?'FAIL':'PASS',bad.length?bad:[pages.length+' page(s) returned 200 text/html']);
 add('SECURITY_HEADERS',hdr.length?'FAIL':'PASS',hdr);
 const nf=await get('/tcl-missing-'+Date.now());add('ERROR_HANDLING',nf.status>=500||nf.status===0?'FAIL':'PASS',['Unknown path → '+nf.status]);
}
child.kill('SIGKILL');
const body=JSON.stringify(results);console.log('TCL_VERIFY_RESULT '+Buffer.from(body).toString('base64')+' '+createHmac('sha256',nonce).update(body).digest('hex'));
process.exit(0);
`;


// Platform-owned helper imported by generated Node apps as './tcl-http.mjs'.
export const TCL_HTTP=`// tcl-http.mjs — platform-owned by TCL Build & Ship Studio. Generated code imports it; never edit.
import fs from 'node:fs';import path from 'node:path';import {randomUUID} from 'node:crypto';import {fileURLToPath} from 'node:url';
export const SECURITY_HEADERS=Object.freeze(${JSON.stringify(SECURITY_HEADERS)});
export class HttpError extends Error{constructor(status,message){super(message);this.status=status}}
const REDACT_Q=/((?:password|passwd|token|secret|key|session|code)=)[^&]*/gi;
/** Structured security event: one JSON line on stdout, collected by the TCL Workbench for detection.
 * Never contains request bodies, passwords, cookies or tokens. */
export function securityEvent(type,req,detail={}){
 try{const u=new URL(req?.url||'/','http://local');
  const e={ts:new Date().toISOString(),type:String(type).slice(0,40),ip:String(req?.socket?.remoteAddress||'').replace(/^::ffff:/,'').slice(0,64),method:String(req?.method||'').slice(0,10),
   path:u.pathname.slice(0,200),query:u.search.replace(REDACT_Q,'$1[REDACTED]').slice(0,200),ua:String(req?.headers?.['user-agent']||'').slice(0,120),...detail};
  process.stdout.write('TCL_SECURITY_EVENT '+JSON.stringify(e)+'\\n')}catch{}
}
const STATUS_EVENT={400:'input.rejected',401:'access.unauthenticated',403:'access.denied',404:'request.not_found',405:'method.rejected',409:'input.conflict',413:'input.too_large',415:'input.rejected',429:'auth.throttled',500:'server.error',503:'server.unavailable'};
export function send(res,status,body,type='text/plain; charset=utf-8',extra={}){
 if(status>=400&&res.req&&!res.tclEvent&&!res.req.tclCsrf&&!res.req.tclDenied){res.tclEvent=true;securityEvent(STATUS_EVENT[status]||(status>=500?'server.error':'request.rejected'),res.req,{status})}
 res.writeHead(status,{...SECURITY_HEADERS,'Content-Type':type,'Cache-Control':'no-store',...extra});res.end(body)}
export function sendJson(res,status,data){send(res,status,JSON.stringify(data),'application/json; charset=utf-8')}
export function handleError(res,err){const status=Number.isInteger(err?.status)&&err.status>=400&&err.status<600?err.status:500;
 if(status===500)console.error(err);if(!res.headersSent)sendJson(res,status,{error:status===500?'Internal server error':String(err.message).slice(0,300)})}
export async function readJson(req,limit=100_000){
 if(!/^application\\/json\\b/i.test(req.headers['content-type']||''))throw new HttpError(415,'Content-Type must be application/json');
 let size=0;const chunks=[];for await(const c of req){size+=c.length;if(size>limit)throw new HttpError(413,'Request body too large');chunks.push(c)}
 try{return JSON.parse(Buffer.concat(chunks).toString('utf8')||'null')}catch{throw new HttpError(400,'Malformed JSON')}
}
const TYPES={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.svg':'image/svg+xml','.txt':'text/plain; charset=utf-8','.webmanifest':'application/manifest+json'};
/** Serves files from dir (a path or file: URL). Returns true when the request was handled. */
export function serveStatic(req,res,dir){
 if(req.method!=='GET'&&req.method!=='HEAD')return false;
 const root=path.resolve(dir instanceof URL?fileURLToPath(dir):String(dir));
 let p;try{p=decodeURIComponent(new URL(req.url,'http://local').pathname)}catch{return false}
 if(p.split('/').some(s=>s.startsWith('.'))){if(/\\.\\.|\\/\\.(?:env|git|ssh|npmrc|aws|private)/.test(p))securityEvent('probe.path_traversal',req,{status:404});return false}
 let file=path.resolve(root,'.'+p);if(file!==root&&!file.startsWith(root+path.sep))return false;
 try{if(fs.statSync(file).isDirectory())file=path.join(file,'index.html')}catch{}
 const type=TYPES[path.extname(file).toLowerCase()];if(!type)return false;
 let data;try{data=fs.readFileSync(file)}catch{return false}
 res.writeHead(200,{...SECURITY_HEADERS,'Content-Type':type,'Cache-Control':type.startsWith('text/html')?'no-cache':'public, max-age=300'});res.end(req.method==='HEAD'?undefined:data);return true;
}
/** Small persistent JSON collection under DATA_DIR with atomic writes. */
export function openJsonStore(name){
 if(!/^[a-z0-9_-]{1,40}$/.test(name))throw new Error('Invalid store name');
 const dir=path.resolve(process.env.DATA_DIR||'./data');fs.mkdirSync(dir,{recursive:true});
 const file=path.join(dir,name+'.json');let items=[];try{items=JSON.parse(fs.readFileSync(file,'utf8'));if(!Array.isArray(items))items=[]}catch{}
 const save=()=>{const tmp=file+'.'+process.pid+'.tmp';fs.writeFileSync(tmp,JSON.stringify(items));fs.renameSync(tmp,file)};
 return {
  all:()=>items.map(x=>({...x})),
  get:id=>{const x=items.find(i=>i.id===id);return x?{...x}:null},
  create(data){const now=new Date().toISOString();const item={...data,id:randomUUID(),createdAt:now,updatedAt:now};items.push(item);save();return {...item}},
  update(id,patch){const i=items.findIndex(x=>x.id===id);if(i<0)return null;const {id:_i,createdAt:_c,...rest}=patch||{};items[i]={...items[i],...rest,updatedAt:new Date().toISOString()};save();return {...items[i]}},
  remove(id){const n=items.length;items=items.filter(x=>x.id!==id);if(items.length!==n){save();return true}return false},
  clear(){items=[];save()}
 };
}
`;

export function platformFiles(profile,design){
 const pkg={name:'tcl-generated-app',private:true,type:'module',version:'1.0.0',description:'Generated by TCL Build & Ship Studio. Zero runtime dependencies by policy.',scripts:profile==='node-web-app'?{start:'node server.mjs',test:'node --test tests/'}:{start:'node /tcl/static-server.mjs .'}};
 const out={'package.json':JSON.stringify(pkg,null,2)+'\n',[profile==='node-web-app'?'public/tokens.css':'tokens.css']:design.css};
 if(profile==='node-web-app')out['tcl-http.mjs']=TCL_HTTP;
 Object.assign(out,mediaFiles(design.media,profile==='node-web-app'?'public/':'')); // v0.282: the owner's images
 return out;
}
export function dockerfile(profile,{projectId,revision,digest}){
 if(!/^[a-f0-9]{24}$/.test(projectId)||!Number.isInteger(revision)||!/^[a-f0-9]{64}$/.test(digest))throw hold('Invalid build identity.');
 return `# Generated by TCL Build & Ship Studio — platform-owned. Do not let a model edit this file.
FROM ${BASE_IMAGE}
LABEL org.opencontainers.image.title="tcl-ship-${projectId}" tcl.ship.project="${projectId}" tcl.ship.revision="${revision}" tcl.ship.digest="${digest}"
ENV NODE_ENV=production PORT=8080 DATA_DIR=/data
WORKDIR /app
COPY app/ /app/
COPY tcl-runtime/ /tcl/
COPY --chown=1000:1000 tcl-data/ /data/
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["node","/tcl/healthcheck.mjs"]
CMD ${profile==='node-web-app'?'["node","server.mjs"]':'["node","/tcl/static-server.mjs","/app"]'}
`;
}
export function composeFile({projectId,revision,port}){
 return `# Reference compose file for TCL deployment ${projectId} r${revision}. Hardened defaults.
services:
  app:
    image: tcl-ship-${projectId}:r${revision}
    container_name: tcl-ship-${projectId}
    read_only: true
    user: "1000:1000"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 128
    mem_limit: 384m
    cpus: 1.0
    tmpfs: ["/tmp:rw,nosuid,nodev,size=64m,mode=1777"]
    ports: ["127.0.0.1:${port}:8080"]
    volumes: ["tcl-ship-${projectId}-data:/data"]
    restart: unless-stopped
volumes:
  tcl-ship-${projectId}-data: {}
`;
}

// ------------------------------- Docker access ------------------------------
export function dockerEnv(){
 const keep=['PATH','Path','SystemRoot','WINDIR','COMSPEC','HOME','USERPROFILE','APPDATA','LOCALAPPDATA','ProgramData','DOCKER_HOST','DOCKER_CONTEXT','DOCKER_CONFIG','DOCKER_CERT_PATH','DOCKER_TLS_VERIFY','XDG_RUNTIME_DIR','TEMP','TMP'];
 const env={};for(const k of keep)if(typeof process.env[k]==='string')env[k]=process.env[k];return env; // never forward API keys
}
const redact=s=>String(s||'').replace(/\bsk-[A-Za-z0-9_-]{12,}/g,'[REDACTED_KEY]').replace(/(api[_ -]?key|authorization|password|token)\s*[:=]\s*[^\s,;]+/gi,'$1=[REDACTED]');
/** Async docker CLI runner; never uses a shell. Injectable for tests. */
export function dockerExec(args,{input=null,timeoutMs=60_000,launcher=spawn,cleanup=null,maxOut=200_000}={}){
 return new Promise(resolve=>{
  let out='',err='',done=false,timedOut=false;
  const child=launcher('docker',args,{env:dockerEnv(),windowsHide:true,stdio:[input===null?'ignore':'pipe','pipe','pipe']});
  const finish=r=>{if(!done){done=true;clearTimeout(timer);resolve(r)}};
  const timer=setTimeout(()=>{timedOut=true;try{child.kill('SIGKILL')}catch{};if(cleanup)try{launcher('docker',['rm','-f',cleanup],{env:dockerEnv(),windowsHide:true,stdio:'ignore'}).on('error',()=>{})}catch{};finish({code:-1,stdout:out,stderr:err+'\nTIMEOUT',timedOut:true})},timeoutMs);
  child.stdout?.on('data',d=>{out=(out+d).slice(-maxOut)});child.stderr?.on('data',d=>{err=(err+d).slice(-20_000)});
  child.on('error',e=>finish({code:-1,stdout:out,stderr:String(e.message),error:true}));
  child.on('close',code=>finish({code,stdout:out,stderr:err,timedOut}));
  if(input!==null){child.stdin.on('error',()=>{});child.stdin.end(input)}
 });
}
export async function dockerReadiness({exec=dockerExec}={}){
 const ctx=await exec(['context','inspect','--format','{{.Endpoints.docker.Host}}'],{timeoutMs:8000});
 if(ctx.code!==0)return {status:'HOLD',reasonCode:'DOCKER_UNAVAILABLE',reason:'Docker CLI or context unavailable. Install and start Docker Desktop (Linux containers).'};
 const host=ctx.stdout.trim();
 if(!/^(?:npipe:|unix:)\/\//.test(host)||(process.env.DOCKER_HOST&&!/^(?:npipe:|unix:)\/\//.test(process.env.DOCKER_HOST)))
  return {status:'HOLD',reasonCode:'NONLOCAL_DOCKER',reason:'Docker must use a local named pipe or Unix socket. Remote daemons would receive your source and are refused.'};
 const engine=await exec(['info','--format','{{.ServerVersion}}|{{.OSType}}'],{timeoutMs:10000});
 if(engine.code!==0)return {status:'HOLD',reasonCode:'DOCKER_ENGINE_DOWN',reason:'Docker engine is not running. Start Docker Desktop and retry.'};
 const [version,os]=engine.stdout.trim().split('|');
 if(os&&os!=='linux')return {status:'HOLD',reasonCode:'WINDOWS_CONTAINERS',reason:'Switch Docker Desktop to Linux containers.'};
 const img=await exec(['image','inspect','--format','{{.Id}}',BASE_IMAGE],{timeoutMs:8000});
 const imageId=img.stdout.trim();
 if(img.code!==0||!/^sha256:[a-f0-9]{64}$/.test(imageId))return {status:'HOLD',reasonCode:'BASE_IMAGE_MISSING',reason:`Base image ${BASE_IMAGE} is not installed. Review it, then run once: docker pull ${BASE_IMAGE}. The Workbench never pulls images itself.`,image:BASE_IMAGE};
 return {status:'READY',engineVersion:String(version).slice(0,40),image:BASE_IMAGE,imageId};
}

function writeTree(dir,files,mode=0o644){
 fs.mkdirSync(dir,{recursive:true,mode:0o755});
 for(const [name,content] of Object.entries(files)){const target=path.join(dir,...name.split('/'));
  const rel=path.relative(dir,target);if(rel.startsWith('..')||path.isAbsolute(rel))throw hold('Path escape while staging '+name);
  fs.mkdirSync(path.dirname(target),{recursive:true,mode:0o755});fs.writeFileSync(target,content,{mode});}
}
function freshDir(base,prefix){
 if(fs.existsSync(base)&&fs.lstatSync(base).isSymbolicLink())throw hold('Symlinked work directory refused.');
 fs.mkdirSync(base,{recursive:true,mode:0o700});
 const d=path.join(base,prefix+'-'+randomBytes(6).toString('hex'));fs.mkdirSync(d,{mode:0o755});return d;
}
export function parseVerifierOutput(stdout,nonce){
 const line=String(stdout).split('\n').reverse().find(l=>l.startsWith('TCL_VERIFY_RESULT '));
 if(!line)return null;const [,b64,mac]=line.trim().split(' ');
 let body;try{body=Buffer.from(b64,'base64').toString('utf8')}catch{return null}
 if(createHmac('sha256',nonce).update(body).digest('hex')!==mac)return null;
 try{const r=JSON.parse(body);return Array.isArray(r)?r:null}catch{return null}
}

/** Runs the platform verifier against a candidate inside the offline sandbox. */
export async function verifyInContainer({files,profile,design,workRoot,readiness,exec=dockerExec,timeoutMs=240_000}){
 if(readiness?.status!=='READY')throw hold('Container verification HOLD: '+(readiness?.reason||'Docker not ready.'));
 const work=freshDir(workRoot,'verify');const app=path.join(work,'app'),rt=path.join(work,'runtime');
 try{
  writeTree(app,{...files,...platformFiles(profile,design)});
  writeTree(rt,{'verify.mjs':VERIFIER,'static-server.mjs':STATIC_SERVER});
  const nonce=randomBytes(32).toString('hex'),name='tcl-shipverify-'+randomBytes(8).toString('hex');
  const args=['run','--rm','-i','--pull=never','--name',name,'--network=none','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges',
   '--pids-limit=128','--memory=512m','--memory-swap=512m','--cpus=1','--user=1000:1000','--workdir=/workspace',
   '--tmpfs=/tmp:rw,nosuid,nodev,size=128m,mode=1777','--mount',`type=bind,source=${app},target=/workspace,readonly`,
   '--mount',`type=bind,source=${rt},target=/tcl,readonly`,'--env=HOME=/tmp',readiness.imageId,'node','/tcl/verify.mjs',profile];
  const started=Date.now();const r=await exec(args,{input:nonce+'\n',timeoutMs,cleanup:name});
  const results=parseVerifierOutput(r.stdout,nonce);
  if(!results)return {status:'FAIL',gates:[{gate:'CONTAINER_RUN',status:'FAIL',details:[r.timedOut?'Verification timed out after '+timeoutMs/1000+'s':'Verifier produced no signed result (exit '+r.code+')',redact(r.stderr).slice(-600)]}],durationMs:Date.now()-started,imageId:readiness.imageId};
  return {status:results.every(g=>g.status!=='FAIL')?'PASS':'FAIL',gates:results,durationMs:Date.now()-started,imageId:readiness.imageId};
 }finally{fs.rmSync(work,{recursive:true,force:true})}
}

// -------------------------------- Deployment --------------------------------
export function portFree(port){return new Promise(res=>{const s=net.createServer();s.once('error',()=>res(false));s.listen(port,'127.0.0.1',()=>s.close(()=>res(true)))})}
export const names=(projectId,revision)=>({image:`tcl-ship-${projectId}:r${revision}`,container:`tcl-ship-${projectId}-r${revision}`,volume:`tcl-ship-${projectId}-data`});
async function waitHealthy(port,{fetchFn=globalThis.fetch,attempts=40,delay=500}={}){
 for(let i=0;i<attempts;i++){
  try{const r=await fetchFn(`http://127.0.0.1:${port}/health`,{signal:AbortSignal.timeout(3000)});if(r.status===200){
   const home=await fetchFn(`http://127.0.0.1:${port}/`,{signal:AbortSignal.timeout(3000)});
   return {healthy:true,homeStatus:home.status,csp:!!home.headers.get('content-security-policy'),nosniff:home.headers.get('x-content-type-options')==='nosniff'}}}catch{}
  await new Promise(r=>setTimeout(r,delay));
 }
 return {healthy:false};
}
export async function buildImage({projectId,revision,digest,files,profile,design,buildRoot,exec=dockerExec}){
 const ctx=freshDir(buildRoot,`${projectId}-r${revision}`);
 writeTree(path.join(ctx,'app'),{...files,...platformFiles(profile,design)});
 writeTree(path.join(ctx,'tcl-runtime'),{'static-server.mjs':STATIC_SERVER,'healthcheck.mjs':HEALTHCHECK});
 writeTree(path.join(ctx,'tcl-data'),{'README.txt':'Persistent application data volume.\n'});
 fs.writeFileSync(path.join(ctx,'Dockerfile'),dockerfile(profile,{projectId,revision,digest}),{mode:0o644});
 const {image}=names(projectId,revision);
 const r=await exec(['build','--pull=false','--network=none','-t',image,ctx],{timeoutMs:300_000});
 if(r.code!==0)throw hold('Image build failed: '+redact(r.stderr).split('\n').filter(Boolean).slice(-4).join(' | ').slice(0,500));
 const id=await exec(['image','inspect','--format','{{.Id}}',image],{timeoutMs:10000});
 return {image,imageId:id.stdout.trim(),context:ctx};
}
async function startContainer({projectId,revision,port,exec}){
 const n=names(projectId,revision);
 await exec(['rm','-f',n.container],{timeoutMs:20000});
 const r=await exec(['run','-d','--pull=never','--name',n.container,'--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=64m,mode=1777',
  '--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=128','--memory=384m','--memory-swap=384m','--cpus=1',
  '--user=1000:1000','--restart=unless-stopped','-p',`127.0.0.1:${port}:8080`,'--mount',`type=volume,source=${n.volume},target=/data`,
  '--label','tcl.ship.project='+projectId,'--label','tcl.ship.revision='+revision,n.image],{timeoutMs:60000});
 if(r.code!==0)throw hold('Container start failed: '+redact(r.stderr).slice(-400));
 return n.container;
}
/** Blue/green-style swap on one port with automatic rollback on failed health. */
export async function deployRevision({projectId,revision,port,previous=null,exec=dockerExec,fetchFn=globalThis.fetch,health={}}){
 const prev=previous?names(projectId,previous):null;
 if(prev)await exec(['stop','-t','10',prev.container],{timeoutMs:30000});
 else if(!(await portFree(port)))throw hold('Port '+port+' on 127.0.0.1 is already in use by another program.');
 let container;
 try{container=await startContainer({projectId,revision,port,exec})}
 catch(e){if(prev)await exec(['start',prev.container],{timeoutMs:30000});throw e}
 const h=await waitHealthy(port,{fetchFn,...health});
 if(!h.healthy){
  const logs=await exec(['logs','--tail','40',container],{timeoutMs:10000});
  await exec(['rm','-f',container],{timeoutMs:20000});
  let restored=false;
  if(prev){const s=await exec(['start',prev.container],{timeoutMs:30000});restored=s.code===0&&(await waitHealthy(port,{fetchFn,...health})).healthy}
  return {status:prev?(restored?'ROLLED_BACK':'ROLLBACK_UNHEALTHY'):'FAILED',restoredRevision:restored?previous:null,logs:redact(logs.stdout+logs.stderr).split('\n').slice(-25)};
 }
 if(prev)await exec(['rm','-f',prev.container],{timeoutMs:20000}); // image is kept for rollback
 return {status:'LIVE',container,url:`http://127.0.0.1:${port}/`,check:h};
}
export async function stopDeployment({projectId,revision,exec=dockerExec}){
 const n=names(projectId,revision);const r=await exec(['rm','-f',n.container],{timeoutMs:30000});
 return {stopped:r.code===0,volumeKept:n.volume};
}
export async function deploymentLogs({projectId,revision,exec=dockerExec}){
 const n=names(projectId,revision);const r=await exec(['logs','--tail','120',n.container],{timeoutMs:10000});
 return redact(r.stdout+r.stderr).split('\n').slice(-120);
}
export async function imageExists(projectId,revision,{exec=dockerExec}={}){
 const r=await exec(['image','inspect','--format','{{.Id}}',names(projectId,revision).image],{timeoutMs:8000});return r.code===0;
}
export async function containerState(projectId,revision,{exec=dockerExec}={}){
 const r=await exec(['inspect','--format','{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}',names(projectId,revision).container],{timeoutMs:8000});
 if(r.code!==0)return {state:'absent'};const [state,health]=r.stdout.trim().split('|');return {state,health:health||null};
}
