/** TCL v0.162.0 — Phases 154–157 and 161: full-stack profiles, vetted dependency
 * sandbox, offline builds, PostgreSQL sidecars, multi-container verify/preview/deploy.
 *
 * Dependency policy
 *  - Direct dependencies must be on the profile allow-list with plain version ranges
 *    (no git/URL/file/tag specs). The platform writes package.json / requirements.
 *  - Installs run in a SEPARATE container that alone has network access to the
 *    configured registry. npm runs with --ignore-scripts (no install hooks); pip with
 *    --only-binary=:all: (no setup.py execution). Lockfiles are captured, integrity-
 *    checked and pinned to the revision; re-installs use the lock.
 *  - Known-vulnerability audit (npm audit / OSV for PyPI) gates high/critical findings.
 *  - Build, test, preview and deploy containers stay offline (--network=none or an
 *    --internal network shared only with the database sidecar).
 */
import {mediaFiles} from './phase271-media.mjs';
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {createHmac} from 'node:crypto';
import {dockerExec,parseVerifierOutput,portFree,TCL_HTTP,SECURITY_HEADERS,STATIC_SERVER,HEALTHCHECK} from './phase150-ship-runtime.mjs';
import {authModule,AUTH_MIGRATION} from './phase174-auth.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const redact=s=>String(s||'').replace(/\bsk-[A-Za-z0-9_-]{12,}/g,'[REDACTED_KEY]').replace(/(api[_ -]?key|authorization|password|token)\s*[:=]\s*[^\s,;]+/gi,'$1=[REDACTED]').replace(/postgres:\/\/[^@\s]+@/g,'postgres://[REDACTED]@');
export const IMAGES=Object.freeze({node:'node:22-alpine',python:'python:3.13-slim',postgres:'postgres:17-alpine'});
export const PG_UID='70:70'; // postgres user in the official Alpine image

/** Parses an HMAC-signed sandbox result line (object or array). */
export function parseSigned(stdout,nonce){
 const line=String(stdout).split('\n').reverse().find(l=>l.startsWith('TCL_VERIFY_RESULT '));if(!line)return null;
 const [,b64,mac]=line.trim().split(' ');let body;try{body=Buffer.from(b64,'base64').toString('utf8')}catch{return null}
 if(createHmac('sha256',nonce).update(body).digest('hex')!==mac)return null;try{return JSON.parse(body)}catch{return null}
}
// ------------------------------ Allow-lists ---------------------------------
export const NPM_ALLOW=Object.freeze(['react','react-dom','react-router-dom','pg','zod','bcryptjs','jose','date-fns','dayjs','clsx','uuid','nanoid','marked','dompurify',
 'chart.js','react-chartjs-2','lucide-react','@tanstack/react-query','validator','esbuild']);
export const PIP_ALLOW=Object.freeze(['fastapi','uvicorn','starlette','pydantic','pydantic-settings','sqlalchemy','alembic','psycopg','psycopg-binary','httpx','pytest','pytest-asyncio',
 'passlib','bcrypt','argon2-cffi','pyjwt','python-multipart','jinja2','email-validator','python-dateutil','orjson','anyio']);
const PLATFORM_NPM={esbuild:'0.28.2'};
import {isNodeBuiltin} from './phase2101-autofix.mjs';
const NPM_SPEC=/^(?:[~^]?\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.]+)?|[<>]=?\s?\d+(?:\.\d+){0,2}(?:\s+[<>]=?\s?\d+(?:\.\d+){0,2})?|\d+\.x|\d+\.\d+\.x)$/;
const PIP_SPEC=/^(?:(?:==|>=|<=|~=|!=|<|>)\s?\d+(?:\.\d+){0,3}(?:\s*,\s*(?:==|>=|<=|~=|!=|<|>)\s?\d+(?:\.\d+){0,3})*)?$/;

// ------------------------------- Profiles -----------------------------------
const NODE_RUNTIME_NOTE=`The platform provides ./tcl-http.mjs (do not create it): import {sendJson, send, readJson, serveStatic, HttpError, handleError, SECURITY_HEADERS} from './tcl-http.mjs'.`;
export const PROFILES=Object.freeze({
 'react-node-postgres':{
  label:'Full-stack · React + Node.js API + PostgreSQL',runtime:'node',image:IMAGES.node,ecosystem:'npm',services:['postgres'],build:true,
  ext:/\.(?:html|css|js|mjs|jsx|json|md|svg|txt|sql|webmanifest)$/i,webRoot:'web/',serverRoot:'server/',
  required:['server/server.mjs','server/db.mjs','web/index.html','web/src/main.jsx','web/src/App.jsx','migrations/001_init.sql','dependencies.json'],
  requiredDeps:{npm:['react','react-dom','pg']},
  testGlob:/^tests\/[^/]+\.test\.mjs$/,serverEntry:'server/server.mjs',
  rules:`Target runtime: FULL-STACK WEB APPLICATION — React 19 frontend + Node.js 22 API + PostgreSQL 17.
- Required files: dependencies.json, server/server.mjs, server/db.mjs, server/routes/*.mjs and server/lib/*.mjs as needed, web/index.html, web/src/main.jsx, web/src/App.jsx, web/src/components/*.jsx, web/src/styles.css, migrations/001_init.sql (more as NNN_name.sql), tests/*.test.mjs.
- dependencies.json: {"npm":{"react":"^19.0.0","react-dom":"^19.0.0","pg":"^8.13.0", ...}} using ONLY: ${NPM_ALLOW.filter(x=>x!=='esbuild').join(', ')}. The platform adds the bundler. No dev servers, no Vite/webpack, no TypeScript.
- Frontend: web/index.html must contain <div id="root"></div>, <link rel="stylesheet" href="/tokens.css">, <link rel="stylesheet" href="/assets/main.css"> and <script type="module" src="/assets/main.js"></script>. The platform bundles web/src/main.jsx (import './styles.css' inside main.jsx) into /assets/main.js and /assets/main.css. Use React function components and hooks, fetch('/api/...') with JSON, and render data as text (never dangerouslySetInnerHTML).
- Backend: ${NODE_RUNTIME_NOTE} (file lives at server/tcl-http.mjs). server/db.mjs: import pg from 'pg'; export const pool = new pg.Pool({connectionString: process.env.DATABASE_URL, max: 10}); always use parameterised queries ($1, $2…), never string-concatenated SQL.
  server/server.mjs must export function createServer(), answer GET /health with {status:'ok'} (also check DB with SELECT 1 and return 503 if it fails), serve the REST API under /api/..., and serve the built frontend with serveStatic(req,res,new URL('../public/', import.meta.url)) falling back to public/index.html for client-side routes. Listen only when run directly (process.argv[1] check) on Number(process.env.PORT||8080) and '0.0.0.0'.
- Database: plain SQL migrations in migrations/NNN_name.sql (CREATE TABLE IF NOT EXISTS …, indexes, constraints). The PLATFORM applies them in order before tests and deployment — never run migrations from app code. Once released, a migration file must never be edited; add a new numbered file instead.
- Tests: tests/*.test.mjs with node:test + node:assert/strict. They run against a real, empty PostgreSQL (DATABASE_URL is set, migrations applied). Test the API through createServer().listen(0) and fetch on 127.0.0.1; clean up rows you create; close the server and call pool.end() in an after() hook.
- Security: validate every input server-side (lengths, types, emails, numbers, dates), return 400 with clear messages, 404 for missing rows, never leak stack traces. Never use child_process, eval, new Function, vm or outbound HTTP.`
 },
 'python-fastapi':{
  label:'API · Python FastAPI + SQLite',runtime:'python',image:IMAGES.python,ecosystem:'pip',services:[],build:false,
  ext:/\.(?:py|html|css|js|mjs|json|md|svg|txt|webmanifest)$/i,webRoot:'app/static/',serverRoot:'app/',
  required:['app/__init__.py','app/main.py','dependencies.json'],
  requiredDeps:{pip:['fastapi','uvicorn','pytest','httpx']},
  testGlob:/^tests\/test_[^/]+\.py$/,serverEntry:'app/main.py',
  rules:`Target runtime: PYTHON 3.13 WEB API with FastAPI, served by uvicorn, storing data in SQLite.
- Required files: dependencies.json, app/__init__.py, app/main.py (defines app = FastAPI(...)), app/db.py, app/models.py / app/schemas.py / app/routes/*.py as needed, app/static/index.html + app/static/app.js + app/static/styles.css for the UI, tests/__init__.py, tests/test_*.py.
- dependencies.json: {"pip":{"fastapi":">=0.115","uvicorn":">=0.30","pytest":">=8","httpx":">=0.27", ...}} using ONLY: ${PIP_ALLOW.join(', ')}.
- The platform provides app/tcl_security.py (do not create it): from app.tcl_security import install_security; call install_security(app) right after creating the app — it adds strict security headers.
- GET /health returns {"status":"ok"}. Mount the UI with app.mount('/', StaticFiles(directory=Path(__file__).parent / 'static', html=True), name='static') AFTER all API routes. API routes live under /api/....
- Database: sqlite3 or SQLAlchemy at os.path.join(os.environ.get('DATA_DIR','./data'), 'app.db'); create tables on startup; parameterised queries only.
- Tests: pytest with fastapi.testclient.TestClient; each test uses a fresh temporary DATA_DIR (monkeypatch.setenv before importing/creating the app, or a factory create_app()). Tests must pass.
- Pydantic models validate every request body (lengths, EmailStr when email-validator is listed, ranges). Never use subprocess, os.system, eval, exec, pickle or outbound HTTP calls.`
 }
});
export const isFullStack=id=>Object.hasOwn(PROFILES,id);

const PROTECTED_SEGMENT=/^(?:node_modules|\.git|\.private|\.env.*|config|secrets?|certs?|credentials?|\.ssh|data|tcl|dist|public|__pycache__|\.venv|venv|site-packages)$/i;
export function validatePath(name,profileId){
 const p=PROFILES[profileId];if(!p)throw hold('Unknown profile.',400);
 if(typeof name!=='string'||name.length<1||name.length>140||name.includes('\\')||name.includes(':')||name.startsWith('/')||name.includes('//')||!/^[A-Za-z0-9_./-]+$/.test(name))throw hold('Unsafe file path: '+String(name).slice(0,100),422);
 const parts=name.split('/');
 if(parts.length>5||parts.some(s=>!s||s==='.'||s==='..'||(s.startsWith('.'))||s.length>64||PROTECTED_SEGMENT.test(s)))throw hold('Protected, hidden or traversing path: '+name,422);
 if(!p.ext.test(name))throw hold('File type not permitted for this profile: '+name,422);
 if(p.runtime==='python'&&name.endsWith('.mjs')&&!/^e2e\/[^/]+\.e2e\.mjs$/.test(name))throw hold('Only e2e/*.e2e.mjs browser flows may be JavaScript modules in a Python project: '+name,422);
 if(/^migrations\/000_/.test(name))throw hold('Migration 000 is reserved for platform-owned schema: '+name,422);
 if(/^seeds\//.test(name)&&!/^seeds\/\d{3}_[a-z0-9_]+\.sql$/.test(name))throw hold('Seed files must be named seeds/NNN_name.sql: '+name,422);
 const leaf=parts.at(-1);
 if(/^(?:package(?:-lock)?\.json|requirements.*\.txt|pyproject\.toml|setup\.py|setup\.cfg|dockerfile|docker-compose\.ya?ml|compose\.ya?ml|tokens\.css|conftest\.py)$/i.test(leaf)&&!(leaf==='conftest.py'&&parts[0]==='tests'))throw hold('Platform-owned file cannot be generated: '+name,422);
 if(/^tcl[-_]/i.test(leaf))throw hold('tcl-* names are reserved for the platform: '+name,422);
 return name;
}
export const isE2E=name=>/^e2e\/[^/]+\.e2e\.mjs$/.test(name);
// Browser flows are locked during repairs exactly like unit tests.
export const isTest=(name,profileId)=>PROFILES[profileId].testGlob.test(name)||isE2E(name);
export function validateCandidate(raw,profileId,{lockedTests=null}={}){
 const p=PROFILES[profileId];
 if(!raw||typeof raw!=='object'||!Array.isArray(raw.files))throw hold('Model output must be JSON {"files":[...]}.',422);
 if(raw.files.length<1||raw.files.length>80)throw hold('Candidate must have 1–80 files.',422);
 const files={},seen=new Set();let total=0;
 for(const f of raw.files){const name=validatePath(f?.path,profileId),k=name.toLowerCase();
  if(seen.has(k))throw hold('Duplicate path '+name,422);seen.add(k);
  if(typeof f.content!=='string'||f.content.includes('\u0000'))throw hold('Invalid content for '+name,422);
  const size=Buffer.byteLength(f.content);if(size>150_000)throw hold(name+' exceeds 150 KB.',422);total+=size;if(total>1_500_000)throw hold('Candidate exceeds 1.5 MB.',422);
  files[name]=f.content;}
 const missing=p.required.filter(r=>!(r in files));if(missing.length)throw hold('Missing required files: '+missing.join(', '),422);
 if(!Object.keys(files).some(n=>PROFILES[profileId].testGlob.test(n)))throw hold('At least one test file is required ('+p.testGlob.source.replace(/\\/g,'')+').',422);
 if(lockedTests){
  const now=Object.keys(files).filter(n=>isTest(n,profileId)).sort(),locked=Object.keys(lockedTests).sort();
  if(JSON.stringify(now)!==JSON.stringify(locked))throw hold('Test-lock HOLD: repairs may not add, remove or rename tests.',422);
  for(const t of locked)if(files[t]!==lockedTests[t])throw hold('Test-lock HOLD: '+t+' was modified. Fix the application, not the tests.',422);
 }
 const digests=Object.fromEntries(Object.entries(files).sort().map(([k,v])=>[k,sha(v)]));
 return {files,digests,size:total,digest:sha(JSON.stringify(digests))};
}

// ---------------------------- Dependency manifest ----------------------------
export function parseDependencies(files,profileId){
 const p=PROFILES[profileId];let raw;
 try{raw=JSON.parse(files['dependencies.json']||'{}')}catch{throw hold('dependencies.json is not valid JSON.',422)}
 const declared=raw?.[p.ecosystem];if(!declared||typeof declared!=='object'||Array.isArray(declared))throw hold('dependencies.json must contain an "'+p.ecosystem+'" object.',422);
 const allow=p.ecosystem==='npm'?NPM_ALLOW:PIP_ALLOW,spec=p.ecosystem==='npm'?NPM_SPEC:PIP_SPEC,problems=[];const direct={};
 for(const [name,version] of Object.entries(declared).slice(0,40)){
  const n=p.ecosystem==='pip'?name.toLowerCase().replace(/_/g,'-'):name;
  if(p.ecosystem==='npm'&&isNodeBuiltin(n))continue; // v0.210.1: Node built-ins need no install; listing them is harmless.
  if(!allow.includes(n))problems.push(n+' is not on the approved '+p.ecosystem+' allow-list');
  else if(typeof version!=='string'||!spec.test(version.trim()))problems.push(n+'@'+String(version).slice(0,40)+' is not a plain version range (no URLs, git, files or tags)');
  else direct[n]=version.trim();
 }
 for(const r of p.requiredDeps[p.ecosystem]||[])if(!direct[r])problems.push('required dependency '+r+' is missing');
 if(p.ecosystem==='npm')Object.assign(direct,PLATFORM_NPM);
 const manifest=p.ecosystem==='npm'
  ?JSON.stringify({name:'tcl-generated-app',private:true,type:'module',version:'1.0.0',dependencies:Object.fromEntries(Object.entries(direct).sort())},null,2)+'\n'
  :Object.entries(direct).sort().map(([n,v])=>n+v.replace(/\s+/g,'')).join('\n')+'\n';
 return {ecosystem:p.ecosystem,direct,problems,manifest,manifestSha256:sha(manifest)};
}

// --------------------------------- Gates ------------------------------------
const SECRET_RES=[/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/\b(?:sk-(?:ant-|proj-)?|ghp_|github_pat_|xox[bpas]-|AKIA)[A-Za-z0-9_-]{12,}/,
 /\b(?:password|secret|api[_-]?key|access[_-]?token|client[_-]?secret|jwt[_-]?secret)\s*[:=]\s*["'][^"'\s]{8,}["']/i];
const EXTERNAL_URL=/\b(?:https?:)?\/\/(?!(?:localhost|127\.0\.0\.1|db|www\.w3\.org|schema\.org|json-schema\.org)\b)[a-z0-9-]+(?:\.[a-z0-9-]+)+/i;
const UNSAFE={node:[['child_process',/\bchild_process\b/],['eval',/\beval\s*\(/],['new Function',/\bnew\s+Function\s*\(/],['vm',/['"](?:node:)?vm['"]/],
  ['raw sockets',/['"](?:node:)?(?:net|dgram|tls)['"]/],['outbound HTTP',/\b(?:https?\.(?:request|get)|fetch)\s*\(\s*['"`]https?:\/\/(?!(?:127\.0\.0\.1|localhost)[:/'"`])/],
  ['SQL built from variables (use $1 parameters)',/\b(?:query|execute)\s*\(\s*[`'"][^`'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`'"]*(?:\$\{(?![A-Z_][A-Z0-9_]*\})|['"]\s*\+\s*(?![A-Z_][A-Z0-9_]*\b)[A-Za-z_$])/],['dangerouslySetInnerHTML',/dangerouslySetInnerHTML/]],
 python:[['subprocess',/\bsubprocess\b/],['os.system/popen',/\bos\.(?:system|popen|exec\w*|spawn\w*)\s*\(/],['eval/exec',/(?<![.\w])(?:eval|exec)\s*\(/],['pickle/marshal',/\b(?:pickle|marshal|shelve)\b/],
  ['ctypes',/\bctypes\b/],['outbound HTTP',/\b(?:requests|httpx|urllib\.request|aiohttp)\.(?:get|post|put|delete|request|urlopen|AsyncClient|Client)\s*\(\s*['"]https?:\/\/(?!(?:127\.0\.0\.1|localhost|testserver))/],
  ['raw sockets',/^\s*import socket\b|\bfrom socket import\b/m],['SQL string formatting',/\.execute\s*\(\s*f?["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*(?:\{|%s?["']\s*%|["']\s*\+)/i]]};
const line=(t,i)=>t.slice(0,i).split('\n').length;
export function staticGates(files,profileId,{deps,auth=false,e2eRequired=true}={}){
 const p=PROFILES[profileId],gates=[],add=(gate,status,details=[])=>gates.push({gate,status,details:details.slice(0,12)});
 // Test fixtures legitimately contain fake passwords; provider keys and private keys are checked everywhere.
 const secrets=[];for(const [n,c] of Object.entries(files))for(const [i,re] of SECRET_RES.entries()){if(i===2&&/^(?:tests|e2e)\//.test(n))continue;const m=re.exec(c);if(m)secrets.push(n+':'+line(c,m.index))}
 add('SECRET_SCAN',secrets.length?'FAIL':'PASS',secrets.map(s=>'Possible credential at '+s));
 const ext=[];for(const [n,c] of Object.entries(files)){if(/\.(md|txt|sql)$/.test(n)||n==='dependencies.json'||/^tests\//.test(n))continue;
  const m=EXTERNAL_URL.exec((n.endsWith('.svg')?c.replace(/xmlns(?::\w+)?=["'][^"']*["']/g,''):c).replace(/<a\b[^>]*>/gi,''));if(m)ext.push(n+':'+line(c,m.index)+' '+m[0].slice(0,60))}
 add('NO_EXTERNAL_RESOURCES',ext.length?'FAIL':'PASS',ext.map(e=>'External resource '+e));
 const csp=[];for(const [n,c] of Object.entries(files)){if(!n.endsWith('.html'))continue;
  for(const m of c.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi))if(m[1].trim())csp.push(n+':'+line(c,m.index)+' inline <script>');
  for(const m of c.matchAll(/\son[a-z]+\s*=\s*["']/gi))csp.push(n+':'+line(c,m.index)+' inline event handler');
  for(const m of c.matchAll(/javascript:/gi))csp.push(n+':'+line(c,m.index)+' javascript: URL')}
 add('CSP_COMPATIBLE_SCRIPTS',csp.length?'FAIL':'PASS',csp);
 const unsafe=[];for(const [n,c] of Object.entries(files)){
  const isCode=p.runtime==='node'?/\.(m?js|jsx)$/.test(n):n.endsWith('.py');if(!isCode||/^tests\//.test(n))continue;
  for(const [label,re] of UNSAFE[p.runtime]){const m=re.exec(c);if(m)unsafe.push(n+':'+line(c,m.index)+' uses '+label)}}
 add('CODE_SAFETY',unsafe.length?'FAIL':'PASS',unsafe);
 if(p.runtime==='node'){
  const imports=[];for(const [n,c] of Object.entries(files)){if(!/\.(m?js|jsx)$/.test(n))continue;
   for(const m of c.matchAll(/\bfrom\s+['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]|^\s*import\s+['"]([^'"]+)['"]/gm)){const s=m[1]||m[2]||m[3];
    if(s.startsWith('.'))continue;
    // v0.210.1: Node built-ins (with or without "node:") are fine on the server and in tests, never in the browser bundle.
    if(isNodeBuiltin(s)){if(/^web\//.test(n))imports.push(n+' imports Node built-in "'+s+'", which does not exist in the browser — use a Web API (for example crypto.randomUUID()) or move this code to the server');continue}
    const pkg=s.startsWith('@')?s.split('/').slice(0,2).join('/'):s.split('/')[0];
    if(!deps?.direct?.[pkg])imports.push(n+' imports "'+s+'" which is not declared in dependencies.json'+(NPM_ALLOW.includes(pkg)?'':' (and it is not on the approved package list — use an approved package or plain code instead)'))}}
  add('DECLARED_IMPORTS',imports.length?'FAIL':'PASS',imports);
  const serverJs=Object.entries(files).filter(([n])=>n.startsWith('server/')).map(([,c])=>c).join('\n');
  add('HEALTH_ENDPOINT',/['"`]\/health['"`]/.test(serverJs)?'PASS':'FAIL',/['"`]\/health['"`]/.test(serverJs)?[]:['server must answer GET /health']);
  const idx=files['web/index.html']||'';const mount=[];
  if(!/id=["']root["']/.test(idx))mount.push('web/index.html needs <div id="root">');if(!/\/assets\/main\.js/.test(idx))mount.push('web/index.html must load /assets/main.js');
  add('FRONTEND_CONTRACT',mount.length?'FAIL':'PASS',mount);
  const migr=Object.keys(files).filter(n=>n.startsWith('migrations/'));const bad=migr.filter(n=>!/^migrations\/\d{3}_[a-z0-9_]+\.sql$/.test(n));
  add('MIGRATION_NAMING',bad.length?'FAIL':'PASS',bad.map(b=>b+' must be named migrations/NNN_name.sql'));
 }else{
  const appPy=Object.entries(files).filter(([n])=>n.startsWith('app/')&&n.endsWith('.py')).map(([,c])=>c).join('\n');
  add('HEALTH_ENDPOINT',/["']\/health["']/.test(appPy)?'PASS':'FAIL',/["']\/health["']/.test(appPy)?[]:['app must answer GET /health']);
  add('SECURITY_MIDDLEWARE',/install_security\s*\(\s*app\s*\)/.test(files['app/main.py']||'')?'PASS':'FAIL',/install_security\s*\(\s*app\s*\)/.test(files['app/main.py']||'')?[]:['app/main.py must call install_security(app)']);
  const imports=[];const stdlib=/^(?:os|sys|re|json|time|datetime|typing|pathlib|sqlite3|uuid|hashlib|hmac|secrets|base64|enum|dataclasses|functools|itertools|collections|contextlib|logging|decimal|math|string|tempfile|asyncio|abc|io|http|textwrap|unittest|zoneinfo|random|statistics|operator|copy|warnings|threading|shutil|csv|html|urllib|email|ipaddress|calendar|traceback|inspect|types|argparse|glob|fnmatch|annotationlib|__future__|app|tests|fastapi|starlette|pydantic|pydantic_settings|sqlalchemy|alembic|psycopg|httpx|pytest|pytest_asyncio|passlib|bcrypt|argon2|jwt|multipart|python_multipart|jinja2|email_validator|dateutil|orjson|anyio|uvicorn)$/;
  const pipName={jwt:'pyjwt',multipart:'python-multipart',python_multipart:'python-multipart',argon2:'argon2-cffi',email_validator:'email-validator',dateutil:'python-dateutil',pydantic_settings:'pydantic-settings',pytest_asyncio:'pytest-asyncio'};
  for(const [n,c] of Object.entries(files)){if(!n.endsWith('.py'))continue;for(const m of c.matchAll(/^\s*(?:from\s+([A-Za-z_][\w]*)|import\s+([A-Za-z_][\w]*))/gm)){const mod=m[1]||m[2];
   if(!stdlib.test(mod))imports.push(n+' imports "'+mod+'" which is not standard library or an approved dependency');
   else{const dep=pipName[mod]||mod.replace(/_/g,'-');if(PIP_ALLOW.includes(dep)&&!deps?.direct?.[dep]&&!['starlette','pydantic','anyio'].includes(dep))imports.push(n+' imports "'+mod+'" — add '+dep+' to dependencies.json')}}}
  add('DECLARED_IMPORTS',imports.length?'FAIL':'PASS',imports);
 }
 add('DEPENDENCY_POLICY',deps?.problems?.length?'FAIL':'PASS',deps?.problems||[]);
 // v0.174: browser flows, seed data, migration lint, auth wiring
 const flows=Object.keys(files).filter(isE2E);
 add('E2E_FLOWS_PRESENT',flows.length?'PASS':e2eRequired?'FAIL':'WARN',flows.length?flows:['Add at least one e2e/*.e2e.mjs browser user flow']);
 const flowBad=[];for(const f of flows){const c=files[f];
  for(const [label,re] of [['imports',/^\s*import\s|\bimport\s*\(|\brequire\s*\(/m],['process/fs access',/\bprocess\.|\bfs\./],['eval',/\beval\s*\(|new\s+Function/],['external URLs',/https?:\/\/(?!(?:tclapp|app|localhost|127\.0\.0\.1)[:/'"`])/]]){const m=re.exec(c);if(m)flowBad.push(f+':'+line(c,m.index)+' uses '+label)}
  if(!/export\s+default\s+async\s+function/.test(c))flowBad.push(f+' must export default async function({page, expect, baseURL})')}
 add('E2E_FLOW_SAFETY',flowBad.length?'FAIL':'PASS',flowBad);
 const seedBad=[];for(const [n,c] of Object.entries(files)){if(!/^seeds\//.test(n))continue;
  const stripped=c.replace(/--[^\n]*/g,'').replace(/'(?:[^']|'')*'/g,"''");
  for(const stmt of stripped.split(';').map(x=>x.trim()).filter(Boolean))if(!/^(?:INSERT\s+INTO|SELECT\s+setval)\b/i.test(stmt))seedBad.push(n+': only INSERT statements are allowed in seed data ("'+stmt.slice(0,50)+'…")')}
 add('SEED_SAFETY',seedBad.length?'FAIL':'PASS',seedBad.slice(0,8));
 const lint=[];for(const [n,c] of Object.entries(files)){if(!/^migrations\//.test(n))continue;
  for(const m of c.matchAll(/ALTER\s+TABLE\s+(\S+)\s+ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?(\S+)[^;,]*\bNOT\s+NULL\b(?![^;,]*\bDEFAULT\b)/gi))lint.push(n+': '+m[1]+'.'+m[2]+' is NOT NULL without DEFAULT — fails on tables that already have rows');
  for(const m of c.matchAll(/CREATE\s+TABLE\s+(?!IF\s+NOT\s+EXISTS)(\S+)/gi))lint.push(n+': CREATE TABLE '+m[1]+' without IF NOT EXISTS');
  for(const m of c.matchAll(/CREATE\s+TABLE[^(]+\(([^;]+)\)\s*;/gi))if(!/PRIMARY\s+KEY/i.test(m[1]))lint.push(n+': a table has no PRIMARY KEY')}
 if(p.runtime==='node')add('MIGRATION_LINT',lint.length?'WARN':'PASS',lint.slice(0,8));
 if(auth&&p.runtime==='node'){const srv=Object.entries(files).filter(([n])=>n.startsWith('server/')).map(([,c])=>c).join('\n');const miss=[];
  if(!/handleAuth\s*\(/.test(srv))miss.push('server must call handleAuth(req,res,url) from ./tcl-auth.mjs');if(!/requireUser\s*\(/.test(srv))miss.push('API routes must call requireUser(req)');
  if(/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:tcl_)?(?:users|sessions)\b/i.test(Object.entries(files).filter(([n])=>n.startsWith('migrations/')).map(([,c])=>c).join('\n')))miss.push('do not create your own users/sessions tables — use the platform auth schema');
  add('AUTH_WIRING',miss.length?'FAIL':'PASS',miss)}
 add('TESTS_PRESENT',Object.keys(files).some(n=>isTest(n,profileId))?'PASS':'FAIL',[]);
 return gates;
}

// ---------------------- Platform-owned runtime sources ----------------------
export const TCL_SECURITY_PY=`# tcl_security.py — platform-owned by TCL Build & Ship Studio. Do not edit.
HEADERS = ${JSON.stringify(SECURITY_HEADERS)}
def install_security(app):
    @app.middleware("http")
    async def _tcl_security_headers(request, call_next):
        response = await call_next(request)
        for k, v in HEADERS.items():
            response.headers.setdefault(k, v)
        return response
    return app
`;
export const BUILD_MJS=`// TCL platform builder: bundles web/src/main.jsx with esbuild. Runs offline in the sandbox.
import fs from 'node:fs';import path from 'node:path';import {createHmac} from 'node:crypto';
const nonce=fs.readFileSync(0,'utf8').trim();const app='/workspace',out='/out';
const emit=(r)=>{const body=JSON.stringify(r);console.log('TCL_VERIFY_RESULT '+Buffer.from(body).toString('base64')+' '+createHmac('sha256',nonce).update(body).digest('hex'));process.exit(0)};
try{
 const esbuild=await import(app+'/node_modules/esbuild/lib/main.js');
 fs.mkdirSync(out+'/assets',{recursive:true});
 const res=await (esbuild.default||esbuild).build({entryPoints:{main:app+'/web/src/main.jsx'},bundle:true,minify:true,format:'esm',target:['es2022'],outdir:out+'/assets',
  jsx:'automatic',loader:{'.svg':'dataurl','.png':'dataurl'},define:{'process.env.NODE_ENV':'"production"'},logLevel:'silent',metafile:true,absWorkingDir:app,nodePaths:[app+'/node_modules']});
 let html=fs.readFileSync(app+'/web/index.html','utf8');fs.writeFileSync(out+'/index.html',html);
 if(fs.existsSync(app+'/web/static'))fs.cpSync(app+'/web/static',out,{recursive:true});
 if(!fs.existsSync(out+'/assets/main.css'))fs.writeFileSync(out+'/assets/main.css','');
 const sizes=Object.fromEntries(Object.entries(res.metafile.outputs).map(([k,v])=>[path.relative(out,path.resolve(app,k)),v.bytes]));
 emit([{gate:'FRONTEND_BUILD',status:'PASS',details:Object.entries(sizes).map(([k,v])=>k+' '+(v/1024).toFixed(1)+' KB')}]);
}catch(e){const errs=(e.errors||[]).map(x=>(x.location?x.location.file.replace(app+'/','')+':'+x.location.line+':'+x.location.column+' ':'')+x.text);
 emit([{gate:'FRONTEND_BUILD',status:'FAIL',details:errs.length?errs.slice(0,12):[String(e.message||e).slice(0,400)]}])}
`;
export const INSTALL_MJS=`// TCL platform dependency installer (npm). The ONLY sandbox stage with registry access.
import fs from 'node:fs';import path from 'node:path';import {spawnSync} from 'node:child_process';import {createHmac} from 'node:crypto';
const cfg=JSON.parse(fs.readFileSync(0,'utf8'));const out='/out';
const emit=r=>{const body=JSON.stringify(r);console.log('TCL_VERIFY_RESULT '+Buffer.from(body).toString('base64')+' '+createHmac('sha256',cfg.nonce).update(body).digest('hex'));process.exit(0)};
const cli=['/usr/local/lib/node_modules/npm/bin/npm-cli.js','/usr/lib/node_modules/npm/bin/npm-cli.js'].find(p=>fs.existsSync(p));
if(!cli)emit({status:'FAIL',details:['npm is not available in the base image']});
for(const f of fs.readdirSync(out))fs.rmSync(path.join(out,f),{recursive:true,force:true});
// Install in tmpfs, then publish node_modules CONTENTS at the volume root so the volume mounts as node_modules.
const work='/tmp/w';fs.mkdirSync(work,{recursive:true});
fs.writeFileSync(work+'/package.json',cfg.manifest);if(cfg.lock)fs.writeFileSync(work+'/package-lock.json',cfg.lock);
const env={PATH:process.env.PATH,HOME:'/tmp',npm_config_cache:'/tmp/npm-cache',npm_config_update_notifier:'false',npm_config_fund:'false',npm_config_registry:cfg.registry};
const args=cfg.lock?['ci','--ignore-scripts','--no-audit','--no-fund']:['install','--ignore-scripts','--no-audit','--no-fund','--package-lock'];
const r=spawnSync(process.execPath,[cli,...args],{cwd:work,env,encoding:'utf8',timeout:540000,maxBuffer:2e7});
if(r.status!==0)emit({status:'FAIL',details:String(r.stderr||r.stdout).split('\\n').filter(l=>/ERR|error/i.test(l)).slice(-10)});
const lock=fs.readFileSync(work+'/package-lock.json','utf8');let audit={status:'NOT_RUN'};
if(cfg.audit){const a=spawnSync(process.execPath,[cli,'audit','--json','--omit=dev'],{cwd:work,env,encoding:'utf8',timeout:120000,maxBuffer:2e7});
 try{const j=JSON.parse(a.stdout);const v=j.metadata?.vulnerabilities||{};audit={status:'RUN',counts:v,advisories:Object.values(j.vulnerabilities||{}).filter(x=>x&&x.name&&['moderate','high','critical'].includes(x.severity)).slice(0,30).map(x=>{const fa=x.fixAvailable;const fix=fa===true?{version:null,major:false}:(fa&&typeof fa==='object'?{version:fa.version||null,major:!!fa.isSemVerMajor}:null);return {name:String(x.name).slice(0,80),severity:x.severity,range:String(x.range||'').slice(0,60),direct:!!x.isDirect,ecosystem:'npm',fix,title:((x.via||[]).map(y=>typeof y==='string'?y:y&&y.title).filter(Boolean)[0]||'').slice(0,160)}})}}
 catch{audit={status:'UNAVAILABLE',details:[String(a.stderr).slice(0,200)]}}}
if(fs.existsSync(work+'/node_modules'))fs.cpSync(work+'/node_modules',out,{recursive:true,verbatimSymlinks:true});
const pkgs=JSON.parse(lock).packages||{};
const resolved=Object.entries(pkgs).filter(([k])=>k.startsWith('node_modules/')).map(([k,v])=>({name:k.replace(/^.*node_modules\\//,''),version:v.version,integrity:v.integrity||null,installScript:!!v.hasInstallScript,optional:!!v.optional}));
emit({status:'PASS',lock,resolved,audit});
`;
export const INSTALL_PY=`# TCL platform dependency installer (pip). The ONLY sandbox stage with registry access.
import json, sys, os, subprocess, hmac, hashlib, base64, shutil, urllib.request
cfg = json.loads(sys.stdin.read()); out = '/out'
def emit(r):
    body = json.dumps(r); print('TCL_VERIFY_RESULT ' + base64.b64encode(body.encode()).decode() + ' ' + hmac.new(cfg['nonce'].encode(), body.encode(), hashlib.sha256).hexdigest()); sys.exit(0)
for f in os.listdir(out):
    p = os.path.join(out, f); shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
req = '/tmp/requirements.txt'; open(req, 'w').write(cfg['lock'] or cfg['manifest'])
args = [sys.executable, '-m', 'pip', 'install', '--disable-pip-version-check', '--no-cache-dir', '--only-binary=:all:', '--target', out + '/site', '--report', '/tmp/report.json', '-r', req, '--index-url', cfg['registry']]
if cfg['lock']: args += ['--require-hashes', '--no-deps']
r = subprocess.run(args, capture_output=True, text=True, timeout=540, env={'PATH': os.environ.get('PATH', ''), 'HOME': '/tmp', 'PIP_NO_INPUT': '1'})
if r.returncode != 0: emit({'status': 'FAIL', 'details': [l for l in (r.stderr or r.stdout).splitlines() if 'ERROR' in l or 'error' in l][-10:]})
rep = json.load(open('/tmp/report.json')); resolved = []; lines = []
for it in rep.get('install', []):
    md = it.get('metadata', {}); h = (it.get('download_info', {}).get('archive_info', {}).get('hashes', {}) or {}).get('sha256')
    resolved.append({'name': md.get('name', '').lower(), 'version': md.get('version'), 'integrity': ('sha256-' + h) if h else None})
    lines.append(md.get('name', '').lower() + '==' + str(md.get('version')) + (' --hash=sha256:' + h if h else ''))
lock = cfg['lock'] or ('\\n'.join(sorted(lines)) + '\\n')
audit = {'status': 'NOT_RUN'}
if cfg.get('audit'):
    try:
        q = {'queries': [{'package': {'name': x['name'], 'ecosystem': 'PyPI'}, 'version': x['version']} for x in resolved]}
        data = json.load(urllib.request.urlopen(urllib.request.Request('https://api.osv.dev/v1/querybatch', json.dumps(q).encode(), {'Content-Type': 'application/json'}), timeout=60))
        hits = [{'name': resolved[i]['name'], 'severity': 'high', 'range': resolved[i]['version'], 'direct': True, 'ecosystem': 'pip', 'fix': None, 'title': ', '.join(v['id'] for v in res.get('vulns', []))[:160]} for i, res in enumerate(data.get('results', [])) if res.get('vulns')]
        audit = {'status': 'RUN', 'counts': {'flagged': len(hits)}, 'advisories': hits[:30], 'source': 'OSV.dev (severity not graded; any hit is reported as high)'}
    except Exception as e:
        audit = {'status': 'UNAVAILABLE', 'details': [str(e)[:200]]}
emit({'status': 'PASS', 'lock': lock, 'resolved': resolved, 'audit': audit})
`;
// Generic in-container verifier for Node profiles. Commands are platform-defined.
export const VERIFY_NODE=`// TCL platform verifier v2 (Node) — runs only inside the isolated container.
import fs from 'node:fs';import path from 'node:path';import http from 'node:http';import {spawn,spawnSync} from 'node:child_process';import {createHmac} from 'node:crypto';
const cfg=JSON.parse(fs.readFileSync(0,'utf8'));const app='/workspace';const results=[];
const add=(gate,status,details=[])=>results.push({gate,status,details:details.slice(0,20).map(x=>String(x).slice(0,400))});
const env={PATH:process.env.PATH,HOME:'/tmp',TMPDIR:'/tmp',NODE_ENV:'test',...cfg.env};
function walk(d,out=[]){for(const e of fs.readdirSync(d,{withFileTypes:true})){if(e.name==='node_modules'||e.name==='public')continue;const p=path.join(d,e.name);if(e.isDirectory())walk(p,out);else out.push(path.relative(app,p).split(path.sep).join('/'))}return out}
const files=walk(app);
const syntax=[];for(const f of files.filter(f=>/\\.m?js$/.test(f)&&!f.startsWith('web/'))){const r=spawnSync(process.execPath,['--check',path.join(app,f)],{encoding:'utf8',timeout:15000,env});if(r.status!==0)syntax.push(f+': '+String(r.stderr).split('\\n').filter(Boolean).slice(0,4).join(' | '))}
add('CONTAINER_SYNTAX',syntax.length?'FAIL':'PASS',syntax);
const tests=files.filter(f=>/^tests\\/[^/]+\\.test\\.mjs$/.test(f));
if(!tests.length)add('UNIT_TESTS','FAIL',['No tests/*.test.mjs files']);
else{const r=spawnSync(process.execPath,['--test','--test-reporter=tap','--test-concurrency=1',...tests],{cwd:app,encoding:'utf8',timeout:180000,maxBuffer:8e6,env});
 const out=String(r.stdout)+String(r.stderr);const pass=+(out.match(/^# pass (\\d+)/m)||[])[1]||0,fail=+(out.match(/^# fail (\\d+)/m)||[])[1]||0;
 const failing=[...out.matchAll(/^not ok \\d+ - (.+)$/gm)].map(m=>'FAILED: '+m[1]);
 const errs=[...out.matchAll(/^\\s+(?:error|message): \\|?-?\\s*['"]?(.+?)['"]?$/gm)].map(m=>m[1]).filter(x=>x.length>3).slice(0,8);
 const at=[...out.matchAll(/(?:file:\\/\\/)?\\/workspace\\/([^\\s:)]+):(\\d+)(?::\\d+)?/g)].map(m=>'AT '+m[1]+':'+m[2]).filter((v,i,a)=>a.indexOf(v)===i&&!v.includes('node_modules')).slice(0,8);
 add('UNIT_TESTS',r.status===0&&pass>0&&fail===0?'PASS':'FAIL',r.error?['Timed out or crashed: '+r.error.message]:[pass+' passed, '+fail+' failed',...failing,...errs,...at]);}
function get(p){return new Promise(res=>{const q=http.request({host:'127.0.0.1',port:18080,path:p,timeout:6000},r=>{let b='';r.on('data',c=>{if(b.length<300000)b+=c});r.on('end',()=>res({status:r.statusCode,headers:r.headers,body:b}))});q.on('error',e=>res({status:0,error:e.message}));q.on('timeout',()=>{q.destroy();res({status:0,error:'timeout'})});q.end()})}
let log='';const child=spawn(process.execPath,[cfg.serverEntry],{cwd:app,env:{...env,NODE_ENV:'production',PORT:'18080'},stdio:['ignore','pipe','pipe']});
child.stdout.on('data',d=>{log=(log+d).slice(-4000)});child.stderr.on('data',d=>{log=(log+d).slice(-4000)});
let h={status:0};for(let i=0;i<60&&h.status!==200;i++){await new Promise(r=>setTimeout(r,250));h=await get('/health');if(child.exitCode!==null)break}
add('STARTUP_HEALTH',h.status===200?'PASS':'FAIL',h.status===200?['GET /health → 200']:['/health did not return 200 (got '+(h.status||h.error)+')',...log.split('\\n').filter(Boolean).slice(-10)]);
if(h.status===200){const pages=cfg.pages||['/'];const bad=[],hdr=[];
 for(const p of pages){const r=await get(p);if(r.status!==200||!/text\\/html/.test(r.headers?.['content-type']||''))bad.push(p+' → '+r.status);
  const x=r.headers||{};if(!x['content-security-policy'])hdr.push(p+' missing CSP');if(x['x-content-type-options']!=='nosniff')hdr.push(p+' missing nosniff');if(!x['referrer-policy'])hdr.push(p+' missing Referrer-Policy')}
 if(cfg.assets)for(const a of cfg.assets){const r=await get(a);if(r.status!==200)bad.push(a+' → '+r.status)}
 add('PAGES_LOAD',bad.length?'FAIL':'PASS',bad.length?bad:[pages.length+' page(s) and '+(cfg.assets||[]).length+' asset(s) load']);
 add('SECURITY_HEADERS',hdr.length?'FAIL':'PASS',hdr);
 const nf=await get('/api/tcl-missing-'+Date.now());add('ERROR_HANDLING',nf.status>=500||nf.status===0?'FAIL':'PASS',['Unknown API path → '+nf.status]);
 if(cfg.apiProbe&&cfg.apiProbe.length){const miss=[],open=[];for(const p of cfg.apiProbe){const r=await get(p);if(r.status===404||r.status===405||r.status>=500||r.status===0)miss.push(p+' → '+(r.status||r.error));if(cfg.auth&&r.status!==401)open.push(p+' → '+r.status+' without signing in')}
  add('API_COVERAGE',miss.length?'FAIL':'PASS',miss.length?miss.map(m=>'Planned endpoint missing or broken: '+m):[cfg.apiProbe.length+' planned endpoint(s) respond']);
  if(cfg.auth){const lr=await new Promise(res=>{const q=http.request({host:'127.0.0.1',port:18080,path:'/api/auth/login',method:'POST',headers:{'content-type':'application/json'}},r=>{r.resume();r.on('end',()=>res(r.statusCode))});q.on('error',()=>res(0));q.end(JSON.stringify({email:'nobody@example.test',password:'wrong-password-123'}))});
   if(lr!==401)open.push('POST /api/auth/login with wrong credentials → '+lr+' (expected 401)');
   add('AUTH_ENFORCED',open.length?'FAIL':'PASS',open.length?open:['All probed API endpoints return 401 without a session; bad credentials are rejected'])}}}
child.kill('SIGKILL');
const body=JSON.stringify(results);console.log('TCL_VERIFY_RESULT '+Buffer.from(body).toString('base64')+' '+createHmac('sha256',cfg.nonce).update(body).digest('hex'));process.exit(0);
`;
export const VERIFY_PY=`# TCL platform verifier (Python) — runs only inside the isolated container.
import json, sys, os, re, subprocess, time, hmac, hashlib, base64, urllib.request, urllib.error, py_compile
cfg = json.loads(sys.stdin.read()); app = '/workspace'; results = []
def add(g, s, d=()): results.append({'gate': g, 'status': s, 'details': [str(x)[:400] for x in list(d)[:20]]})
env = {'PATH': os.environ.get('PATH', ''), 'HOME': '/tmp', 'TMPDIR': '/tmp', 'PYTHONPATH': '/deps/site:' + app, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1', **cfg.get('env', {})}
files = [os.path.relpath(os.path.join(d, f), app) for d, _, fs in os.walk(app) for f in fs]
bad = []
for f in [x for x in files if x.endswith('.py')]:
    try: py_compile.compile(os.path.join(app, f), cfile='/tmp/pyc/' + f + 'c', doraise=True)
    except py_compile.PyCompileError as e: bad.append(f + ': ' + str(e.msg).strip().splitlines()[-1])
add('CONTAINER_SYNTAX', 'FAIL' if bad else 'PASS', bad)
os.makedirs('/tmp/test-data', exist_ok=True)
r = subprocess.run([sys.executable, '-m', 'pytest', '-q', '-p', 'no:cacheprovider', '--tb=short', '-rf', 'tests'], cwd=app, capture_output=True, text=True, timeout=180, env={**env, 'DATA_DIR': '/tmp/test-data'})
out = r.stdout + r.stderr
m = re.search(r'(\\d+) passed', out); f = re.search(r'(\\d+) failed', out); e = re.search(r'(\\d+) error', out)
passed, failed = int(m.group(1)) if m else 0, (int(f.group(1)) if f else 0) + (int(e.group(1)) if e else 0)
det = [str(passed) + ' passed, ' + str(failed) + ' failed'] + ['FAILED: ' + x for x in re.findall(r'^FAILED (.+)$', out, re.M)] + ['ERROR: ' + x for x in re.findall(r'^E\\s+(.+)$', out, re.M)][:8]
det += sorted(set('AT ' + a + ':' + b for a, b in re.findall(r'(?:/workspace/)?((?:app|tests)/[\\w/]+\\.py):(\\d+)', out)))[:8]
add('UNIT_TESTS', 'PASS' if r.returncode == 0 and passed > 0 and failed == 0 else 'FAIL', det)
def get(p):
    try:
        with urllib.request.urlopen('http://127.0.0.1:18080' + p, timeout=6) as res: return res.status, dict(res.headers)
    except urllib.error.HTTPError as ex: return ex.code, dict(ex.headers)
    except Exception as ex: return 0, {'error': str(ex)}
os.makedirs('/tmp/smoke-data', exist_ok=True)
srv = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', '18080'], cwd=app, env={**env, 'DATA_DIR': '/tmp/smoke-data'}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
st = 0
for _ in range(60):
    time.sleep(0.25); st, _h = get('/health')
    if st == 200 or srv.poll() is not None: break
logs = '' if st == 200 else (srv.stdout.read() if srv.poll() is not None else '')
add('STARTUP_HEALTH', 'PASS' if st == 200 else 'FAIL', ['GET /health -> 200'] if st == 200 else ['/health returned ' + str(st)] + logs.splitlines()[-10:])
if st == 200:
    s, h = get('/'); hl = {k.lower(): v for k, v in h.items()}
    add('PAGES_LOAD', 'PASS' if s == 200 and 'text/html' in hl.get('content-type', '') else 'FAIL', ['/ -> ' + str(s)])
    miss = [k for k in ('content-security-policy', 'x-content-type-options', 'referrer-policy') if k not in hl]
    add('SECURITY_HEADERS', 'FAIL' if miss else 'PASS', ['missing ' + k for k in miss])
    s, _ = get('/api/tcl-missing-x'); add('ERROR_HANDLING', 'FAIL' if s >= 500 or s == 0 else 'PASS', ['Unknown API path -> ' + str(s)])
    probe = cfg.get('apiProbe') or []
    if probe:
        miss = [p + ' -> ' + str(get(p)[0]) for p in probe if get(p)[0] in (0, 404, 405) or get(p)[0] >= 500]
        add('API_COVERAGE', 'FAIL' if miss else 'PASS', ['Planned endpoint missing or broken: ' + m for m in miss] or [str(len(probe)) + ' planned endpoint(s) respond'])
srv.kill()
body = json.dumps(results); print('TCL_VERIFY_RESULT ' + base64.b64encode(body.encode()).decode() + ' ' + hmac.new(cfg['nonce'].encode(), body.encode(), hashlib.sha256).hexdigest())
`;
export const MIGRATE_SQL_TABLE='CREATE TABLE IF NOT EXISTS tcl_schema_migrations (name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());';

export function platformFiles(profileId,design,auth=null){
 if(profileId==='react-node-postgres')return {'server/tcl-http.mjs':TCL_HTTP,'web/static/tokens.css':design.css,...(auth?{'server/tcl-auth.mjs':authModule(auth.roles)}:{}),...mediaFiles(design.media,'web/static/')};
 if(profileId==='python-fastapi')return {'app/tcl_security.py':TCL_SECURITY_PY,'app/static/tokens.css':design.css,...mediaFiles(design.media,'app/static/')};
 throw hold('Unknown profile.');
}

// ------------------------------ Docker helpers ------------------------------
/** Candidate files plus platform-owned migrations (e.g. the auth schema). */
export function withPlatformMigrations(files,profileId,auth){return auth&&PROFILES[profileId].services.includes('postgres')?{'migrations/000_tcl_auth.sql':AUTH_MIGRATION,...files}:files}
const HARDEN=['--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=256'];
function writeTree(dir,files){fs.mkdirSync(dir,{recursive:true,mode:0o755});
 for(const [n,c] of Object.entries(files)){const t=path.join(dir,...n.split('/'));const rel=path.relative(dir,t);if(rel.startsWith('..')||path.isAbsolute(rel))throw hold('Path escape '+n);
  fs.mkdirSync(path.dirname(t),{recursive:true,mode:0o755});fs.writeFileSync(t,c,{mode:0o644})}}
function freshDir(root,prefix){if(fs.existsSync(root)&&fs.lstatSync(root).isSymbolicLink())throw hold('Symlinked work directory refused.');fs.mkdirSync(root,{recursive:true,mode:0o700});
 const d=path.join(root,prefix+'-'+randomBytes(6).toString('hex'));fs.mkdirSync(d,{mode:0o755});return d}
function readTree(dir,limit=12_000_000){const out={};let total=0;(function walk(d){for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);
 if(e.isDirectory())walk(p);else{const b=fs.readFileSync(p);total+=b.length;if(total>limit)throw hold('Build output exceeds limit.');out[path.relative(dir,p).split(path.sep).join('/')]=b.toString('base64')}}})(dir);return out}
export const runtimeImage=profileId=>PROFILES[profileId].runtime==='node'?IMAGES.node:IMAGES.python;

export async function readiness({profileId,exec=dockerExec}){
 const ctx=await exec(['context','inspect','--format','{{.Endpoints.docker.Host}}'],{timeoutMs:8000});
 if(ctx.code!==0)return {status:'HOLD',reasonCode:'DOCKER_UNAVAILABLE',reason:'Docker CLI/context unavailable. Start Docker Desktop (Linux containers).'};
 if(!/^(?:npipe:|unix:)\/\//.test(ctx.stdout.trim())||(process.env.DOCKER_HOST&&!/^(?:npipe:|unix:)\/\//.test(process.env.DOCKER_HOST)))return {status:'HOLD',reasonCode:'NONLOCAL_DOCKER',reason:'Remote Docker daemons are refused.'};
 const info=await exec(['info','--format','{{.ServerVersion}}|{{.OSType}}'],{timeoutMs:10000});if(info.code!==0)return {status:'HOLD',reasonCode:'DOCKER_ENGINE_DOWN',reason:'Docker engine is not running.'};
 const needed=[runtimeImage(profileId),...PROFILES[profileId].services.map(s=>IMAGES[s])];const ids={};
 for(const img of needed){const r=await exec(['image','inspect','--format','{{.Id}}',img],{timeoutMs:8000});
  if(r.code!==0||!/^sha256:[a-f0-9]{64}$/.test(r.stdout.trim()))return {status:'HOLD',reasonCode:'IMAGE_MISSING',image:img,reason:`Required image ${img} is not installed. Review it, then run once: docker pull ${img}. The Workbench never pulls images itself.`};
  ids[img]=r.stdout.trim()}
 return {status:'READY',engineVersion:info.stdout.split('|')[0],images:ids};
}
const volName=(projectId,kind,lockSha)=>`tcl-${kind}-${projectId}-${lockSha.slice(0,16)}`;

/** Installs pinned dependencies into a dedicated Docker volume. */
export async function installDependencies({projectId,profileId,deps,lock=null,registry,audit=true,ready,workRoot,exec=dockerExec,timeoutMs=600_000}){
 const p=PROFILES[profileId];const lockKey=sha((lock||'')+deps.manifestSha256);const vol=volName(projectId,p.runtime==='node'?'nm':'py',lockKey);
 const nonce=randomBytes(32).toString('hex');const name='tcl-install-'+randomBytes(8).toString('hex');
 const reg=registry||(p.ecosystem==='npm'?'https://registry.npmjs.org/':'https://pypi.org/simple');
 const cfg={nonce,manifest:deps.manifest,lock,registry:reg,audit};
 const script=p.runtime==='node'?'install.mjs':'install.py';
 const rt=freshDir(workRoot,'install');writeTree(rt,{'install.mjs':INSTALL_MJS,'install.py':INSTALL_PY});
 try{
  await exec(['volume','create','--label','tcl.ship.project='+projectId,vol],{timeoutMs:20000});
  // The volume is owned by root on creation; prime ownership for the non-root user.
  await exec(['run','--rm','--pull=never','--network=none',...HARDEN,'--cap-add=CHOWN','--user=0:0','-v',`${vol}:/out`,ready.images[runtimeImage(profileId)],
   ...(p.runtime==='node'?['node','-e',"require('fs').chownSync('/out',1000,1000)"]:['python','-c',"import os;os.chown('/out',1000,1000)"])],{timeoutMs:60000});
  const args=['run','--rm','-i','--pull=never','--name',name,...HARDEN,'--read-only','--user=1000:1000','--memory=1536m','--cpus=2',
   '--tmpfs=/tmp:rw,nosuid,nodev,size=1024m,mode=1777','-v',`${vol}:/out`,'--mount',`type=bind,source=${rt},target=/tcl,readonly`,
   ...(registry&&/^http:\/\/(?:host\.docker\.internal|172\.17\.0\.1)/.test(registry)?['--add-host=host.docker.internal:host-gateway']:[]),
   ready.images[runtimeImage(profileId)],p.runtime==='node'?'node':'python','/tcl/'+script];
  const r=await exec(args,{input:JSON.stringify(cfg),timeoutMs,cleanup:name});
  const res=parseSigned(r.stdout,nonce);
  if(!res||res.status!=='PASS'){await exec(['volume','rm','-f',vol],{timeoutMs:20000});
   return {status:'FAIL',details:res?.details||[r.timedOut?'Install timed out':'Installer produced no signed result',redact(r.stderr).slice(-500)]}}
  const hi=+(res.audit?.counts?.high||0)+ +(res.audit?.counts?.critical||0)+ +(p.ecosystem==='pip'?(res.audit?.counts?.flagged||0):0);
  return {status:hi?'AUDIT_FAIL':'PASS',volume:vol,lock:res.lock,lockSha256:sha(res.lock),resolved:res.resolved,audit:res.audit,
   installScriptsSkipped:(res.resolved||[]).filter(x=>x.installScript).map(x=>x.name),registry:reg};
 }finally{fs.rmSync(rt,{recursive:true,force:true})}
}

export async function buildFrontend({files,profileId,design,depVolume,ready,workRoot,exec=dockerExec}){
 if(!PROFILES[profileId].build)return {status:'PASS',assets:{},gates:[]};
 const work=freshDir(workRoot,'build'),app=path.join(work,'app'),out=path.join(work,'out'),rt=path.join(work,'rt');
 try{
  writeTree(app,{...files,...platformFiles(profileId,design)});fs.mkdirSync(path.join(app,'node_modules'));fs.mkdirSync(out,{mode:0o777});fs.chmodSync(out,0o777);
  writeTree(rt,{'build.mjs':BUILD_MJS});const nonce=randomBytes(32).toString('hex'),name='tcl-build-'+randomBytes(8).toString('hex');
  const r=await exec(['run','--rm','-i','--pull=never','--name',name,'--network=none','--read-only',...HARDEN,'--user=1000:1000','--memory=1024m','--cpus=2',
   '--tmpfs=/tmp:rw,nosuid,nodev,size=256m,mode=1777','--mount',`type=bind,source=${app},target=/workspace,readonly`,'-v',`${depVolume}:/workspace/node_modules:ro`,
   '--mount',`type=bind,source=${out},target=/out`,'--mount',`type=bind,source=${rt},target=/tcl,readonly`,ready.images[IMAGES.node],'node','/tcl/build.mjs'],{input:nonce+'\n',timeoutMs:240_000,cleanup:name});
  const gates=parseVerifierOutput(r.stdout,nonce);
  if(!gates)return {status:'FAIL',gates:[{gate:'FRONTEND_BUILD',status:'FAIL',details:['Builder produced no signed result',redact(r.stderr).slice(-500)]}],assets:{}};
  const ok=gates.every(g=>g.status==='PASS');
  return {status:ok?'PASS':'FAIL',gates,assets:ok?readTree(out):{}};
 }finally{fs.rmSync(work,{recursive:true,force:true})}
}

// -------------------------- PostgreSQL sidecar ------------------------------
export async function startPostgres({name,network,exec=dockerExec,ready,volume=null,password}){
 const args=['run','-d','--pull=never','--name',name,'--network',network,'--network-alias','db','--read-only',...HARDEN,'--user='+PG_UID,'--memory=512m','--cpus=1',
  '--tmpfs=/var/run/postgresql:rw,nosuid,nodev,mode=1777','--tmpfs=/tmp:rw,nosuid,nodev,mode=1777,size=64m',
  ...(volume?['-v',`${volume}:/var/lib/postgresql/data`]:['--tmpfs=/var/lib/postgresql/data:rw,nosuid,nodev,mode=1777,size=512m']),
  '-e','PGDATA=/var/lib/postgresql/data/pgdata','-e','POSTGRES_USER=app','-e','POSTGRES_DB=app','-e','POSTGRES_PASSWORD='+password,
  '--label','tcl.ship.sidecar=postgres',ready.images[IMAGES.postgres]];
 const r=await exec(args,{timeoutMs:60000});if(r.code!==0)throw hold('PostgreSQL start failed: '+redact(r.stderr).slice(-300));
 for(let i=0;i<80;i++){const q=await exec(['exec',name,'pg_isready','-U','app','-d','app'],{timeoutMs:8000});if(q.code===0){
   // pg_isready can succeed during the init-time restart; confirm with a real query.
   const s=await exec(['exec',name,'psql','-U','app','-d','app','-tAc','SELECT 1'],{timeoutMs:8000});if(s.code===0&&s.stdout.trim()==='1')return {ready:true}}
  await new Promise(r=>setTimeout(r,500))}
 const logs=await exec(['logs','--tail','20',name],{timeoutMs:8000});throw hold('PostgreSQL did not become ready: '+redact(logs.stdout+logs.stderr).slice(-400));
}
/** Applies migrations in order inside the DB container; refuses edited, already-applied files. */
export async function applyMigrations({name,files,exec=dockerExec,destructiveAllowed=false}){
 const migs=Object.keys(files).filter(n=>/^migrations\/\d{3}_[a-z0-9_]+\.sql$/.test(n)).sort();
 const psql=(sql,input)=>exec(['exec','-i',name,'psql','-U','app','-d','app','-v','ON_ERROR_STOP=1','-X','-q',...(sql?['-tAc',sql]:['-f','-'])],{input:input??null,timeoutMs:60000});
 let r=await psql(MIGRATE_SQL_TABLE);if(r.code!==0)return {status:'FAIL',details:['Cannot create migration ledger: '+redact(r.stderr).slice(-200)]};
 r=await psql('SELECT name||\'|\'||sha256 FROM tcl_schema_migrations ORDER BY name');
 const applied=Object.fromEntries(r.stdout.trim().split('\n').filter(Boolean).map(l=>l.split('|')));
 const details=[],newly=[];
 for(const m of migs){const h=sha(files[m]);const key=m.slice('migrations/'.length);
  if(applied[key]){if(applied[key]!==h)return {status:'FAIL',details:[key+' was already applied and has since been edited. Released migrations are immutable — add a new numbered migration.']};continue}
  if(!destructiveAllowed&&/\b(?:DROP\s+(?:TABLE|COLUMN|SCHEMA|DATABASE)|TRUNCATE|ALTER\s+TABLE\s+\S+\s+DROP)\b/i.test(files[m]))return {status:'DESTRUCTIVE',details:[key+' contains a destructive statement (DROP/TRUNCATE) and needs explicit owner approval.'],pending:[key]};
  const body=`BEGIN;\n${files[m]}\n;INSERT INTO tcl_schema_migrations(name,sha256) VALUES ('${key.replace(/'/g,"''")}','${h}');\nCOMMIT;\n`;
  const x=await psql(null,body);
  if(x.code!==0)return {status:'FAIL',details:[key+' failed: '+redact(x.stderr).split('\n').filter(l=>/ERROR|LINE/.test(l)).slice(0,4).join(' | ')||redact(x.stderr).slice(-300)],applied:newly};
  newly.push(key);details.push('applied '+key)}
 return {status:'PASS',details:details.length?details:['no pending migrations'],applied:newly};
}
export function destructiveMigrations(files,appliedNames=[]){
 return Object.keys(files).filter(n=>/^migrations\/\d{3}_[a-z0-9_]+\.sql$/.test(n)&&!appliedNames.includes(n.slice(11))&&/\b(?:DROP\s+(?:TABLE|COLUMN|SCHEMA|DATABASE)|TRUNCATE|ALTER\s+TABLE\s+\S+\s+DROP)\b/i.test(files[n])).map(n=>n.slice(11));
}

// ------------------------------ Verification --------------------------------
export function stageApp(dir,{files,profileId,design,assets,auth=null}){
 writeTree(dir,{...files,...platformFiles(profileId,design,auth)});
 if(PROFILES[profileId].runtime==='node'){fs.mkdirSync(path.join(dir,'node_modules'),{recursive:true});
  for(const [n,b64] of Object.entries(assets||{})){const t=path.join(dir,'public',...n.split('/'));fs.mkdirSync(path.dirname(t),{recursive:true});fs.writeFileSync(t,Buffer.from(b64,'base64'),{mode:0o644})}
  fs.mkdirSync(path.join(dir,'public'),{recursive:true});if(!fs.existsSync(path.join(dir,'public','tokens.css')))fs.writeFileSync(path.join(dir,'public','tokens.css'),design.css,{mode:0o644});
  fs.writeFileSync(path.join(dir,'package.json'),JSON.stringify({name:'tcl-generated-app',private:true,type:'module'},null,2),{mode:0o644});
 }
}
export async function verify({files,profileId,design,assets,depVolume,ready,workRoot,exec=dockerExec,timeoutMs=360_000,auth=null,apiProbe=[]}){
 const p=PROFILES[profileId];const work=freshDir(workRoot,'verify2'),app=path.join(work,'app'),rt=path.join(work,'rt');
 const tag=randomBytes(6).toString('hex'),net='tcl-vnet-'+tag,db='tcl-vdb-'+tag,name='tcl-verify2-'+tag;const pw=randomBytes(18).toString('base64url');
 const gates=[];
 try{
  stageApp(app,{files,profileId,design,assets,auth});writeTree(rt,{'verify.mjs':VERIFY_NODE,'verify.py':VERIFY_PY});
  let netArgs=['--network=none'];const env={};
  if(p.services.includes('postgres')){
   const n=await exec(['network','create','--internal','--label','tcl.ship.verify=1',net],{timeoutMs:20000});if(n.code!==0)throw hold('Could not create isolated network.');
   await startPostgres({name:db,network:net,exec,ready,password:pw});
   const mig=await applyMigrations({name:db,files:withPlatformMigrations(files,profileId,auth),exec,destructiveAllowed:true});gates.push({gate:'DB_MIGRATIONS',status:mig.status==='PASS'?'PASS':'FAIL',details:mig.details});
   if(mig.status!=='PASS')return {status:'FAIL',gates,imageId:ready.images[runtimeImage(profileId)]};
   netArgs=['--network',net];env.DATABASE_URL=`postgres://app:${pw}@db:5432/app`;env.PGSSLMODE='disable';
  }
  const nonce=randomBytes(32).toString('hex');
  const cfg={nonce,env,serverEntry:p.serverEntry,pages:['/'],apiProbe,auth:!!auth,assets:p.build?['/assets/main.js','/assets/main.css','/tokens.css']:[]};
  const args=['run','--rm','-i','--pull=never','--name',name,...netArgs,'--read-only',...HARDEN,'--user=1000:1000','--memory=1024m','--memory-swap=1024m','--cpus=2','--workdir=/workspace',
   '--tmpfs=/tmp:rw,nosuid,nodev,size=256m,mode=1777','--mount',`type=bind,source=${app},target=/workspace,readonly`,
   ...(depVolume?(p.runtime==='node'?['-v',`${depVolume}:/workspace/node_modules:ro`]:['-v',`${depVolume}:/deps:ro`]):[]),
   '--mount',`type=bind,source=${rt},target=/tcl,readonly`,ready.images[runtimeImage(profileId)],p.runtime==='node'?'node':'python',p.runtime==='node'?'/tcl/verify.mjs':'/tcl/verify.py'];
  const started=Date.now();const r=await exec(args,{input:JSON.stringify(cfg),timeoutMs,cleanup:name});
  const res=parseVerifierOutput(r.stdout,nonce);
  if(!res)gates.push({gate:'CONTAINER_RUN',status:'FAIL',details:[r.timedOut?'Verification timed out':'Verifier produced no signed result (exit '+r.code+')',redact(r.stderr).slice(-600)]});
  else gates.push(...res);
  return {status:gates.every(g=>g.status!=='FAIL')?'PASS':'FAIL',gates,durationMs:Date.now()-started,imageId:ready.images[runtimeImage(profileId)]};
 }finally{
  if(p.services.length){await exec(['rm','-f',db],{timeoutMs:20000});await exec(['network','rm',net],{timeoutMs:20000})}
  fs.rmSync(work,{recursive:true,force:true});
 }
}

// ------------------------ Image build, preview, deploy ----------------------
export function dockerfile(profileId,{projectId,revision,digest}){
 if(!/^[a-f0-9]{24}$/.test(projectId)||!Number.isInteger(revision)||!/^[a-f0-9]{64}$/.test(digest))throw hold('Invalid build identity.');
 const p=PROFILES[profileId];
 if(p.runtime==='node')return `# Generated by TCL Build & Ship Studio — platform-owned.
FROM ${IMAGES.node}
LABEL tcl.ship.project="${projectId}" tcl.ship.revision="${revision}" tcl.ship.digest="${digest}"
ENV NODE_ENV=production PORT=8080
WORKDIR /app
COPY app/ /app/
COPY tcl-runtime/ /tcl/
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["node","/tcl/healthcheck.mjs"]
CMD ["node","${p.serverEntry}"]
`;
 return `# Generated by TCL Build & Ship Studio — platform-owned.
FROM ${IMAGES.python}
LABEL tcl.ship.project="${projectId}" tcl.ship.revision="${revision}" tcl.ship.digest="${digest}"
ENV PYTHONPATH=/deps/site:/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data PORT=8080
WORKDIR /app
COPY deps/ /deps/
COPY app/ /app/
COPY --chown=1000:1000 tcl-data/ /data/
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["python","-c","import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=4).status==200 else 1)"]
CMD ["python","-m","uvicorn","app.main:app","--host","0.0.0.0","--port","8080","--proxy-headers"]
`;
}
export async function buildImage({projectId,revision,digest,files,profileId,design,assets,depVolume,ready,buildRoot,exec=dockerExec,tag=null,auth=null}){
 const p=PROFILES[profileId];const ctx=freshDir(buildRoot,`${projectId}-r${revision}`);
 try{
  stageApp(path.join(ctx,'app'),{files,profileId,design,assets,auth});
  writeTree(path.join(ctx,'tcl-runtime'),{'healthcheck.mjs':HEALTHCHECK});writeTree(path.join(ctx,'tcl-data'),{'README.txt':'data\n'});
  fs.writeFileSync(path.join(ctx,'Dockerfile'),dockerfile(profileId,{projectId,revision,digest}),{mode:0o644});
  // Export pinned dependencies from their volume into the build context (offline copy).
  const dest=p.runtime==='node'?path.join(ctx,'app','node_modules'):path.join(ctx,'deps');fs.mkdirSync(dest,{recursive:true,mode:0o777});fs.chmodSync(dest,0o777);
  if(depVolume){const cp=await exec(['run','--rm','--pull=never','--network=none',...HARDEN,'--user=1000:1000','-v',`${depVolume}:/src:ro`,'--mount',`type=bind,source=${dest},target=/dst`,
   ready.images[runtimeImage(profileId)],...(p.runtime==='node'?['node','-e',"require('fs').cpSync('/src','/dst',{recursive:true,verbatimSymlinks:true})"]:['python','-c',"import shutil;shutil.copytree('/src','/dst',dirs_exist_ok=True,symlinks=True)"])],{timeoutMs:300_000});
   if(cp.code!==0)throw hold('Dependency export failed: '+redact(cp.stderr).slice(-300))}
  const image=tag||`tcl-ship-${projectId}:r${revision}`;
  const r=await exec(['build','--pull=false','--network=none','-t',image,ctx],{timeoutMs:600_000});
  if(r.code!==0)throw hold('Image build failed: '+redact(r.stderr).split('\n').filter(Boolean).slice(-4).join(' | ').slice(0,500));
  const id=await exec(['image','inspect','--format','{{.Id}}',image],{timeoutMs:10000});
  return {image,imageId:id.stdout.trim()};
 }finally{fs.rmSync(ctx,{recursive:true,force:true})}
}
async function waitHealthy(port,{fetchFn=globalThis.fetch,attempts=60,delay=500}={}){
 for(let i=0;i<attempts;i++){try{const r=await fetchFn(`http://127.0.0.1:${port}/health`,{signal:AbortSignal.timeout(3000)});if(r.status===200)return true}catch{}await new Promise(r=>setTimeout(r,delay))}
 return false;
}
export const names=(projectId,revision,kind='ship')=>({image:`tcl-ship-${projectId}:r${revision}`,app:`tcl-${kind}-${projectId}-r${revision}`,net:`tcl-${kind}-${projectId}-net`,db:`tcl-${kind}-${projectId}-db`,pgVolume:`tcl-ship-${projectId}-pg`,dataVolume:`tcl-ship-${projectId}-data`});
async function runApp({container,image,port,network,env,dataVolume,exec}){
 await exec(['rm','-f',container],{timeoutMs:20000});
 const r=await exec(['run','-d','--pull=never','--name',container,'--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=64m,mode=1777',...HARDEN,'--memory=512m','--memory-swap=512m','--cpus=1',
  '--user=1000:1000','--restart=unless-stopped','-p',`127.0.0.1:${port}:8080`,...(network?['--network',network]:[]),...(dataVolume?['-v',`${dataVolume}:/data`]:[]),
  ...Object.entries(env||{}).flatMap(([k,v])=>['-e',k+'='+v]),'--label','tcl.ship.app=1',image],{timeoutMs:60000});
 if(r.code!==0)throw hold('App container start failed: '+redact(r.stderr).slice(-300));
}
/** Multi-container deploy: persistent DB (+ migrations) and blue/green app swap with rollback. */
export async function deployFullStack({projectId,revision,previous,port,profileId,files,dbPassword,ready,exec=dockerExec,fetchFn=globalThis.fetch,health={},destructiveAllowed=false,kind='ship',auth=null,bootstrap=null,seeds=false}){
 const p=PROFILES[profileId],n=names(projectId,revision,kind),prev=previous?names(projectId,previous,kind):null;const env={};let migration=null;
 if(p.services.includes('postgres')){
  const net=await exec(['network','inspect',n.net],{timeoutMs:10000});if(net.code!==0)await exec(['network','create','--label','tcl.ship.project='+projectId,n.net],{timeoutMs:20000});
  const state=await exec(['inspect','--format','{{.State.Running}}',n.db],{timeoutMs:8000});
  if(state.stdout.trim()!=='true'){await exec(['rm','-f',n.db],{timeoutMs:20000});
   await startPostgres({name:n.db,network:n.net,exec,ready,volume:kind==='ship'?n.pgVolume:null,password:dbPassword})}
  migration=await applyMigrations({name:n.db,files:withPlatformMigrations(files,profileId,auth),exec,destructiveAllowed});
  if(migration.status!=='PASS')return {status:'HOLD',migration,reason:migration.details.join(' ')};
  if(seeds){const {applySeeds}=await import('./phase174-e2e.mjs');const sd=await applySeeds({name:n.db,files,exec});if(sd.status!=='PASS')return {status:'HOLD',migration,reason:sd.details.join(' ')}}
  env.DATABASE_URL=`postgres://app:${dbPassword}@db:5432/app`;env.PGSSLMODE='disable';
 }
 if(bootstrap)Object.assign(env,{TCL_BOOTSTRAP_ADMIN_EMAIL:bootstrap.email,TCL_BOOTSTRAP_ADMIN_PASSWORD:bootstrap.password,TCL_BOOTSTRAP_MUST_CHANGE:bootstrap.mustChange===false?'0':'1'});
 if(prev)await exec(['stop','-t','10',prev.app],{timeoutMs:30000});
 else if(!(await portFree(port)))throw hold('Port '+port+' on 127.0.0.1 is in use.');
 try{await runApp({container:n.app,image:n.image,port,network:p.services.length?n.net:null,env,dataVolume:p.runtime==='python'&&kind==='ship'?n.dataVolume:null,exec})}
 catch(e){if(prev)await exec(['start',prev.app],{timeoutMs:30000});throw e}
 if(!(await waitHealthy(port,{fetchFn,...health}))){
  const logs=await exec(['logs','--tail','40',n.app],{timeoutMs:10000});await exec(['rm','-f',n.app],{timeoutMs:20000});
  let restored=false;if(prev){const s=await exec(['start',prev.app],{timeoutMs:30000});restored=s.code===0&&await waitHealthy(port,{fetchFn,...health})}
  return {status:prev?(restored?'ROLLED_BACK':'ROLLBACK_UNHEALTHY'):'FAILED',restoredRevision:restored?previous:null,migration,logs:redact(logs.stdout+logs.stderr).split('\n').slice(-25)};
 }
 if(prev)await exec(['rm','-f',prev.app],{timeoutMs:20000});
 return {status:'LIVE',url:`http://127.0.0.1:${port}/`,migration};
}
export async function teardown({projectId,revision,kind,exec=dockerExec,keepData=true}){
 const n=names(projectId,revision,kind);
 await exec(['rm','-f',n.app],{timeoutMs:20000});
 if(kind!=='ship'||!keepData){await exec(['rm','-f',n.db],{timeoutMs:20000});await exec(['network','rm',n.net],{timeoutMs:20000})}
}
export {freshDir,writeTree};
