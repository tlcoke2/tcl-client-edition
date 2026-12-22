import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';

export const RUN_MODES = Object.freeze(['preflight', 'quality', 'docker', 'tec-audit', 'tec-backend-unit', 'tec-frontend-unit', 'security-review']);
export const TEC_BACKEND_TESTS = Object.freeze(['admin-lifecycle.test.cjs', 'customer-admin.test.cjs', 'license-auth-order.test.cjs', 'lims.test.cjs']);
export const TEC_FRONTEND_TESTS = Object.freeze(['userResponses.test.mjs']);
export const SCAN_SKIP = new Set(['.git','node_modules','.venv','venv','dist','build','coverage','.next','out','.cache','.private','tmp','temp','logs','artifacts','evidence','__pycache__']);
const MAX_SCAN_DIRS = 1200;
const NPM_SCRIPT_ORDER = ['typecheck','check','lint','test','test:unit','build'];

export function canonicalDir(p) {
  if (typeof p !== 'string' || !path.isAbsolute(p)) throw new Error('Use an absolute folder path.');
  if (!fs.existsSync(p) || !fs.statSync(p).isDirectory()) throw new Error('Folder does not exist.');
  return fs.realpathSync.native(p);
}

export function isWithin(candidate, root) {
  const rel = path.relative(root, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

export function enforceTrustedRoot(folder, roots) {
  const resolved = canonicalDir(folder);
  const good = roots.some(r => fs.existsSync(r) && isWithin(resolved, canonicalDir(r)));
  if (!good) throw new Error('Folder is outside configured trusted development roots.');
  return resolved;
}

export function isProject(p) {
  return fs.existsSync(path.join(p,'.git')) || fs.existsSync(path.join(p,'package.json'));
}

export function detectTecEpr(dir, data = {}) {
  const name = String(data.name || '').toLowerCase();
  const backend = /^tec[_-]epr[_-]backend/.test(name)
    || (fs.existsSync(path.join(dir,'src','main.js'))
      && fs.existsSync(path.join(dir,'prisma'))
      && fs.existsSync(path.join(dir,'test','license-auth-order.test.cjs')));
  const frontend = /^tec[_-]epr[_-]frontend/.test(name)
    || (fs.existsSync(path.join(dir,'vite.config.ts'))
      && fs.existsSync(path.join(dir,'test','userResponses.test.mjs')));
  return backend ? 'backend' : frontend ? 'frontend' : null;
}

export function projectMeta(dir) {
  let data = {};
  try { data = JSON.parse(fs.readFileSync(path.join(dir,'package.json'),'utf8')); } catch {}
  const scripts = data.scripts && typeof data.scripts === 'object' ? data.scripts : {};
  const available = NPM_SCRIPT_ORDER.filter(k => typeof scripts[k] === 'string');
  return { id: createHash('sha256').update(dir.toLowerCase()).digest('hex').slice(0,16),
    name: data.name || path.basename(dir), path: dir, scripts: available,
    tec: detectTecEpr(dir, data),
    git: fs.existsSync(path.join(dir,'.git')),
    compose: ['compose.yaml','compose.yml','docker-compose.yml','docker-compose.yaml'].some(f => fs.existsSync(path.join(dir,f))) };
}

export function discoverProjects(roots, depth = 3) {
  const seen = new Set(), found = [];
  let checked = 0;
  const walk = (dir, remaining) => {
    if (checked >= MAX_SCAN_DIRS) return;
    checked++;
    let real;
    try { real = fs.realpathSync.native(dir); } catch { return; }
    if (seen.has(real)) return;
    seen.add(real);
    if (isProject(real)) { found.push(real); return; }
    if (remaining <= 0) return;
    let entries;
    try { entries = fs.readdirSync(real, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (checked >= MAX_SCAN_DIRS) break;
      if (!entry.isDirectory() || entry.isSymbolicLink() || SCAN_SKIP.has(entry.name.toLowerCase())) continue;
      walk(path.join(real,entry.name), remaining-1);
    }
  };
  for (const r of roots) if (fs.existsSync(r)) walk(r, depth);
  return { paths: found, inspected: checked, capped: checked >= MAX_SCAN_DIRS };
}

/** Read-only fallback for imported or synthetic Node projects that are not Git
 * repositories. No project scripts or generated code are run in this check.
 */
export function inventoryLocalProject(dir){
  const manifest=path.join(dir,'package.json');
  if(!fs.existsSync(manifest)||fs.lstatSync(manifest).isSymbolicLink()){
    throw new Error('Read-only project inventory requires a regular package.json file.');
  }
  const stats=fs.statSync(manifest);
  if(stats.size>1024*1024||stats.size===0)throw new Error('Invalid package.json size for read-only inventory.');
  const bytes=fs.readFileSync(manifest);
  let packageData;
  try{packageData=JSON.parse(bytes.toString('utf8'));}catch{throw new Error('package.json is not valid JSON; read-only preflight failed.');}
  if(!packageData||typeof packageData!=='object'||Array.isArray(packageData))throw new Error('package.json must be an object.');
  const sourceFolders={};
  for(const folder of ['src','test','tests']){
    const target=path.join(dir,folder);
    if(!fs.existsSync(target)||fs.lstatSync(target).isSymbolicLink()||!fs.statSync(target).isDirectory())continue;
    sourceFolders[folder]=fs.readdirSync(target,{withFileTypes:true}).filter(x=>x.isFile() && /\.(?:js|mjs|cjs|ts|tsx|jsx)$/i.test(x.name)).length;
  }
  return {kind:'READ_ONLY_PROJECT_INVENTORY',gitRepository:false,
    packageName:typeof packageData.name==='string'?packageData.name.slice(0,120):'(unnamed)',
    manifestSha256:createHash('sha256').update(bytes).digest('hex'),
    declaredScripts:Object.keys(packageData.scripts&&typeof packageData.scripts==='object'?packageData.scripts:{}).filter(x=>/^[a-zA-Z0-9:_-]{1,60}$/.test(x)).slice(0,30),
    sourceFileCounts:sourceFolders,
    checksPerformed:['package.json present and parseable','manifest SHA-256','read-only source/test inventory'],
    checksNotPerformed:['Git status/whitespace (not a Git repository)','unit tests','build','security scan'],
    note:'Preflight is read-only metadata validation; it does NOT certify that the application passes tests.'};
}

export function buildPlan(project, mode) {
  if (!RUN_MODES.includes(mode)) throw new Error('Unsupported workflow.');
  if (!project || !project.path) throw new Error('Project missing.');
  const steps = [];
  if (mode === 'security-review') {
    steps.push({name:'Defensive local source security review',kind:'security-review'});
    return steps;
  }
  if (mode === 'tec-audit') {
    if (!project.tec) throw new Error('TEC EPR profile is available only for recognised TEC EPR repositories.');
    steps.push({name:'Read-only TEC EPR source and coverage inventory', kind:'tec-audit'});
    return steps;
  }
  if (mode === 'tec-backend-unit' || mode === 'tec-frontend-unit') {
    const expected = mode === 'tec-backend-unit' ? 'backend' : 'frontend';
    if (project.tec !== expected) throw new Error(`TEC EPR ${expected} profile is not available for this repository.`);
    const required = mode === 'tec-backend-unit' ? TEC_BACKEND_TESTS : TEC_FRONTEND_TESTS;
    const missing = required.filter(f => !fs.existsSync(path.join(project.path, 'test', f)));
    if (missing.length) throw new Error('Required TEC EPR unit tests missing (HOLD): ' + missing.join(', '));
    for (const file of required) steps.push({name:`Synthetic unit: ${file}`,command:'node',args:['--test',`test/${file}`], synthetic:true});
    return steps;
  }
  if (mode === 'preflight' || mode === 'quality') {
    if(mode === 'preflight' && !project.git)steps.push({name:'Read-only project inventory (no Git repository)',kind:'project-inventory'});
    if (project.git) {
      steps.push({name:'Git status', command:'git', args:['status','--short']});
      steps.push({name:'Check unstaged whitespace', command:'git', args:['diff','--check']});
      steps.push({name:'Check staged whitespace', command:'git', args:['diff','--cached','--check']});
    }
    if (mode === 'quality') {
      // No automatic dependency installation or destructive formatting.
      for (const script of NPM_SCRIPT_ORDER) {
        if (project.scripts.includes(script) && !(script === 'check' && project.scripts.includes('typecheck')))
          steps.push({name:`npm run ${script}`, command:'npm', args:['run',script]});
      }
    }
  }
  if (mode === 'docker') {
    if (!project.compose) throw new Error('This project has no root Compose file.');
    steps.push({name:'Validate Docker Compose configuration',command:'docker',args:['compose','config','--quiet']});
    steps.push({name:'Inspect existing containers (no start)',command:'docker',args:['compose','ps']});
  }
  if (!steps.length) throw new Error('No applicable checks are available for this project.');
  return steps;
}

export function redact(value, secrets = []) {
  let s = String(value);
  for (const secret of secrets) if (secret && secret.length >= 8) s = s.split(secret).join('[REDACTED]');
  return s
    .replace(/(Authorization\s*:\s*Bearer\s+)[^\s"']+/gi,'$1[REDACTED]')
    .replace(/(\b(?:password|passwd|client_secret|access_token|api_key|token)\s*[=:]\s*)[^\s"',;]+/gi,'$1[REDACTED]')
    .replace(/\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,'[REDACTED]');
}

export function makeCommand(step) {
  // npm is a .cmd wrapper on Windows. The only npm arguments permitted are built-in script names.
  if (step.command === 'npm' && os.platform() === 'win32') {
    if (step.args.length !== 2 || step.args[0] !== 'run' || !NPM_SCRIPT_ORDER.includes(step.args[1])) throw new Error('Blocked npm command');
    return {file:'cmd.exe', args:['/d','/s','/c',`npm run ${step.args[1]}`]};
  }
  return {file:step.command, args:step.args};
}

/** Clear common production credentials from the child environment before running allowlisted local tests.
 * Test source is still trusted code; not a sandbox, and local .env files are NOT intercepted. */
export function syntheticTestEnv(env) {
  const sanitized = { ...env };
  for (const key of Object.keys(sanitized)) {
    if (/^(DATABASE_URL|DIRECT_URL|SHADOW_DATABASE_URL|PGHOST|PGPORT|PGUSER|PGPASSWORD|PGDATABASE|AWS_.*|R2_.*|RAILWAY_.*|STRIPE_.*|SMTP_.*|JWT_SECRET|LICENSE_.*|.*(?:_SECRET|_PRIVATE_KEY|_API_KEY|_TOKEN))$/i.test(key)) delete sanitized[key];
  }
  sanitized.NODE_ENV = 'test';
  sanitized.TCL_SYNTHETIC_ONLY = '1';
  return sanitized;
}

// Phase 34: static dashboard HTTP-route contract shared with the server and tests.
export const DASHBOARD_ASSETS=Object.freeze([
 '/index.html','/styles.css','/qr.js','/admin.js','/simple.js','/app.js','/studio.js','/fullstack.js',
 '/repository-review.js','/intelligence.js','/mission-desk.js','/web-platform.js',
 '/design-copilot.js','/orchestrator.js','/professional.js','/marketplace.js','/agent-team.js','/coding-agent.js','/unified-ai.js','/engineering-chat.js','/autonomy.js','/autocoder.js','/polyglot.js','/ship-studio.js',
 '/react-starter-preview-midnight.css','/react-starter-preview-ocean.css',
 '/react-starter-preview-emerald.css','/react-starter-preview-sunset.css'
]);
export const DASHBOARD_ASSET_SET=new Set(DASHBOARD_ASSETS);
export function dashboardAssetContract(publicRoot){
 const htmlPath=path.join(publicRoot,'index.html');
 const checks=[];
 const html=fs.readFileSync(htmlPath,'utf8');
 const routes=[...html.matchAll(/<(?:script\b[^>]*\bsrc|link\b[^>]*\bhref)=["'](\/[^"'?#]+)["']/gi)].map(m=>m[1]);
 const references=[...new Set(routes)];
 for(const route of references){
  const allowed=DASHBOARD_ASSET_SET.has(route);
  const disk=allowed?path.join(publicRoot,route.slice(1)):null;
  const present=Boolean(disk&&fs.existsSync(disk)&&fs.statSync(disk).isFile());
  checks.push({route,allowed,present});
 }
 for(const route of DASHBOARD_ASSETS){
  if(route==='/index.html')continue; // Entrypoint is requested as /, not referenced by the HTML itself.
  if(!references.includes(route))checks.push({route,allowed:true,present:fs.existsSync(path.join(publicRoot,route.slice(1))),referenced:false});
 }
 const errors=checks.filter(c=>!c.allowed||!c.present||c.referenced===false);
 return {ok:errors.length===0,checks,errors:errors.map(({route,allowed,present,referenced})=>({route,reason:!allowed?'NOT_ALLOWLISTED':!present?'NOT_FOUND':referenced===false?'NOT_REFERENCED':'UNKNOWN'})),assetCount:references.length};
}
export function requireDashboardAssets(publicRoot){
 const check=dashboardAssetContract(publicRoot);
 if(!check.ok)throw Error('DASHBOARD_ASSET_HOLD: '+check.errors.map(e=>e.route+' '+e.reason).join('; '));
 return check;
}
export function servedAssetName(route){return DASHBOARD_ASSET_SET.has(route)?route.slice(1):null;}
