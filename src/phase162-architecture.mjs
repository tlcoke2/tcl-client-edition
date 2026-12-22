/** TCL v0.162.0 — Phases 152–153: architecture stage and chunked multi-file generation.
 * A reviewed architecture (modules, file plan, database schema, API, pages) is
 * produced deterministically from the spec, optionally refined by the routed
 * architecture model, approved by the owner, and then used to generate code in
 * ordered batches with interface contracts — so smaller local models can build
 * larger applications without exceeding their context window.
 */
import {createHash} from 'node:crypto';
import {PROFILES,validatePath} from './phase162-runtime.mjs';
const sha=t=>createHash('sha256').update(t).digest('hex');
const hold=(message,statusCode=422)=>Object.assign(new Error(message),{statusCode});
const clean=(v,n)=>String(v??'').replace(/[\u0000-\u001f\u007f]/g,' ').trim().slice(0,n);
const plural=n=>/(s|x|ch|sh)$/.test(n)?n+'es':/[^aeiou]y$/.test(n)?n.slice(0,-1)+'ies':n+'s';
const pascal=n=>n.replace(/(^|_)([a-z])/g,(m,a,b)=>b.toUpperCase());
const SQL_TYPES={text:'text',longtext:'text',email:'text',number:'integer',money:'numeric(12,2)',date:'date',time:'time',choice:'text',boolean:'boolean'};
export const GROUPS=Object.freeze(['foundation','backend','frontend','tests']);

export function deterministicArchitecture(spec,profileId){
 const p=PROFILES[profileId];if(!p)throw hold('Architecture is only used for full-stack profiles.',400);
 const entities=spec.entities.length?spec.entities:[{name:'item',fields:[{name:'name',type:'text'},{name:'notes',type:'longtext'}]}];
 const tables=entities.map(e=>({name:plural(e.name),columns:[
  {name:'id',type:p.runtime==='node'?'bigserial':'integer',constraints:'primary key'},
  ...e.fields.map((f,i)=>({name:f.name.toLowerCase(),type:SQL_TYPES[f.type]||'text',constraints:i===0?'not null':''})),
  {name:'created_at',type:p.runtime==='node'?'timestamptz':'text',constraints:p.runtime==='node'?'not null default now()':'not null'},
  {name:'updated_at',type:p.runtime==='node'?'timestamptz':'text',constraints:p.runtime==='node'?'not null default now()':'not null'}]}));
 const api=[{method:'GET',path:'/health',purpose:'Liveness and database check'}];
 for(const t of tables)api.push({method:'GET',path:`/api/${t.name}`,purpose:'List (supports ?q= search)'},{method:'POST',path:`/api/${t.name}`,purpose:'Create with validation'},
  {method:'GET',path:`/api/${t.name}/{id}`,purpose:'Read one'},{method:'PUT',path:`/api/${t.name}/{id}`,purpose:'Update with validation'},{method:'DELETE',path:`/api/${t.name}/{id}`,purpose:'Delete'});
 const files=[];const f=(path,purpose,group)=>files.push({path,purpose,group});
 f('dependencies.json','Approved dependency declarations','foundation');f('README.md','How to run, API reference and data model','tests');
 if(p.runtime==='node'){
  f('migrations/001_init.sql','Create tables '+tables.map(t=>t.name).join(', ')+' with constraints and indexes','foundation');
  f('server/db.mjs','PostgreSQL pool from DATABASE_URL and query helper','foundation');
  f('server/lib/validation.mjs','Reusable input validators returning clean values or throwing HttpError(400)','foundation');
  for(const t of tables)f(`server/routes/${t.name}.mjs`,`CRUD handlers for /api/${t.name} using parameterised SQL`,'backend');
  f('server/server.mjs','createServer(): routing, /health with DB check, API dispatch, static frontend with SPA fallback','backend');
  f('web/index.html','HTML shell with #root, tokens.css, /assets/main.css and /assets/main.js','frontend');
  f('web/src/main.jsx','React entry: createRoot, imports App and styles.css','frontend');
  f('web/src/api.js','fetch helpers for every API endpoint with error handling','frontend');
  f('web/src/App.jsx','Application shell, navigation between pages, layout','frontend');
  f('web/src/components/Dashboard.jsx','Overview with counts and recent records','frontend');
  for(const e of entities)f(`web/src/components/${pascal(e.name)}Page.jsx`,`List, search, create, edit and delete ${plural(e.name)} with form validation and states`,'frontend');
  f('web/src/styles.css','Modern responsive styles using tokens.css variables','frontend');
  if(spec.auth?.enabled){f('web/src/components/LoginPage.jsx','Sign-in form and forced password change using /api/auth','frontend');
   f('web/src/components/UsersPage.jsx','Admin-only user management: list, invite with role, change role, deactivate','frontend');
   f('tests/auth.test.mjs','401 without session, viewer cannot write (403), admin can list users','tests')}
  f('seeds/001_demo_data.sql','Realistic demo rows for previews and browser tests (INSERT statements only)','foundation');
  f('tests/health.test.mjs','Health endpoint and unknown-route tests','tests');
  for(const t of tables)f(`tests/${t.name}.test.mjs`,`API tests for ${t.name}: create, list, update, delete, validation errors, 404s`,'tests');
 }else{
  f('app/__init__.py','Package marker','foundation');f('app/db.py','SQLite connection helper using DATA_DIR and table creation','foundation');
  f('app/schemas.py','Pydantic request/response models with validation','foundation');
  f('app/routes/__init__.py','Package marker','backend');
  for(const t of tables)f(`app/routes/${t.name}.py`,`APIRouter for /api/${t.name} CRUD with parameterised SQL`,'backend');
  f('app/main.py','FastAPI app factory, install_security, routers, /health, static UI mount','backend');
  f('app/static/index.html','Single-page UI shell loading tokens.css, styles.css and app.js','frontend');
  f('app/static/app.js','UI logic: list, search, create, edit, delete using fetch and textContent','frontend');
  f('app/static/styles.css','Modern responsive styles using tokens.css variables','frontend');
  f('tests/__init__.py','Package marker','tests');f('tests/conftest.py','Fixture creating a TestClient with an isolated temporary DATA_DIR','tests');
  f('tests/test_health.py','Health endpoint tests','tests');
  for(const t of tables)f(`tests/test_${t.name}.py`,`API tests for ${t.name}: create, list, update, delete, validation errors, 404s`,'tests');
 }
 const main=entities[0];
 f(`e2e/${plural(main.name)}.e2e.mjs`,`Browser flow: ${spec.auth?.enabled?'already signed in as admin; ':''}open the ${plural(main.name)} page, create a ${main.name} through the form, see it listed, edit it and delete it`,'tests');
 f('e2e/navigation.e2e.mjs','Browser flow: every navigation item opens its page with a visible heading and no error message','tests');
 return finalizeArchitecture({schema:'TCL_ARCH_V1',profile:profileId,summary:`${p.label}: ${tables.length} table(s), ${api.length} endpoint(s), ${files.length} files.`,
  modules:p.runtime==='node'?['PostgreSQL schema & migrations','Node.js REST API','React single-page frontend','Automated API tests']:['SQLite data layer','FastAPI REST API','Static UI','pytest suite'],
  database:{engine:p.runtime==='node'?'PostgreSQL 17':'SQLite',tables},api,pages:spec.pages.map(x=>x.name),files},profileId);
}
export function finalizeArchitecture(a,profileId){
 const n=normalizeArchitecture(a,profileId);n.architectureSha256=sha(JSON.stringify({...n,architectureSha256:undefined}));return n;
}
export function normalizeArchitecture(a,profileId){
 if(!a||typeof a!=='object')throw hold('Invalid architecture.');
 const files=[],seen=new Set();
 for(const f of (Array.isArray(a.files)?a.files:[]).slice(0,80)){const path=validatePath(f?.path,profileId);if(seen.has(path))continue;seen.add(path);
  files.push({path,purpose:clean(f.purpose,240),group:GROUPS.includes(f.group)?f.group:'backend'})}
 for(const r of PROFILES[profileId].required)if(!seen.has(r))throw hold('Architecture is missing required file '+r);
 const tables=(Array.isArray(a.database?.tables)?a.database.tables:[]).slice(0,20).map(t=>({name:clean(t?.name,40).toLowerCase().replace(/[^a-z0-9_]/g,''),
  columns:(Array.isArray(t?.columns)?t.columns:[]).slice(0,30).map(c=>({name:clean(c?.name,40).toLowerCase().replace(/[^a-z0-9_]/g,''),type:clean(c?.type,40).replace(/[^a-z0-9(), ]/gi,''),constraints:clean(c?.constraints,120).replace(/[;'"\\]/g,'')})).filter(c=>c.name)})).filter(t=>t.name);
 const api=(Array.isArray(a.api)?a.api:[]).slice(0,80).map(x=>({method:['GET','POST','PUT','PATCH','DELETE'].includes(x?.method)?x.method:'GET',path:clean(x?.path,120).replace(/[^A-Za-z0-9_/{}:.-]/g,''),purpose:clean(x?.purpose,200)})).filter(x=>x.path.startsWith('/'));
 return {schema:'TCL_ARCH_V1',profile:profileId,summary:clean(a.summary,400),modules:(Array.isArray(a.modules)?a.modules:[]).slice(0,12).map(m=>clean(m,120)).filter(Boolean),
  database:{engine:clean(a.database?.engine,40),tables},api,pages:(Array.isArray(a.pages)?a.pages:[]).slice(0,20).map(x=>clean(x,60)),files};
}
export function architecturePrompt(spec,draft,profileId){
 return {system:`You are a principal software architect. Improve the draft architecture for the approved specification. Keep the same JSON shape: {"summary","modules":[...],"database":{"engine","tables":[{"name","columns":[{"name","type","constraints"}]}]},"api":[{"method","path","purpose"}],"pages":[...],"files":[{"path","purpose","group"}]}. Groups are foundation, backend, frontend, tests. Keep every required file: ${PROFILES[profileId].required.join(', ')}. Use only the file layout and stack described here:\n${PROFILES[profileId].rules}\nReply with ONLY the JSON object.`,
  user:'SPECIFICATION:\n'+JSON.stringify({...spec,specSha256:undefined},null,1)+'\n\nDRAFT ARCHITECTURE:\n'+JSON.stringify({...draft,architectureSha256:undefined},null,1)};
}
/** Ordered generation batches. Cloud or small plans use a single pass. */
export function batches(arch,{single=false,maxFiles=7}={}){
 if(single)return [{group:'all',files:arch.files.map(f=>f.path)}];
 const out=[];for(const g of GROUPS){const list=arch.files.filter(f=>f.group===g).map(f=>f.path);for(let i=0;i<list.length;i+=maxFiles)out.push({group:g,files:list.slice(i,i+maxFiles)})}
 return out;
}
/** Compact interface summary of already-generated files (exports, routes, tables, components). */
export function contracts(files,{fullUnder=1800}={}){
 const lines=[];
 for(const [n,c] of Object.entries(files).sort()){
  if(c.length<=fullUnder&&!/\.(md|txt)$/.test(n)){lines.push(`--- ${n} (full) ---\n${c}`);continue}
  const sig=[];
  for(const m of c.matchAll(/^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function\s*\*?\s*\w*\s*\([^)]*\)|const\s+\w+|class\s+\w+|\{[^}]*\})/gm))sig.push(m[0].trim());
  for(const m of c.matchAll(/^\s*(?:async\s+)?def\s+\w+\([^)]*\)|^\s*class\s+\w+[^:]*:|^\s*@(?:router|app)\.(?:get|post|put|patch|delete)\([^)]*\)/gm))sig.push(m[0].trim());
  for(const m of c.matchAll(/CREATE TABLE[^;(]+\([^;]+?\);/gis))sig.push(m[0].replace(/\s+/g,' ').slice(0,400));
  for(const m of c.matchAll(/['"`](\/api\/[^'"`\s]*)['"`]/g))sig.push('route '+m[1]);
  lines.push(`--- ${n} (interface) ---\n${[...new Set(sig)].slice(0,40).join('\n')||'(no exports)'}`);
 }
 return lines.join('\n');
}
