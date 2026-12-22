/** TCL Phases 49–51: reviewed synthetic blueprint -> separately exported authenticated SQLite prototype.
 * Neither the AI nor the workbench executes user code; the local standalone template
 * and the test suite are checked before export. Never overlays an existing project.
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {validateSpec} from './fullstack-lab.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
const source=path.dirname(fileURLToPath(import.meta.url));
const program=fs.readFileSync(path.join(source,'phase51-local-api.mjs'),'utf8');
const smoke=fs.readFileSync(path.join(source,'phase51-generated-smoke.mjs'),'utf8');
const html=`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>TCL Synthetic Local Application</title><link rel="stylesheet" href="/styles.css"><script defer src="/app.js"></script></head>
<body><header><small>THUEMAN COKE LIMITED • LOCAL DEVELOPMENT</small><h1 id="appTitle">Synthetic full-stack application</h1><p>Local Node API • SQLite persistence • password-gated prototype</p></header>
<main><section class="card" id="loginPanel"><h2>Local administrator sign-in</h2><form id="loginForm"><label>Administrator password<input type="password" id="password" autocomplete="current-password" required></label><button type="submit">Sign in locally</button></form></section>
<section class="card" id="appPanel" hidden><div class="toolbar"><h2 id="entityHeading">Records</h2><button type="button" id="logout">Sign out</button></div><nav id="modules" aria-label="Synthetic modules"></nav><form id="addForm"><div id="fields" class="fields"></div><button type="submit">Add synthetic record</button></form><h3>Saved synthetic records</h3><div id="records"></div></section><p id="status" role="status" aria-live="polite"></p><p class="notice">Demonstration only. Do not enter patient, customer, payment or other sensitive information. Not a production identity provider.</p></main></body></html>`;
const css=`:root{font:16px system-ui,Segoe UI,sans-serif;background:#edf3f7;color:#163048}*{box-sizing:border-box}body{margin:0}header{padding:36px 6vw;background:#10253c;color:#f2fffa}header small{letter-spacing:.15em;color:#8fe7d5}header h1{font-size:clamp(1.65rem,3vw,2.8rem);margin:12px 0 2px}header p{opacity:.8}main{max-width:1050px;margin:28px auto;padding:0 20px}.card{background:white;padding:26px;border-radius:15px;margin:16px 0;box-shadow:0 6px 34px #16304819}.toolbar{display:flex;justify-content:space-between;align-items:center;gap:12px}button{border:0;background:#087c79;color:white;border-radius:8px;padding:11px 17px;font:inherit;cursor:pointer;margin:3px}button:focus-visible,input:focus-visible{outline:3px solid #ffa238;outline-offset:2px}label{display:grid;gap:6px;margin:15px 0;font-size:.92rem;font-weight:600}input{padding:11px;border:1px solid #afc4d3;border-radius:8px;font:inherit;width:100%}input[type=checkbox]{width:30px}nav{display:flex;gap:8px;flex-wrap:wrap;margin:15px 0}.fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.record{border:1px solid #c3d4e0;border-radius:8px;margin:10px 0;padding:12px}.record p{overflow-wrap:anywhere}.record button{background:#a83d42}.notice{color:#556b7c;font-size:.86rem;line-height:1.5}#status{color:#24665e;min-height:1em}@media(max-width:700px){.fields{grid-template-columns:1fr}.card{padding:15px}}`;
const client=`/* Local authenticated synthetic records UI. No remote dependencies or innerHTML. */
(()=>{'use strict';const $=id=>document.getElementById(id);let spec,active;
async function api(route,method='GET',body){const response=await fetch(route,{method,credentials:'same-origin',cache:'no-store',headers:{...(method!=='GET'?{'X-TCL-Action':'1'}:{}),...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined});const result=await response.json();if(!response.ok)throw Error(result.error||'Request rejected');return result}
function status(text){$('status').textContent=String(text)}
function show(auth){$('loginPanel').hidden=auth;$('appPanel').hidden=!auth;if(!auth){spec=undefined;active=undefined;$('records').replaceChildren()}}
async function refresh(){const box=$('records');box.replaceChildren();try{const items=await api('/api/'+active.name);if(!items.length){box.textContent='No synthetic records';return}for(const row of items){const div=document.createElement('article');div.className='record';for(const f of active.fields){const p=document.createElement('p');p.textContent=f.label+': '+String(row[f.name]??'');div.append(p)}const del=document.createElement('button');del.type='button';del.textContent='Remove';del.addEventListener('click',async()=>{try{await api('/api/'+active.name+'/'+encodeURIComponent(row.id),'DELETE');await refresh()}catch(e){status(e.message)}});div.append(del);box.append(div)}}catch(e){status(e.message)}}
async function choose(e){active=e;$('entityHeading').textContent=e.label;const form=$('fields');form.replaceChildren();for(const f of e.fields){const lab=document.createElement('label');lab.textContent=f.label;const input=document.createElement('input');input.name=f.name;input.required=f.required;input.type=f.type==='number'?'number':f.type==='date'?'date':f.type==='boolean'?'checkbox':'text';if(input.type==='number')input.step='any';if(input.type==='text')input.maxLength=140;lab.append(input);form.append(lab)}await refresh()}
async function boot(){spec=(await api('/api/schema')).spec;$('appTitle').textContent=spec.title;const nav=$('modules');nav.replaceChildren();for(const entity of spec.entities){const b=document.createElement('button');b.type='button';b.textContent=entity.label;b.addEventListener('click',()=>void choose(entity).catch(e=>status(e.message)));nav.append(b)}show(true);await choose(spec.entities[0]);status('Authenticated local synthetic prototype. No cloud deployment.')}
$('loginForm').addEventListener('submit',async e=>{e.preventDefault();try{const password=$('password').value;await api('/api/login','POST',{password});$('password').value='';await boot()}catch(err){status('Sign-in failed: '+err.message)}});
$('logout').addEventListener('click',async()=>{try{await api('/api/logout','POST')}catch{}show(false);status('Signed out')});
$('addForm').addEventListener('submit',async e=>{e.preventDefault();try{const data={};for(const field of active.fields){const input=$('addForm').elements.namedItem(field.name);if(field.type==='boolean')data[field.name]=input.checked;else if(input.value!=='')data[field.name]=field.type==='number'?Number(input.value):input.value}await api('/api/'+active.name,'POST',data);$('addForm').reset();await refresh();status('Synthetic record saved locally')}catch(err){status('HOLD: '+err.message)}});
api('/api/session').then(r=>{if(r.authenticated)return boot();show(false)}).catch(e=>status(e.message));
})();`;
const readme=`# TCL Phases 49–51: Authenticated SQLite synthetic prototype

This is a deliberately constrained OFFLINE DEMONSTRATOR, not a production-grade application, EPR, customer system, or certified security design. **Do not enter real personal or sensitive data.** It uses a validated Full-Stack Lab blueprint and fixed source templates. No npm packages, internet, cloud credentials, deployments or modifications to existing repositories.

## Windows 11 local start

Requires Node.js 22.16+ with experimental built-in SQLite support. Open PowerShell in the exported folder:

\`\`\`powershell
$secure = Read-Host 'Enter a strong local demonstration password (12+ characters)' -AsSecureString
$env:TCL_DEMO_ADMIN_PASSWORD = [System.Net.NetworkCredential]::new('', $secure).Password
node --experimental-sqlite server.mjs
Remove-Item Env:TCL_DEMO_ADMIN_PASSWORD
\`\`\`

Browse to http://127.0.0.1:8810. To run tests: \`node --experimental-sqlite --test test/api.test.mjs\`.

## Boundaries

- Node.js built-in HTTP server binds only to 127.0.0.1. No default password. Cookie sessions expire after 8 hours and are invalidated on restart. Local action headers and origin checks reduce cross-origin risks. The environment password is not stored by this demo.
- SQLite records are saved in \`data/records.sqlite\`; test data is deliberately synthetic. Backups, migration policy, multifactor authentication, TLS termination, user provisioning, encryption at rest, HA, and security review are OUT OF SCOPE. Use an enterprise authentication framework before considering real users.
- Allowed API operations: GET list, POST create and DELETE by id with prepared SQL statements and checked JSON fields. Max 100 records per page. Do not expose this demo beyond loopback. Original Full-Stack Lab plans and source projects remain unchanged.
- SHA-256 hashes of shipped source/test/docs are recorded in \`MANIFEST-SHA256.json\`. Recompute and compare files independently before delivery. Do not modify tests to force a pass.
`;
export function secureProjectFiles(raw){
 const spec=validateSpec(raw);
 return {'package.json':JSON.stringify({name:'tcl-synthetic-sqlite-fullstack',version:'0.51.0',private:true,type:'module',engines:{node:'>=22.16'},scripts:{start:'node --experimental-sqlite server.mjs',test:'node --experimental-sqlite --test test/api.test.mjs'}},null,2)+'\n','spec.json':JSON.stringify(spec,null,2)+'\n','index.html':html,'styles.css':css,'app.js':client,'server.mjs':program,'test/api.test.mjs':smoke,'README.md':readme};
}
function writeFiles(root,files){for(const [name,content] of Object.entries(files)){const dest=path.join(root,...name.split('/'));fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,content,{flag:'wx',mode:0o600})}}
function sanitizeEnvironment(){return {PATH:process.env.PATH||'',SystemRoot:process.env.SystemRoot||'',TEMP:os.tmpdir(),TMP:os.tmpdir(),HOME:os.tmpdir(),USERPROFILE:os.tmpdir(),NODE_OPTIONS:''}}
export function testSecureScaffold(raw,{timeout=45000}={}){
 const files=secureProjectFiles(raw),temp=fs.mkdtempSync(path.join(os.tmpdir(),'tcl-p51-qa-'));
 try{writeFiles(temp,files);const result=spawnSync(process.execPath,['--experimental-sqlite','--test','test/api.test.mjs'],{cwd:temp,encoding:'utf8',windowsHide:true,timeout,maxBuffer:500_000,env:sanitizeEnvironment()});
  if(result.error||result.status!==0)throw Error('Phase51 synthetic full-stack acceptance HOLD: '+String(result.error?.message||result.stderr||result.stdout).slice(0,800));
  return {result:'PASS',scope:'OFFLINE_SYNTHETIC_SQLITE_AUTH_CRUD_TEST_ONLY',tests:2,sourceFiles:Object.keys(files).length};
 }finally{fs.rmSync(temp,{recursive:true,force:true})}
}
export function exportSecureScaffold({spec,id,version,root}){
 if(!/^[a-f0-9]{24}$/.test(id)||!Number.isInteger(version)||version<1||version>100||typeof root!=='string')throw Error('Invalid reviewed blueprint export');
 const files=secureProjectFiles(spec);
 if(!fs.existsSync(root)||!fs.statSync(root).isDirectory()||fs.lstatSync(root).isSymbolicLink())throw Error('Trusted root not available');
 // Test before creating any exported application directory.
 const qa=testSecureScaffold(spec);
 const dest=path.join(fs.realpathSync(root),`tcl-synthetic-sqlite-${id.slice(0,8)}-v${version}`);
 if(fs.existsSync(dest))throw Error('Separate synthetic export already exists; no overwrite permitted');
 fs.mkdirSync(dest,{mode:0o700});
 try{writeFiles(dest,files);const hashes=Object.fromEntries(Object.entries(files).map(([name,data])=>[name,sha(data)]));
  fs.writeFileSync(path.join(dest,'MANIFEST-SHA256.json'),JSON.stringify({version:'0.51.0',scope:'LOCAL_SYNTHETIC_ONLY',sourceVersion:version,files:hashes},null,2)+'\n',{flag:'wx',mode:0o600});
  return {path:dest,files:Object.keys(files).length+1,qa,sha256:sha(JSON.stringify(hashes)),version,scope:'TESTED_LOCAL_SYNTHETIC_ONLY',note:'No original repository modified; separate explicit export.'};
 }catch(e){fs.rmSync(dest,{recursive:true,force:true});throw e}
}
