/** Included in each generated synthetic prototype as test/api.test.mjs. */
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createApp} from '../server.mjs';
import spec from '../spec.json' with {type:'json'};
const secret='local-only-synthetic-test-secret';
const first=spec.entities[0];
function record(){const r={};for(const f of first.fields){r[f.name]=f.type==='number'?23:f.type==='boolean'?true:f.type==='date'?'2026-11-24':'synthetic'}return r}
async function start(dbPath){const server=createApp({dbPath,adminPassword:secret});await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));return {server,base:'http://127.0.0.1:'+server.address().port}}
async function call(base,route,{method='GET',body,cookie='',marker=true}={}){const response=await fetch(base+route,{method,headers:{...(cookie?{'Cookie':cookie}:{}),...(body?{'Content-Type':'application/json'}:{}),...(['POST','PATCH','DELETE'].includes(method)&&marker?{'X-TCL-Action':'1'}:{})},body:body?JSON.stringify(body):undefined});return {status:response.status,headers:response.headers,data:await response.json()}}
async function stop(server){server.closeAllConnections?.();await new Promise(resolve=>server.close(resolve))}
test('Phase51: login gates, allowlisted fields, SQLite persistence across restart, session invalidation',async()=>{
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'tcl-phase51-synthetic-'));const dbPath=path.join(tmp,'state','test.sqlite');let current;
 try{
  current=await start(dbPath);const route='/api/'+first.name;
  assert.equal((await call(current.base,route)).status,401);
  assert.equal((await call(current.base,'/api/login',{method:'POST',body:{password:'bad-password'}})).status,401);
  assert.equal((await call(current.base,'/api/login',{method:'POST',body:{password:secret},marker:false})).status,403);
  const logged=await call(current.base,'/api/login',{method:'POST',body:{password:secret}});assert.equal(logged.status,200);
  const cookie=logged.headers.get('set-cookie').split(';')[0];assert.match(cookie,/tcl_demo_sid=/);
  assert.equal((await call(current.base,route,{method:'POST',body:{unauthorised:'field'},cookie})).status,400);
  assert.equal((await call(current.base,route,{method:'POST',body:record(),cookie,marker:false})).status,403);
  const added=await call(current.base,route,{method:'POST',body:record(),cookie});assert.equal(added.status,201);assert.ok(added.data.id);
  const shown=await call(current.base,route,{cookie});assert.equal(shown.status,200);assert.equal(shown.data.length,1);
  await stop(current.server);current=null;
  current=await start(dbPath);assert.equal((await call(current.base,route,{cookie})).status,401);
  const relogged=await call(current.base,'/api/login',{method:'POST',body:{password:secret}});const cookie2=relogged.headers.get('set-cookie').split(';')[0];
  const persisted=await call(current.base,route,{cookie:cookie2});assert.equal(persisted.status,200);assert.equal(persisted.data.length,1);
  assert.equal((await call(current.base,route+'/'+added.data.id,{method:'DELETE',cookie:cookie2})).status,200);
  assert.equal((await call(current.base,route,{cookie:cookie2})).data.length,0);
  assert.equal((await call(current.base,'/api/logout',{method:'POST',cookie:cookie2})).status,200);
  assert.equal((await call(current.base,route,{cookie:cookie2})).status,401);
 } finally{if(current)await stop(current.server);fs.rmSync(tmp,{recursive:true,force:true})}
});
test('Phase51: fail closed if no administrator password',()=>{assert.throws(()=>createApp({dbPath:path.join(os.tmpdir(),'unused-'+Date.now()+'.sqlite'),adminPassword:''}),/Set TCL_DEMO_ADMIN_PASSWORD/)});
