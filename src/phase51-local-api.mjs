/** TCL Phase 49-51 GENERATED OFFLINE SYNTHETIC SERVER TEMPLATE.
 * Deployed ONLY inside a new, deliberately exported local synthetic prototype.
 * NOT a production authentication service or clinical/EPR application. */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes, randomUUID, scryptSync, timingSafeEqual} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';

const HOME=path.dirname(fileURLToPath(import.meta.url));
const spec=JSON.parse(fs.readFileSync(path.join(HOME,'spec.json'),'utf8'));
const SAFE=/^[a-z][a-z0-9]{1,23}$/;
if(!Array.isArray(spec.entities)||spec.entities.length<1||spec.entities.length>3)throw Error('Invalid synthetic spec');
const entities=new Map();
for(const e of spec.entities){
 if(!SAFE.test(e.name)||entities.has(e.name)||!Array.isArray(e.fields)||e.fields.length<1||e.fields.length>8)throw Error('Invalid schema');
 const names=new Set();
 for(const f of e.fields){if(!SAFE.test(f.name)||names.has(f.name)||!['text','number','date','boolean'].includes(f.type))throw Error('Invalid schema field');names.add(f.name)}
 entities.set(e.name,e);
}
function validate(e,body){
 if(!body||typeof body!=='object'||Array.isArray(body))throw Error('JSON object required');
 const names=new Set(e.fields.map(f=>f.name));
 if(Object.keys(body).some(k=>!names.has(k)))throw Error('Unexpected input property');
 const out={};
 for(const f of e.fields){const value=body[f.name];if(value==null||value===''){if(f.required)throw Error('Missing required property: '+f.name);continue}
  if(f.type==='text'&&!(typeof value==='string'&&value.length<=140))throw Error('Invalid text');
  if(f.type==='number'&&!(typeof value==='number'&&Number.isFinite(value)))throw Error('Invalid number');
  if(f.type==='boolean'&&typeof value!=='boolean')throw Error('Invalid boolean');
  if(f.type==='date'&&!(typeof value==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(value)&&!Number.isNaN(Date.parse(value))&&new Date(value).toISOString().slice(0,10)===value))throw Error('Invalid date');
  out[f.name]=value;
 }
 return out;
}
async function readJson(req){let bytes=0,raw='';for await(const chunk of req){bytes+=chunk.length;if(bytes>16_384)throw Error('Request too large');raw+=chunk.toString('utf8')}let object;try{object=JSON.parse(raw||'{}')}catch{throw Error('Malformed JSON')}return object;}
function write(res,status,data,extra={}){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY',...extra});res.end(JSON.stringify(data));}
function serve(res,name,mime){const location=path.join(HOME,name);res.writeHead(200,{'Content-Type':mime,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; object-src 'none'; img-src 'none'; frame-ancestors 'none'"});res.end(fs.readFileSync(location));}
export function createApp({dbPath=path.join(HOME,'data','records.sqlite'),adminPassword=process.env.TCL_DEMO_ADMIN_PASSWORD}={}){
 if(typeof adminPassword!=='string'||adminPassword.length<12||adminPassword.length>256)throw Error('Set TCL_DEMO_ADMIN_PASSWORD (12–256 characters) before starting the local prototype. No password is shipped with the release.');
 const dbfile=path.resolve(dbPath),dbdir=path.dirname(dbfile);fs.mkdirSync(dbdir,{recursive:true,mode:0o700});
 if(fs.lstatSync(dbdir).isSymbolicLink()||(fs.existsSync(dbfile)&&fs.lstatSync(dbfile).isSymbolicLink()))throw Error('Symlink database path refused');
 const db=new DatabaseSync(dbfile);db.exec('PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS records (entity TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (entity, id));');
 const select=db.prepare('SELECT id, payload, created_at FROM records WHERE entity = ? ORDER BY created_at DESC LIMIT 100');
 const insert=db.prepare('INSERT INTO records(entity,id,payload,created_at) VALUES (?,?,?,?)');
 const remove=db.prepare('DELETE FROM records WHERE entity = ? AND id = ?');
 const salt=randomBytes(16);const digest=scryptSync(adminPassword,salt,32);const sessions=new Map();const attempts=[];
 // The prototype never persists the password or the login sessions; restarting requires reauthentication.
 function authorized(req){const sid=req.headers.cookie?.match(/(?:^|;\s*)tcl_demo_sid=([A-Za-z0-9_-]{40,60})/)?.[1];const expires=sid&&sessions.get(sid);if(!expires||expires<Date.now()){if(sid)sessions.delete(sid);return false}return true}
 const server=http.createServer(async(req,res)=>{try{
  const port=server.address()?.port;if(!port||![`127.0.0.1:${port}`,`localhost:${port}`].includes(req.headers.host))return write(res,403,{error:'Loopback host required'});
  if(['POST','PATCH','DELETE','PUT'].includes(req.method)){
   if(req.headers.origin&&!['http://127.0.0.1:'+port,'http://localhost:'+port].includes(req.headers.origin))return write(res,403,{error:'Invalid origin'});
   if(req.headers['x-tcl-action']!=='1')return write(res,403,{error:'Local action header required'});
  }
  const pathname=new URL(req.url,'http://127.0.0.1:'+port).pathname;
  if(req.method==='GET'&&pathname==='/')return serve(res,'index.html','text/html; charset=utf-8');
  if(req.method==='GET'&&pathname==='/app.js')return serve(res,'app.js','text/javascript; charset=utf-8');
  if(req.method==='GET'&&pathname==='/styles.css')return serve(res,'styles.css','text/css; charset=utf-8');
  if(req.method==='GET'&&pathname==='/api/session')return write(res,200,{authenticated:authorized(req)});
  if(req.method==='POST'&&pathname==='/api/login'){
   const now=Date.now();while(attempts.length&&attempts[0]<now-60_000)attempts.shift();if(attempts.length>=8)return write(res,429,{error:'Login temporarily rate limited'});attempts.push(now);
   const body=await readJson(req);const password=body?.password;
   const guess=typeof password==='string'&&password.length<=256?scryptSync(password,salt,32):Buffer.alloc(32);
   if(!timingSafeEqual(digest,guess))return write(res,401,{error:'Login denied'});
   const sid=randomBytes(32).toString('base64url');sessions.set(sid,now+8*3600_000);
   return write(res,200,{authenticated:true},{'Set-Cookie':`tcl_demo_sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800`});
  }
  if(!authorized(req))return write(res,401,{error:'Login required'});
  if(req.method==='POST'&&pathname==='/api/logout'){const sid=req.headers.cookie?.match(/tcl_demo_sid=([A-Za-z0-9_-]{40,60})/)?.[1];if(sid)sessions.delete(sid);return write(res,200,{ok:true},{'Set-Cookie':'tcl_demo_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'});}
  if(req.method==='GET'&&pathname==='/api/schema')return write(res,200,{spec});
  const parts=pathname.split('/').filter(Boolean),entity=parts[1]&&entities.get(parts[1]);
  if(parts[0]!=='api'||!entity||parts.length>3)return write(res,404,{error:'Not found'});
  if(req.method==='GET'&&parts.length===2){const rows=select.all(entity.name).map(row=>({id:row.id,...JSON.parse(row.payload),createdAt:row.created_at}));return write(res,200,rows);}
  if(req.method==='POST'&&parts.length===2){const data=validate(entity,await readJson(req));const id=randomUUID(),stamp=new Date().toISOString();insert.run(entity.name,id,JSON.stringify(data),stamp);return write(res,201,{id,...data,createdAt:stamp});}
  if(req.method==='DELETE'&&parts.length===3&&/^[0-9a-f-]{36}$/.test(parts[2])){const deleted=remove.run(entity.name,parts[2]);return write(res,deleted.changes?200:404,deleted.changes?{ok:true}:{error:'Not found'});}
  return write(res,405,{error:'Method not allowed'});
 }catch(e){return write(res,400,{error:e instanceof Error&&/^(Missing|Invalid|Unexpected|JSON object|Malformed|Request too large)/.test(e.message)?e.message:'Invalid request'});}});
 server.on('close',()=>{sessions.clear();db.close()});
 return server;
}
if(process.argv[1]&&path.resolve(process.argv[1])===path.resolve(fileURLToPath(import.meta.url))){
 const port=Number(process.env.TCL_DEMO_PORT||8810);if(!Number.isInteger(port)||port<1024||port>65535)throw Error('TCL_DEMO_PORT must be 1024–65535');
 const server=createApp();server.listen(port,'127.0.0.1',()=>console.log('TCL SYNTHETIC LOCAL DEMO READY: http://127.0.0.1:'+port));
}
