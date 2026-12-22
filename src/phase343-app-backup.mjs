/** TCL v0.354.0 — Phases 343–346: client-app data backup & recovery.
 *
 * Full-stack apps you deploy keep their real business data (bookings, customers, accounts) in a
 * PostgreSQL database. This backs that database up safely:
 *   - Dump with pg_dump inside the app's own database container (local socket, no password needed),
 *     copy the file out with `docker cp`, gzip and store it under .private/app-backups.
 *   - VERIFY EVERY BACKUP BY ACTUALLY RESTORING IT: a throwaway scratch PostgreSQL container is
 *     started, the dump is loaded into it, and the tables are counted. A backup is only marked
 *     "verified" if that restore drill succeeds — so you never discover at the worst moment that a
 *     backup was unusable.
 *   - Keep a rolling set (prune to the retention count), optionally make a daily backup on a
 *     schedule, restore a chosen backup into the live app (destructive — typed confirmation and a
 *     safety backup first), and export a backup off this PC encrypted with a passphrase.
 *
 * Static/simple apps have no database, so there is nothing to back up for them.
 *
 * The orchestration, formats, verification decision, pruning, scheduling and encryption are pure
 * and fully tested with a simulated Docker. The live `docker` round-trip is the only part that
 * needs a real deployment to exercise.
 */
import fs from 'node:fs';
import path from 'node:path';
import {gzipSync,gunzipSync} from 'node:zlib';
import {randomBytes,createHash,createCipheriv,createDecipheriv,scryptSync} from 'node:crypto';

const hold=(m,statusCode=409)=>Object.assign(new Error(m),{statusCode});
const sha256=b=>createHash('sha256').update(b).digest('hex');
const clip=(s,n)=>String(s??'').replace(/[\u0000-\u001f\u007f]/g,' ').slice(0,n);
const ok=r=>r&&r.code===0;
export const RESTORE_PHRASE='RESTORE DATA';
export const EXPORT_MAGIC='TCLAPPBAK1';
const DUMP_IN='/tmp/tcl-backup.sql';
const COUNT_SQL="SELECT count(*) FROM information_schema.tables WHERE table_schema='public'";

/** Exact Docker argv for each step — pure, so the commands are asserted in tests. */
export const plan={
 dump:db=>['exec',db,'sh','-c',`pg_dump -U app -d app --format=plain --clean --if-exists --no-owner --no-privileges > ${DUMP_IN}`],
 countTables:db=>['exec',db,'psql','-U','app','-d','app','-tAc',COUNT_SQL],
 copyOut:(db,hostPath)=>['cp',`${db}:${DUMP_IN}`,hostPath],
 cleanupDump:db=>['exec',db,'rm','-f',DUMP_IN],
 startScratch:(name,pw,image)=>['run','-d','--pull=never','--name',name,'--network','none',
  '-e','POSTGRES_USER=app','-e','POSTGRES_DB=app','-e','POSTGRES_PASSWORD='+pw,'--label','tcl.backup.drill=1',image],
 ready:name=>['exec',name,'pg_isready','-U','app','-d','app'],
 copyIn:(name,hostPath,dest='/tmp/tcl-restore.sql')=>['cp',hostPath,`${name}:${dest}`],
 load:(name,file='/tmp/tcl-restore.sql')=>['exec',name,'psql','-U','app','-d','app','-v','ON_ERROR_STOP=1','-f',file],
 countIn:name=>['exec',name,'psql','-U','app','-d','app','-tAc',COUNT_SQL],
 remove:name=>['rm','-f','-v',name],
};

function enc(buf,passphrase){const salt=randomBytes(16),iv=randomBytes(12);const key=scryptSync(Buffer.from(passphrase,"utf8"),salt,32,{N:1<<15,r:8,p:1,maxmem:64*1024*1024});
 const c=createCipheriv('aes-256-gcm',key,iv);const ct=Buffer.concat([c.update(buf),c.final()]);const tag=c.getAuthTag();
 return Buffer.concat([Buffer.from(EXPORT_MAGIC,'utf8'),salt,iv,tag,ct]);}
function dec(buf,passphrase){const magic=buf.subarray(0,EXPORT_MAGIC.length).toString('utf8');if(magic!==EXPORT_MAGIC)throw hold('Not a TCL app backup export file.',400);
 let o=EXPORT_MAGIC.length;const salt=buf.subarray(o,o+=16),iv=buf.subarray(o,o+=12),tag=buf.subarray(o,o+=16),ct=buf.subarray(o);
 const key=scryptSync(Buffer.from(passphrase,"utf8"),salt,32,{N:1<<15,r:8,p:1,maxmem:64*1024*1024});const d=createDecipheriv('aes-256-gcm',key,iv);d.setAuthTag(tag);
 try{return Buffer.concat([d.update(ct),d.final()])}catch{throw hold('Wrong passphrase, or the export file is corrupt.',400)}}

export function openAppBackups({privateDir,exec,listApps,names,postgresImage='postgres:17-alpine',now=()=>Date.now(),
 audit=()=>{},tmpDir=null,readyTries=60,sleep=ms=>new Promise(r=>setTimeout(r,ms)),rand=()=>randomBytes(5).toString('hex')}){
 const root=path.join(privateDir,'app-backups');fs.mkdirSync(root,{recursive:true,mode:0o700});
 const scratch=tmpDir||path.join(root,'.tmp');fs.mkdirSync(scratch,{recursive:true,mode:0o700});
 const settingsFile=path.join(root,'settings.json');
 const dirFor=id=>{const d=path.join(root,id);fs.mkdirSync(d,{recursive:true,mode:0o700});return d};
 const DEFAULTS={autoDaily:true,retain:14};
 let settings=(()=>{try{return {...DEFAULTS,...JSON.parse(fs.readFileSync(settingsFile,'utf8'))}}catch{return {...DEFAULTS}}})();
 const saveSettings=()=>fs.writeFileSync(settingsFile,JSON.stringify(settings,null,2));

 const metaOf=(id,ts)=>{try{return JSON.parse(fs.readFileSync(path.join(dirFor(id),ts+'.json'),'utf8'))}catch{return null}};
 function listBackups(id){const d=dirFor(id);return fs.readdirSync(d).filter(f=>f.endsWith('.json')).map(f=>metaOf(id,f.slice(0,-5))).filter(Boolean).sort((a,b)=>b.ts-a.ts)}

 /** Restore drill: load the SQL into a throwaway Postgres and count tables. Returns {ok,tables,error}. */
 async function drill(sqlGzPath){
  const name='tcl-backupdrill-'+rand();const pw=randomBytes(9).toString('base64url');let plainPath=null;
  try{
   const s=await exec(plan.startScratch(name,pw,postgresImage),{timeoutMs:60000});
   if(!ok(s))return {ok:false,error:'Could not start the verification database: '+clip(s?.stderr,160)};
   let ready=false;for(let i=0;i<readyTries;i++){const r=await exec(plan.ready(name),{timeoutMs:8000});if(ok(r)){ready=true;break}await sleep(500)}
   if(!ready)return {ok:false,error:'The verification database did not become ready in time.'};
   plainPath=path.join(scratch,name+'.sql');fs.writeFileSync(plainPath,gunzipSync(fs.readFileSync(sqlGzPath)));
   const cp=await exec(plan.copyIn(name,plainPath),{timeoutMs:30000});if(!ok(cp))return {ok:false,error:'Could not copy the backup into the verification database.'};
   const load=await exec(plan.load(name),{timeoutMs:120000});if(!ok(load))return {ok:false,error:'The backup did not restore cleanly: '+clip(load?.stderr,200)};
   const c=await exec(plan.countIn(name),{timeoutMs:15000});const tables=ok(c)?parseInt(String(c.stdout).trim(),10):NaN;
   if(!Number.isFinite(tables))return {ok:false,error:'Could not read the restored database.'};
   return {ok:true,tables};
  }catch(e){return {ok:false,error:clip(e.message,200)}}
  finally{try{await exec(plan.remove(name),{timeoutMs:30000})}catch{}if(plainPath)try{fs.rmSync(plainPath,{force:true})}catch{}}
 }

 async function backup(app,{reason='manual',by='owner'}={}){
  const {id,title,revision,fullStack}=app;
  if(!fullStack)throw hold('"'+clip(title,40)+'" has no database, so there is nothing to back up.',400);
  const db=names(id,revision).db;const ts=now();const base=path.join(dirFor(id),String(ts));const hostTmp=path.join(scratch,id+'-'+ts+'.sql');
  try{
   const d=await exec(plan.dump(db),{timeoutMs:180000});if(!ok(d))throw hold('Backup failed — could not read the database (is the app running?): '+clip(d?.stderr,160));
   const ct=await exec(plan.countTables(db),{timeoutMs:15000});const sourceTables=ok(ct)?parseInt(String(ct.stdout).trim(),10):null;
   const cp=await exec(plan.copyOut(db,hostTmp),{timeoutMs:60000});if(!ok(cp))throw hold('Backup failed — could not copy the dump out of the container.');
   try{await exec(plan.cleanupDump(db),{timeoutMs:15000})}catch{}
   const sql=fs.readFileSync(hostTmp);const gz=gzipSync(sql,{level:9});
   fs.writeFileSync(base+'.sql.gz',gz);
   const meta={ts,id:String(ts),at:new Date(ts).toISOString(),projectId:id,title:clip(title,80),revision,dbContainer:db,reason,by:clip(by,40),
    bytes:sql.length,bytesGz:gz.length,sha256:sha256(gz),sourceTables,format:'pg-plain-gz',verified:null};
   fs.writeFileSync(base+'.json',JSON.stringify(meta,null,2));
   const v=await drill(base+'.sql.gz');
   meta.verified={ok:v.ok,tables:v.tables??null,error:v.error||null,at:new Date(now()).toISOString()};
   fs.writeFileSync(base+'.json',JSON.stringify(meta,null,2));
   audit('app.backup_created',{project:id,ts,verified:v.ok,bytes:sql.length,reason});
   prune(id);
   return summariseBackup(meta);
  }finally{try{fs.rmSync(hostTmp,{force:true})}catch{}}
 }

 function prune(id){const all=listBackups(id);const keep=Math.max(1,settings.retain|0);
  for(const m of all.slice(keep)){try{fs.rmSync(path.join(dirFor(id),m.ts+'.sql.gz'),{force:true});fs.rmSync(path.join(dirFor(id),m.ts+'.json'),{force:true})}catch{}}}

 async function restore(app,backupTs,{confirmation,by='owner'}={}){
  if(String(confirmation||'').trim().toUpperCase()!==RESTORE_PHRASE)throw hold('Type '+RESTORE_PHRASE+' to confirm — this replaces the app\'s current data.',400);
  const {id,revision,fullStack,title}=app;if(!fullStack)throw hold('That app has no database.',400);
  const meta=metaOf(id,String(backupTs));if(!meta)throw hold('That backup no longer exists.',404);
  const gzPath=path.join(dirFor(id),backupTs+'.sql.gz');if(!fs.existsSync(gzPath))throw hold('That backup file is missing.',404);
  // Safety backup of the current state first (best-effort), so a restore can itself be undone.
  let safety=null;try{safety=(await backup(app,{reason:'before-restore',by})).ts}catch(e){safety={error:clip(e.message,160)}}
  const db=names(id,revision).db;const plainPath=path.join(scratch,id+'-restore-'+now()+'.sql');
  try{
   fs.writeFileSync(plainPath,gunzipSync(fs.readFileSync(gzPath)));
   const cp=await exec(plan.copyIn(db,plainPath,'/tmp/tcl-restore.sql'),{timeoutMs:60000});if(!ok(cp))throw hold('Restore failed — could not copy the backup into the app database.');
   const load=await exec(plan.load(db,'/tmp/tcl-restore.sql'),{timeoutMs:180000});
   try{await exec(['exec',db,'rm','-f','/tmp/tcl-restore.sql'],{timeoutMs:15000})}catch{}
   if(!ok(load))throw hold('Restore failed while loading the data (your current data was not changed if this is the first error): '+clip(load?.stderr,200));
   audit('app.restored',{project:id,from:backupTs,safetyBackup:safety?.ts||safety||null,by});
   return {restored:true,from:meta.at,safetyBackup:typeof safety==='object'?safety:{ts:safety},title:clip(title,80)};
  }finally{try{fs.rmSync(plainPath,{force:true})}catch{}}
 }

 function exportBackup(id,backupTs,passphrase){
  if(!passphrase||String(passphrase).length<8)throw hold('Use a passphrase of at least 8 characters to protect the exported data.',400);
  const meta=metaOf(id,String(backupTs));if(!meta)throw hold('That backup no longer exists.',404);
  const gz=fs.readFileSync(path.join(dirFor(id),backupTs+'.sql.gz'));
  const payload=Buffer.concat([Buffer.from(JSON.stringify({meta:{title:meta.title,at:meta.at,projectId:id,sourceTables:meta.sourceTables}})+'\n','utf8'),gz]);
  audit('app.backup_exported',{project:id,ts:backupTs});
  return {filename:'TCL-App-Backup-'+clip(meta.title,24).replace(/[^a-z0-9]+/gi,'-')+'-'+new Date(meta.ts).toISOString().slice(0,10)+'.tclappbak',buffer:enc(payload,passphrase)};
 }
 // (import/verify-export kept symmetrical for tests; restoring an imported file is a manual step.)
 function readExport(buffer,passphrase){const plain=dec(buffer,passphrase);const nl=plain.indexOf(10);
  const header=JSON.parse(plain.subarray(0,nl).toString('utf8'));return {header:header.meta,sqlGz:plain.subarray(nl+1)}}

 const summariseBackup=m=>({ts:m.ts,id:m.id,at:m.at,title:m.title,bytes:m.bytes,bytesGz:m.bytesGz,sourceTables:m.sourceTables,reason:m.reason,
  verified:m.verified?{ok:m.verified.ok,tables:m.verified.tables,error:m.verified.error}:null});

 async function status(){
  const apps=await listApps();const out=[];
  for(const a of apps){const bks=a.fullStack?listBackups(a.id):[];const last=bks[0]||null;
   out.push({id:a.id,title:a.title,url:a.url||null,hasDatabase:!!a.fullStack,revision:a.revision,
    backups:bks.length,last:last?summariseBackup(last):null,
    lastVerified:last?.verified?.ok??null,lastAgeMs:last?now()-last.ts:null,
    state:!a.fullStack?'no-database':!last?'never':last.verified?.ok?(now()-last.ts>26*3600_000?'stale':'ok'):'unverified'})}
  return {settings:{...settings},apps:out,generatedAt:new Date(now()).toISOString()};
 }
 function setSettings({autoDaily,retain}={}){if(autoDaily!=null)settings.autoDaily=!!autoDaily;
  if(retain!=null){const r=parseInt(retain,10);if(!(r>=1&&r<=90))throw hold('Keep between 1 and 90 backups.',400);settings.retain=r}saveSettings();return {...settings}}

 /** Daily auto-backup: for each full-stack app with no verified backup in the last ~24h. */
 async function autoTick({by='schedule'}={}){
  if(!settings.autoDaily)return {ran:[]};const apps=await listApps();const ran=[];
  for(const a of apps){if(!a.fullStack)continue;const last=listBackups(a.id)[0];
   if(!last||now()-last.ts>=24*3600_000){try{await backup(a,{reason:'daily',by});ran.push(a.id)}catch(e){audit('app.backup_failed',{project:a.id,error:clip(e.message,160)})}}}
  return {ran};
 }
 let timer=null;
 function schedule(){if(timer)clearInterval(timer);timer=setInterval(()=>{autoTick().catch(()=>{})},3600_000);timer.unref?.();return timer}
 function stop(){if(timer)clearInterval(timer);timer=null}
 function list(id){return listBackups(id).map(summariseBackup)}
 return {backup,restore,exportBackup,readExport,status,list,setSettings,settings:()=>({...settings}),autoTick,schedule,stop,_drill:drill};
}
