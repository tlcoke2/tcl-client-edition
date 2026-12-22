/** TCL v0.186.0 — Phase 184: protection and recovery for locally deployed applications.
 *
 *  - Verified database backups: pg_dump streamed from the private database container into a
 *    gzip file under .private (never through the browser), SHA-256 recorded, then RESTORED into a
 *    throw-away PostgreSQL on an internal network and row counts compared table by table. A backup is
 *    only marked VERIFIED when that test restore matches.
 *  - Restore (typed RESTORE DATABASE): takes a safety backup first, stops the app, replaces the
 *    schema from the chosen verified backup, restarts and health-checks.
 *  - Isolation posture: docker inspect of the running containers against the hardening baseline.
 *  - Incident-response actions: revoke all sessions, stop the app (with rollback/restore available).
 */
import fs from 'node:fs';import path from 'node:path';import zlib from 'node:zlib';
import {spawn} from 'node:child_process';import {createHash,randomBytes} from 'node:crypto';
import {pipeline} from 'node:stream/promises';
import {dockerExec,dockerEnv} from './phase150-ship-runtime.mjs';
import * as RT from './phase162-runtime.mjs';
export const RESTORE_CONFIRMATION='RESTORE DATABASE';
export const REVOKE_CONFIRMATION='REVOKE SESSIONS';
const hold=(m,statusCode=409)=>Object.assign(new Error(m),{statusCode});
const COUNT_SQL="SELECT table_name||'|'||(xpath('/row/c/text()',query_to_xml(format('SELECT count(*) AS c FROM %I.%I',table_schema,table_name),false,true,'')))[1]::text FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY 1";
const LEDGER_SQL="SELECT name FROM tcl_schema_migrations ORDER BY name";
const ledgerOf=async(exec,c)=>{const r=await exec(['exec',c,'psql','-U','app','-d','app','-X','-tAc',LEDGER_SQL],{timeoutMs:30000});return r.code===0?String(r.stdout).split('\n').map(x=>x.trim()).filter(Boolean):[]};
export function parseCounts(text){const out={};for(const l of String(text||'').split('\n')){const m=l.trim().match(/^([\w$]+)\|(\d+)$/);if(m)out[m[1]]=Number(m[2])}return out}
/** Streams docker stdout into a writable (or stdin from a readable). Injectable for tests. */
export function dockerStream(args,{stdout=null,stdin=null,spawnFn,timeoutMs=600_000}={}){
 spawnFn??=spawn;
 return new Promise(resolve=>{let err='',done=false;
  const child=spawnFn('docker',args,{env:dockerEnv(),windowsHide:true,stdio:[stdin?'pipe':'ignore',stdout?'pipe':'ignore','pipe']});
  const finish=r=>{if(!done){done=true;clearTimeout(t);resolve(r)}};const t=setTimeout(()=>{try{child.kill('SIGKILL')}catch{}finish({code:-1,stderr:'timed out',timedOut:true})},timeoutMs);
  child.stderr?.on('data',d=>{err=(err+d).slice(-4000)});child.on('error',e=>finish({code:-1,stderr:e.message}));
  const piping=[];if(stdout)piping.push(pipeline(child.stdout,stdout).catch(e=>{err+=e.message}));if(stdin)piping.push(pipeline(stdin,child.stdin).catch(e=>{err+=e.message}));
  child.on('close',async code=>{await Promise.all(piping);finish({code,stderr:err})})});
}
const sha256File=f=>new Promise((res,rej)=>{const h=createHash('sha256');fs.createReadStream(f).on('data',d=>h.update(d)).on('end',()=>res(h.digest('hex'))).on('error',rej)});
/** Creates a gzip SQL backup of the project's live database and records table row counts. */
export async function backupDatabase({projectId,revision,dir,kind='ship',exec=dockerExec,spawnFn,reason='manual'}){
 const n=RT.names(projectId,revision,kind);
 const st=await exec(['inspect','--format','{{.State.Running}}',n.db],{timeoutMs:8000});if(String(st.stdout).trim()!=='true')throw hold('The database container is not running; nothing to back up.');
 const counts=parseCounts((await exec(['exec',n.db,'psql','-U','app','-d','app','-X','-tAc',COUNT_SQL],{timeoutMs:60000})).stdout);
 const migrations=await ledgerOf(exec,n.db);
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const id=new Date().toISOString().replace(/[:.]/g,'-')+'-'+randomBytes(3).toString('hex');const file=path.join(dir,id+'.sql.gz');
 const gz=zlib.createGzip({level:6});const out=fs.createWriteStream(file,{mode:0o600});const done=pipeline(gz,out);
 const r=await dockerStream(['exec',n.db,'pg_dump','-U','app','-d','app','--no-owner','--no-privileges','--clean','--if-exists','--format=plain','--encoding=UTF8'],{stdout:gz,spawnFn});
 await done;
 if(r.code!==0){fs.rmSync(file,{force:true});throw hold('pg_dump failed: '+String(r.stderr).replace(/postgres(ql)?:\/\/[^@\s]+@/g,'postgres://[REDACTED]@').slice(-300))}
 const meta={id,file:path.basename(file),projectId,revision,at:new Date().toISOString(),bytes:fs.statSync(file).size,sha256:await sha256File(file),tables:counts,migrations,
  rows:Object.values(counts).reduce((a,b)=>a+b,0),reason,verification:{status:'UNVERIFIED'}};
 fs.writeFileSync(path.join(dir,id+'.json'),JSON.stringify(meta,null,2),{mode:0o600});
 return meta;
}
export function listBackups(dir){
 if(!fs.existsSync(dir))return [];
 return fs.readdirSync(dir).filter(f=>f.endsWith('.json')).map(f=>{try{return JSON.parse(fs.readFileSync(path.join(dir,f),'utf8'))}catch{return null}}).filter(Boolean).sort((a,b)=>b.at.localeCompare(a.at));
}
export function pruneBackups(dir,keep=10){for(const b of listBackups(dir).slice(keep)){fs.rmSync(path.join(dir,b.file),{force:true});fs.rmSync(path.join(dir,b.id+'.json'),{force:true})}}
function loadBackup(dir,id){if(!/^[\w-]{10,80}$/.test(String(id)))throw hold('Unknown backup',404);const f=path.join(dir,id+'.json');if(!fs.existsSync(f))throw hold('Unknown backup',404);
 const meta=JSON.parse(fs.readFileSync(f,'utf8'));const file=path.join(dir,meta.file);if(!fs.existsSync(file))throw hold('Backup file is missing',404);return {meta,file,metaFile:f}}
/** Test-restores a backup into a disposable database and compares row counts. */
export async function verifyBackup({dir,id,ready,exec=dockerExec,spawnFn}){
 const {meta,file,metaFile}=loadBackup(dir,id);
 const digest=await sha256File(file);
 const record=v=>{meta.verification={...v,at:new Date().toISOString()};fs.writeFileSync(metaFile,JSON.stringify(meta,null,2),{mode:0o600});return meta};
 if(digest!==meta.sha256)return record({status:'FAILED',details:['Backup file changed since it was written (SHA-256 mismatch)']});
 const tag=randomBytes(5).toString('hex'),net='tcl-bkverify-net-'+tag,db='tcl-bkverify-db-'+tag;
 try{
  const nc=await exec(['network','create','--internal','--label','tcl.ship.backup-verify=1',net],{timeoutMs:20000});if(nc.code!==0)throw hold('Could not create the isolated restore-test network');
  await RT.startPostgres({name:db,network:net,exec,ready,password:randomBytes(18).toString('base64url')});
  const r=await dockerStream(['exec','-i',db,'psql','-U','app','-d','app','-X','-q','-v','ON_ERROR_STOP=1','-f','-'],{stdin:fs.createReadStream(file).pipe(zlib.createGunzip()),spawnFn});
  if(r.code!==0)return record({status:'FAILED',details:['Test restore failed: '+String(r.stderr).slice(-300)]});
  const got=parseCounts((await exec(['exec',db,'psql','-U','app','-d','app','-X','-tAc',COUNT_SQL],{timeoutMs:60000})).stdout);
  const diff=[...new Set([...Object.keys(meta.tables),...Object.keys(got)])].filter(t=>meta.tables[t]!==got[t]).map(t=>t+': expected '+(meta.tables[t]??'—')+', restored '+(got[t]??'—'));
  return record(diff.length?{status:'FAILED',details:diff.slice(0,20)}:{status:'VERIFIED',details:[Object.keys(got).length+' tables, '+Object.values(got).reduce((a,b)=>a+b,0)+' rows restored and matched'],tables:Object.keys(got).length});
 }finally{await exec(['rm','-f',db],{timeoutMs:20000});await exec(['network','rm',net],{timeoutMs:20000})}
}
/** Replaces the live database contents with a VERIFIED backup. Caller stops/starts the app. */
export async function restoreDatabase({dir,id,projectId,revision,kind='ship',exec=dockerExec,spawnFn}){
 const {meta,file}=loadBackup(dir,id);
 if(meta.verification?.status!=='VERIFIED')throw hold('Only a VERIFIED backup can be restored. Verify it first.');
 if(await sha256File(file)!==meta.sha256)throw hold('Backup file changed since it was verified (SHA-256 mismatch). Restore refused.');
 const n=RT.names(projectId,revision,kind);
 const live=await ledgerOf(exec,n.db);const newer=live.filter(m=>!(meta.migrations||[]).includes(m));
 if(newer.length)throw hold('This backup predates migration(s) '+newer.join(', ')+' that the running revision depends on. Roll the application back to a matching revision first, or choose a newer backup.');
 const r=await dockerStream(['exec','-i',n.db,'psql','-U','app','-d','app','-X','-q','-v','ON_ERROR_STOP=1','--single-transaction','-f','-'],{stdin:fs.createReadStream(file).pipe(zlib.createGunzip()),spawnFn});
 if(r.code!==0)throw hold('Restore failed and was rolled back by PostgreSQL (single transaction): '+String(r.stderr).slice(-300));
 const got=parseCounts((await exec(['exec',n.db,'psql','-U','app','-d','app','-X','-tAc',COUNT_SQL],{timeoutMs:60000})).stdout);
 const diff=Object.keys(meta.tables).filter(t=>meta.tables[t]!==got[t]);
 return {status:diff.length?'MISMATCH':'RESTORED',tables:got,details:diff.map(t=>t+': expected '+meta.tables[t]+', now '+got[t])};
}
// ------------------------------- Isolation posture ---------------------------------------
export async function postureCheck({projectId,revision,kind='ship',exec=dockerExec,profileId}){
 const n=RT.names(projectId,revision,kind);const rows=[];
 const ins=async c=>{const r=await exec(['inspect',c],{timeoutMs:10000});if(r.code!==0)return null;try{return JSON.parse(r.stdout)[0]}catch{return null}};
 const app=await ins(n.app);if(!app)return {status:'NOT_RUNNING',rows:[{check:'Application container running',container:n.app,status:'FAIL',detail:'not found'}]};
 const db=RT.PROFILES[profileId]?.services?.includes('postgres')?await ins(n.db):null;
 const chk=(check,container,ok,detail)=>rows.push({check,container,status:ok?'PASS':'FAIL',detail:String(detail).slice(0,160)});
 for(const [c,label,dbRole] of [[app,n.app,false],...(db?[[db,n.db,true]]:[])]){const H=c.HostConfig||{},C=c.Config||{};
  chk('Running',label,c.State?.Running===true,c.State?.Status);
  chk('Read-only root filesystem',label,H.ReadonlyRootfs===true,H.ReadonlyRootfs);
  chk('All Linux capabilities dropped',label,(H.CapDrop||[]).map(x=>String(x).toUpperCase()).includes('ALL')&&!(H.CapAdd||[]).length,'drop='+(H.CapDrop||[]).join(',')+' add='+(H.CapAdd||[]).join(','));
  chk('no-new-privileges',label,(H.SecurityOpt||[]).some(x=>/^no-new-privileges(:true)?$/.test(x)),(H.SecurityOpt||[]).join(','));
  chk('Not privileged',label,H.Privileged!==true,H.Privileged);
  chk('Runs as a non-root user',label,!!C.User&&!/^(0|root)(:|$)/.test(C.User),C.User||'(root)');
  chk('Memory limit',label,(H.Memory||0)>0,H.Memory?Math.round(H.Memory/1048576)+' MB':'none');
  chk('Process limit',label,(H.PidsLimit||0)>0,H.PidsLimit||'none');
  chk('No host namespaces',label,!['host'].includes(H.NetworkMode)&&H.PidMode!=='host'&&H.IpcMode!=='host',H.NetworkMode);
  const binds=Object.values(H.PortBindings||{}).flat().filter(Boolean);
  if(dbRole)chk('Database is never published',label,binds.length===0,binds.map(b=>b.HostIp+':'+b.HostPort).join(',')||'no published ports');
  else chk('Published on 127.0.0.1 only',label,binds.length>0&&binds.every(b=>b.HostIp==='127.0.0.1'),binds.map(b=>(b.HostIp||'0.0.0.0')+':'+b.HostPort).join(','));
  chk('No Docker socket or host paths mounted',label,!(c.Mounts||[]).some(m=>m.Type==='bind'&&/docker\.sock|^\/$|^\/etc|^\/var\/run/.test(m.Source||'')),(c.Mounts||[]).map(m=>m.Type+':'+(m.Name||m.Destination)).join(','));
 }
 return {status:rows.every(r=>r.status==='PASS')?'PASS':'FAIL',rows,at:new Date().toISOString()};
}
/** Incident response: ends every session of a sign-in app immediately. */
export async function revokeAllSessions({projectId,revision,kind='ship',exec=dockerExec}){
 const n=RT.names(projectId,revision,kind);
 const r=await exec(['exec',n.db,'psql','-U','app','-d','app','-X','-tAc',"WITH d AS (DELETE FROM tcl_sessions RETURNING 1) SELECT count(*) FROM d"],{timeoutMs:30000});
 if(r.code!==0)throw hold('Could not revoke sessions: '+String(r.stderr).slice(-200));
 return {revoked:Number(String(r.stdout).trim())||0};
}
