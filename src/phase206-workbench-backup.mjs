/** TCL v0.210.0 — Phases 205–207: Workbench state backup, verification, disaster-recovery
 * drills, staged restore, recovery kit and encryption-key rotation.
 *
 * A backup (.tclbak) holds .private + config, gzip-compressed and AES-256-GCM encrypted
 * with a fresh data key. The data key is wrapped twice:
 *   1. "local"    — with the Workbench backup key (DPAPI on Windows): automatic restores here;
 *   2. "recovery" — to the owner's recovery-kit public key (X25519 + HKDF + AES-GCM): the only
 *                   way to restore on another PC. The kit's private key is encrypted with the
 *                   owner's passphrase and is never stored by the Workbench.
 * Restores are staged and applied at the next start, keeping the replaced state aside.
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {gzipSync,gunzipSync} from 'node:zlib';
import {randomBytes,createHash,createCipheriv,createDecipheriv,generateKeyPairSync,createPublicKey,createPrivateKey,diffieHellman,hkdfSync,scryptSync} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';
import {loadProtectedKey,rewrapKey} from './phase199-identity.mjs';
import {makeAuditTrail} from './security-engine.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const sha=b=>createHash('sha256').update(b).digest('hex');
export const FORMAT='TCL-WORKBENCH-BACKUP-1';
export const RESTORE_CONFIRMATION='RESTORE WORKBENCH';
const SKIP_DIRS=new Set(['react-builds','tmp','cache','screenshots','workspaces','node_modules']);
const MAX_FILE=50*1024*1024,MAX_TOTAL=400*1024*1024;
const ID=/^wb-\d{8}t\d{6}z-[a-f0-9]{6}$/;

function gcm(key,data,aad){const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);c.setAAD(Buffer.from(aad));const ct=Buffer.concat([c.update(data),c.final()]);return {iv:iv.toString('base64'),tag:c.getAuthTag().toString('base64'),ct}}
function ungcm(key,{iv,tag},ct,aad){const d=createDecipheriv('aes-256-gcm',key,Buffer.from(iv,'base64'));d.setAAD(Buffer.from(aad));d.setAuthTag(Buffer.from(tag,'base64'));return Buffer.concat([d.update(ct),d.final()])}

/** Simple length-prefixed archive: [u16 pathLen][path][u32 mode][u64 size][bytes]… */
export function packFiles(entries){const parts=[];for(const {name,mode,data} of entries){const p=Buffer.from(name,'utf8');const h=Buffer.alloc(14);h.writeUInt16BE(p.length,0);h.writeUInt32BE(mode&0o777,2);h.writeBigUInt64BE(BigInt(data.length),6);parts.push(h,p,data)}return Buffer.concat(parts)}
export function unpackFiles(buf){const out=[];let o=0;while(o<buf.length){if(o+14>buf.length)throw hold('Backup archive truncated.');const pl=buf.readUInt16BE(o),mode=buf.readUInt32BE(o+2),size=Number(buf.readBigUInt64BE(o+6));o+=14;
 const name=buf.subarray(o,o+pl).toString('utf8');o+=pl;if(o+size>buf.length)throw hold('Backup archive truncated.');
 if(!name||name.startsWith('/')||name.includes('\\')||name.split('/').some(s=>s===''||s==='.'||s==='..'))throw hold('Unsafe path in backup: '+name.slice(0,60));
 out.push({name,mode,data:buf.subarray(o,o+size)});o+=size}return out}

function collect(base,{includeConfig=true}={}){
 const entries=[],skipped=[];let total=0;
 const roots=[['.private',path.join(base,'.private')],...(includeConfig?[['config',path.join(base,'config')]]:[])];
 for(const [label,root] of roots){if(!fs.existsSync(root))continue;
  (function walk(d,rel){for(const e of fs.readdirSync(d,{withFileTypes:true})){const r=rel+'/'+e.name;const full=path.join(d,e.name);
   if(e.isSymbolicLink()){skipped.push(r+' (link)');continue}
   if(e.isDirectory()){if(SKIP_DIRS.has(e.name)){skipped.push(r+'/ (transient)');continue}walk(full,r);continue}
   if(!e.isFile())continue;if(/\.tmp$/.test(e.name)){continue}
   const st=fs.statSync(full);if(st.size>MAX_FILE){skipped.push(r+' (larger than 50 MB)');continue}
   total+=st.size;if(total>MAX_TOTAL)throw hold('Workbench state exceeds 400 MB; move large artefacts out of .private before backing up.');
   entries.push({name:r,mode:st.mode,data:fs.readFileSync(full)})}})(root,label)}
 return {entries,skipped};
}

export function openWorkbenchBackups(base,{now=()=>Date.now(),platform=process.platform,runner=undefined,version='0.0.0',audit=()=>{},retain=14,escrow=()=>({})}={}){
 const dir=path.join(base,'.backups','workbench');fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyDir=path.join(base,'.private','workbench-backup');
 let local=loadProtectedKey(keyDir,{platform,runner,name:'backup-key'});
 const kitFile=path.join(keyDir,'recovery-kit.public.json');
 const kit=()=>fs.existsSync(kitFile)?JSON.parse(fs.readFileSync(kitFile,'utf8')):null;
 const fileOf=id=>{if(!ID.test(id))throw hold('Invalid backup ID.',400);const f=path.join(dir,id+'.tclbak');if(!fs.existsSync(f))throw hold('Backup not found.',404);return f};
 function readBackup(file){const buf=fs.readFileSync(file);const nl=buf.indexOf(10);if(nl<0||nl>20000)throw hold('Not a TCL Workbench backup.');
  const header=JSON.parse(buf.subarray(0,nl).toString('utf8'));if(header.format!==FORMAT)throw hold('Not a TCL Workbench backup.');return {header,ct:buf.subarray(nl+1)}}

 function createRecoveryKit(passphrase){
  const pw=String(passphrase||'');if(pw.length<16||new Set(pw).size<8)throw hold('Recovery passphrase: at least 16 characters with variety. Write it down and keep it offline.',400);
  const {publicKey,privateKey}=generateKeyPairSync('x25519');const pub=publicKey.export({type:'spki',format:'pem'});
  const salt=randomBytes(16);const kek=scryptSync(pw.normalize('NFKC'),salt,32,{N:65536,r:8,p:1,maxmem:160*1024*1024});
  const enc=gcm(kek,privateKey.export({type:'pkcs8',format:'der'}),'TCL_RECOVERY_KIT_V1');
  const fingerprint='sha256:'+sha(publicKey.export({type:'spki',format:'der'})).slice(0,24);
  const createdAt=new Date(now()).toISOString();
  writeFileAtomic(kitFile,JSON.stringify({format:'TCL-RECOVERY-KIT-PUBLIC-1',publicKey:pub,fingerprint,createdAt},null,2));
  audit('workbench.recovery_kit_created',{fingerprint});
  return {format:'TCL-RECOVERY-KIT-1',createdAt,fingerprint,publicKey:pub,encryptedPrivateKey:{kdf:'scrypt',N:65536,r:8,p:1,salt:salt.toString('base64'),iv:enc.iv,tag:enc.tag,ct:enc.ct.toString('base64')},
   instructions:'Keep this file and its passphrase offline and separate. Together they can restore any TCL Workbench backup made after '+createdAt+' on another PC: node Restore-TCL-Workbench.mjs <backup.tclbak> <this-file>'};
 }
 function create({reason='manual'}={}){
  const {entries,skipped}=collect(base);
  // Key escrow for cross-PC recovery: DPAPI-protected keys cannot be opened on another Windows account,
  // so their plain form travels inside the encrypted payload (readable here, or with the recovery kit).
  for(const [k,v] of Object.entries(escrow()||{}))if(Buffer.isBuffer(v)&&/^[a-z-]+$/.test(k))entries.push({name:'escrow/'+k+'.key',mode:0o600,data:v});
  const manifest=entries.map(e=>({name:e.name,bytes:e.data.length,sha256:sha(e.data)}));
  const plain=gzipSync(packFiles(entries),{level:6});
  const dataKey=randomBytes(32);const body=gcm(dataKey,plain,FORMAT);
  const wraps={local:{alg:'AES-256-GCM',protection:local.protection,...(({iv,tag,ct})=>({iv,tag,ct:ct.toString('base64')}))(gcm(local.key,dataKey,'TCL_BACKUP_LOCAL_WRAP'))}};
  const k=kit();
  if(k){const eph=generateKeyPairSync('x25519');const shared=diffieHellman({privateKey:eph.privateKey,publicKey:createPublicKey(k.publicKey)});
   const kek=Buffer.from(hkdfSync('sha256',shared,Buffer.alloc(0),Buffer.from('TCL_BACKUP_RECOVERY_WRAP'),32));const w=gcm(kek,dataKey,'TCL_BACKUP_RECOVERY_WRAP');
   wraps.recovery={alg:'X25519-HKDF-SHA256-AES-256-GCM',fingerprint:k.fingerprint,epk:eph.publicKey.export({type:'spki',format:'pem'}),iv:w.iv,tag:w.tag,ct:w.ct.toString('base64')}}
  const ts=new Date(now()).toISOString().replace(/[-:]/g,'').replace(/\.\d+Z$/,'z').toLowerCase();
  const id='wb-'+ts+'-'+randomBytes(3).toString('hex');
  const header={format:FORMAT,id,createdAt:new Date(now()).toISOString(),version,reason:String(reason).slice(0,40),host:os.hostname().slice(0,40),files:manifest.length,bytes:manifest.reduce((a,m)=>a+m.bytes,0),
   manifestSha256:sha(JSON.stringify(manifest)),plainSha256:sha(plain),skipped:skipped.slice(0,40),wraps,payload:{iv:body.iv,tag:body.tag,bytes:body.ct.length}};
  writeFileAtomic(path.join(dir,id+'.tclbak'),Buffer.concat([Buffer.from(JSON.stringify(header)+'\n'),body.ct]));
  const v=verify(id);audit('workbench.backup_created',{id,files:header.files,verified:v.ok,recovery:!!wraps.recovery});prune();
  return {...summarise(header),verification:v};
 }
 const summarise=h=>({id:h.id,createdAt:h.createdAt,version:h.version,reason:h.reason,files:h.files,bytes:h.bytes,recoveryKit:h.wraps.recovery?.fingerprint||null,skipped:h.skipped?.length||0});
 function decryptWith(header,ct,dataKey){const plain=ungcm(dataKey,header.payload,ct,FORMAT);if(sha(plain)!==header.plainSha256)throw hold('Backup payload checksum mismatch.');
  const entries=unpackFiles(gunzipSync(plain,{maxOutputLength:MAX_TOTAL+64*1024*1024}));
  const manifest=entries.map(e=>({name:e.name,bytes:e.data.length,sha256:sha(e.data)}));if(sha(JSON.stringify(manifest))!==header.manifestSha256)throw hold('Backup manifest mismatch.');return entries}
 const localKey=header=>{const w=header.wraps.local;return ungcm(local.key,w,Buffer.from(w.ct,'base64'),'TCL_BACKUP_LOCAL_WRAP')};
 function verify(id){
  try{const {header,ct}=readBackup(fileOf(id));const entries=decryptWith(header,ct,localKey(header));
   return {ok:true,id,files:entries.length,checkedAt:new Date(now()).toISOString()}}
  catch(e){return {ok:false,id,error:String(e.message).slice(0,200)}}
 }
 /** Disaster-recovery drill: restore into a temporary folder and prove the stores open. */
 function drill(id){
  const {header,ct}=readBackup(fileOf(id));const entries=decryptWith(header,ct,localKey(header));
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'tcl-dr-'));const checks=[];
  try{
   for(const e of entries){if(e.name.startsWith('escrow/'))continue;const p=path.join(tmp,...e.name.split('/'));fs.mkdirSync(path.dirname(p),{recursive:true});fs.writeFileSync(p,e.data,{mode:0o600})}
   checks.push({check:'FILES_RESTORED',ok:true,detail:entries.filter(e=>!e.name.startsWith('escrow/')).length+' files'});
   checks.push({check:'KEY_ESCROW',ok:entries.some(e=>e.name==='escrow/identity.key')||!fs.existsSync(path.join(tmp,'.private','identity','identity.enc')),detail:entries.some(e=>e.name==='escrow/identity.key')?'identity key escrowed for cross-PC recovery':'no identity store'});
   const pv=path.join(tmp,'.private');
   const tryOpen=(label,keyPath,dataPath,aad)=>{if(!fs.existsSync(dataPath)){checks.push({check:label,ok:true,detail:'not present'});return}
    try{let key;if(keyPath.endsWith('.dpapi')||fs.existsSync(path.join(path.dirname(keyPath),'key.dpapi')))key=loadProtectedKey(path.dirname(keyPath),{platform,runner}).key;else key=fs.readFileSync(keyPath);
     const raw=fs.readFileSync(dataPath);const d=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));if(aad)d.setAAD(Buffer.from(aad));d.setAuthTag(raw.subarray(12,28));Buffer.concat([d.update(raw.subarray(28)),d.final()]);
     checks.push({check:label,ok:true,detail:'decrypted and authenticated'})}catch(e){checks.push({check:label,ok:false,detail:String(e.message).slice(0,120)})}};
   tryOpen('IDENTITY_STORE',path.join(pv,'identity','key.bin'),path.join(pv,'identity','identity.enc'),'TCL_IDENTITY_V1');
   const shipDir=fs.existsSync(path.join(pv,'ship-studio','projects.enc'))?path.join(pv,'ship-studio'):null;
   if(shipDir)tryOpen('BUILD_AND_SHIP_STORE',path.join(shipDir,'key.bin'),path.join(shipDir,'projects.enc'),'TCL_SHIP_V1');else checks.push({check:'BUILD_AND_SHIP_STORE',ok:true,detail:'not present'});
   const log=path.join(pv,'security-events.jsonl');
   if(fs.existsSync(log)){try{const {makeAuditTrailVerifier}=AUDIT;const r=makeAuditTrailVerifier(pv);checks.push({check:'AUDIT_CHAIN',ok:r.ok,detail:r.ok?r.count+' events, chain intact':r.reason})}catch(e){checks.push({check:'AUDIT_CHAIN',ok:false,detail:String(e.message).slice(0,120)})}}
   checks.push({check:'ACCESS_TOKEN',ok:fs.existsSync(path.join(pv,'access.token')),detail:fs.existsSync(path.join(pv,'access.token'))?'present':'missing'});
  }finally{fs.rmSync(tmp,{recursive:true,force:true})}
  const ok=checks.every(c=>c.ok);audit('workbench.dr_drill',{id,ok,checks:checks.length});
  return {ok,id,checks,at:new Date(now()).toISOString()};
 }
 /** Stages a restore; the running Workbench applies it at its next start. */
 function stageRestore(id,{confirmation}){
  if(confirmation!==RESTORE_CONFIRMATION)throw hold('Type '+RESTORE_CONFIRMATION+' to restore the Workbench state.',403);
  const d=drill(id);if(!d.ok)throw hold('The disaster-recovery drill for this backup failed; it will not be restored.');
  const {header,ct}=readBackup(fileOf(id));const entries=decryptWith(header,ct,localKey(header));
  const stage=path.join(base,'.private-restore-'+id);fs.rmSync(stage,{recursive:true,force:true});
  for(const e of entries){if(e.name.startsWith('escrow/'))continue;const p=path.join(stage,...e.name.split('/'));fs.mkdirSync(path.dirname(p),{recursive:true,mode:0o700});fs.writeFileSync(p,e.data,{mode:0o600})}
  writeFileAtomic(path.join(base,'.private-restore-pending.json'),JSON.stringify({id,stage:path.basename(stage),stagedAt:new Date(now()).toISOString()}));
  audit('workbench.restore_staged',{id});
  return {staged:true,id,note:'Restart the Workbench to complete the restore. The current state will be kept in .backups\\workbench\\replaced-<time>.'};
 }
 function list(){return fs.readdirSync(dir).filter(f=>f.endsWith('.tclbak')).sort().reverse().map(f=>{try{return summarise(readBackup(path.join(dir,f)).header)}catch{return {id:f.replace(/\.tclbak$/,''),error:'unreadable'}}})}
 function prune(){const all=fs.readdirSync(dir).filter(f=>/^wb-.*\.tclbak$/.test(f)).sort();for(const f of all.slice(0,Math.max(0,all.length-retain)))fs.rmSync(path.join(dir,f),{force:true})}
 function lastBackupAge(){const l=list()[0];return l?.createdAt?now()-Date.parse(l.createdAt):Infinity}
 function rotateKey(){const nk=randomBytes(32);
  // Re-wrap the data key of every existing backup so they stay restorable here.
  for(const f of fs.readdirSync(dir).filter(x=>x.endsWith('.tclbak'))){const file=path.join(dir,f);const {header,ct}=readBackup(file);const dk=localKey(header);
   const w=gcm(nk,dk,'TCL_BACKUP_LOCAL_WRAP');header.wraps.local={...header.wraps.local,iv:w.iv,tag:w.tag,ct:w.ct.toString('base64')};writeFileAtomic(file,Buffer.concat([Buffer.from(JSON.stringify(header)+'\n'),ct]))}
  const {rewrapKey}=REWRAP;const {pending,target}=rewrapKey(keyDir,nk,{platform,runner,name:'backup-key'});fs.renameSync(pending,target);local={...local,key:nk};
  return {store:'workbench-backups',protection:local.protection,rotatedAt:new Date(now()).toISOString()}}
 return {create,verify,drill,stageRestore,list,createRecoveryKit,kit:()=>{const k=kit();return k?{fingerprint:k.fingerprint,createdAt:k.createdAt}:null},lastBackupAge,rotateKey,protection:()=>local.protection,dir};
}
const AUDIT={makeAuditTrailVerifier:dir=>makeAuditTrail(dir).verify()};
const REWRAP={rewrapKey};

/** Applies a staged restore. Call before anything opens .private. */
export function applyPendingRestore(base){
 const pf=path.join(base,'.private-restore-pending.json');if(!fs.existsSync(pf))return null;
 let p;try{p=JSON.parse(fs.readFileSync(pf,'utf8'))}catch{fs.renameSync(pf,pf+'.invalid');return {applied:false,error:'invalid pending file'}}
 const stage=path.join(base,String(p.stage||''));
 if(!/^\.private-restore-wb-[a-z0-9-]+$/.test(p.stage)||!fs.existsSync(path.join(stage,'.private'))){fs.renameSync(pf,pf+'.invalid');return {applied:false,error:'staged restore missing'}}
 const keep=path.join(base,'.backups','workbench','replaced-'+new Date().toISOString().replace(/[:.]/g,'-'));fs.mkdirSync(keep,{recursive:true,mode:0o700});
 for(const name of ['.private','config']){const cur=path.join(base,name),rest=path.join(stage,name);
  if(!fs.existsSync(rest))continue;
  // The current backup key and recovery-kit public key always survive a restore, so newer backups stay restorable.
  if(name==='.private'&&fs.existsSync(path.join(cur,'workbench-backup'))){fs.rmSync(path.join(rest,'workbench-backup'),{recursive:true,force:true});fs.cpSync(path.join(cur,'workbench-backup'),path.join(rest,'workbench-backup'),{recursive:true})}
  if(fs.existsSync(cur))fs.renameSync(cur,path.join(keep,name));fs.renameSync(rest,cur)}
 fs.rmSync(stage,{recursive:true,force:true});fs.rmSync(pf,{force:true});
 return {applied:true,id:p.id,replacedKeptIn:keep};
}

/** Offline restore helper used by Restore-TCL-Workbench.mjs (another PC, recovery kit). */
export function decryptWithRecoveryKit(backupBuf,kitJson,passphrase){
 const nl=backupBuf.indexOf(10);const header=JSON.parse(backupBuf.subarray(0,nl).toString('utf8'));const ct=backupBuf.subarray(nl+1);
 if(header.format!==FORMAT)throw hold('Not a TCL Workbench backup.');const w=header.wraps.recovery;
 if(!w)throw hold('This backup was made before a recovery kit existed; it can only be restored on the original PC.');
 if(w.fingerprint!==kitJson.fingerprint)throw hold('This backup belongs to a different recovery kit ('+w.fingerprint+').');
 const e=kitJson.encryptedPrivateKey;const kek=scryptSync(String(passphrase).normalize('NFKC'),Buffer.from(e.salt,'base64'),32,{N:e.N,r:e.r,p:e.p,maxmem:160*1024*1024});
 let der;try{der=ungcm(kek,e,Buffer.from(e.ct,'base64'),'TCL_RECOVERY_KIT_V1')}catch{throw hold('Wrong recovery passphrase.',401)}
 const priv=createPrivateKey({key:der,format:'der',type:'pkcs8'});const shared=diffieHellman({privateKey:priv,publicKey:createPublicKey(w.epk)});
 const kek2=Buffer.from(hkdfSync('sha256',shared,Buffer.alloc(0),Buffer.from('TCL_BACKUP_RECOVERY_WRAP'),32));
 const dataKey=ungcm(kek2,w,Buffer.from(w.ct,'base64'),'TCL_BACKUP_RECOVERY_WRAP');
 const plain=ungcm(dataKey,header.payload,ct,FORMAT);if(sha(plain)!==header.plainSha256)throw hold('Backup payload checksum mismatch.');
 return {header,entries:unpackFiles(gunzipSync(plain))};
}
