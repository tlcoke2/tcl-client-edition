/** TCL v0.210.0 — Phases 199–201: Workbench identity.
 * Named user accounts with scrypt password hashes, TOTP multi-factor authentication
 * (RFC 6238) with replay protection, single-use recovery codes, lockout with
 * exponential back-off, enumeration-resistant errors, administrator-set temporary
 * passwords, project memberships and administrative policies.
 * The store is AES-256-GCM encrypted; on Windows its key is protected by DPAPI
 * (CurrentUser), elsewhere by a 0600 key file. Nothing secret is ever returned
 * by the listing functions.
 */
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {randomBytes,scryptSync,createHmac,createCipheriv,createDecipheriv,timingSafeEqual,createHash} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
export const ROLES=Object.freeze(['owner','admin','approver','engineer','viewer','client']);
export const ROLE_LABELS=Object.freeze({owner:'Owner',admin:'Administrator',approver:'Release approver',engineer:'Engineer',viewer:'Viewer',client:'Client'});
export const PROJECT_ROLES=Object.freeze(['engineer','viewer']);
export const DEFAULT_POLICIES=Object.freeze({mfaRequiredRoles:['owner','admin','approver','engineer','viewer'],fourEyesProduction:false,
 stepUpMinutes:10,sessionIdleMinutes:30,sessionMaxHours:8,passwordMinLength:12,lockoutThreshold:5,trustedDeviceDays:30});
const USERNAME=/^[a-z][a-z0-9._-]{2,31}$/;
const COMMON=new Set(['password1234','passwordpassword','123456789012','qwertyuiopas','letmeinletmein','administrator','welcome12345','changeme1234','iloveyou1234','trustno1trustno1']);
const SCRYPT={N:32768,r:8,p:1,keylen:64,maxmem:96*1024*1024};

// ------------------------------- primitives ----------------------------------------
export function hashPassword(password,salt=randomBytes(16)){
 const h=scryptSync(String(password).normalize('NFKC'),salt,SCRYPT.keylen,{N:SCRYPT.N,r:SCRYPT.r,p:SCRYPT.p,maxmem:SCRYPT.maxmem});
 return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${h.toString('base64')}`;
}
export function verifyPassword(password,stored){
 const m=String(stored||'').match(/^scrypt\$(\d+)\$(\d+)\$(\d+)\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$/);if(!m)return false;
 const [,N,r,p,salt,hash]=m;const want=Buffer.from(hash,'base64');
 const got=scryptSync(String(password).normalize('NFKC'),Buffer.from(salt,'base64'),want.length,{N:+N,r:+r,p:+p,maxmem:SCRYPT.maxmem});
 return got.length===want.length&&timingSafeEqual(got,want);
}
const DUMMY_HASH=hashPassword('tcl-dummy-password-for-timing',Buffer.alloc(16,7));
export function passwordProblems(pw,{username='',min=12}={}){
 const p=String(pw||'');const out=[];
 if(p.length<min)out.push('at least '+min+' characters');if(p.length>256)out.push('at most 256 characters');
 if(username&&p.toLowerCase().includes(username.toLowerCase()))out.push('must not contain the username');
 if(COMMON.has(p.toLowerCase())||/^(.)\1+$/.test(p))out.push('is too common');
 if(new Set(p).size<6)out.push('needs more variety (at least 6 different characters)');
 return out;
}
const B32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32Encode(buf){let bits=0,val=0,out='';for(const b of buf){val=(val<<8)|b;bits+=8;while(bits>=5){out+=B32[(val>>>(bits-5))&31];bits-=5}}if(bits>0)out+=B32[(val<<(5-bits))&31];return out}
export function base32Decode(s){const clean=String(s).toUpperCase().replace(/[\s=-]/g,'');let bits=0,val=0;const out=[];for(const c of clean){const i=B32.indexOf(c);if(i<0)throw hold('Invalid base32.',400);val=(val<<5)|i;bits+=5;if(bits>=8){out.push((val>>>(bits-8))&255);bits-=8}}return Buffer.from(out)}
/** RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s). */
export function totp(secret,step){const key=Buffer.isBuffer(secret)?secret:base32Decode(secret);const msg=Buffer.alloc(8);msg.writeBigUInt64BE(BigInt(step));
 const h=createHmac('sha1',key).update(msg).digest();const o=h[h.length-1]&15;const code=((h.readUInt32BE(o)&0x7fffffff)%1_000_000);return String(code).padStart(6,'0')}
const stepOf=ms=>Math.floor(ms/30_000);
const sha=x=>createHash('sha256').update(x).digest('hex');
const eq=(a,b)=>{const x=Buffer.from(String(a)),y=Buffer.from(String(b));return x.length===y.length&&timingSafeEqual(x,y)};
const newId=()=>randomBytes(8).toString('hex');
// v0.282: 20 characters from an alphabet without look-alikes (no 0/O, 1/l/I) and without punctuation, so a
// double-click selects the whole password and it can be read out or typed without mistakes (≈114 bits).
const TEMP_ALPHABET='ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
export const tempPassword=()=>{const b=randomBytes(40);let s='';for(const x of b){if(x>=TEMP_ALPHABET.length*4)continue;s+=TEMP_ALPHABET[x%TEMP_ALPHABET.length];if(s.length===20)break}return s.length===20?s:tempPassword()};

// ------------------------------- key protection --------------------------------------
const PROTECT=`$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;$b=[Convert]::FromBase64String($env:TCL_KEY_IN);$e=[Text.Encoding]::UTF8.GetBytes('TCL_IDENTITY_KEY_V1');[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b,$e,'CurrentUser'))`;
const UNPROTECT=`$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;$b=[Convert]::FromBase64String($env:TCL_KEY_IN);$e=[Text.Encoding]::UTF8.GetBytes('TCL_IDENTITY_KEY_V1');[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect($b,$e,'CurrentUser'))`;
const psSleep=ms=>{try{Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms)}catch{}};
// v0.558: a cold PowerShell start (first spawn after boot, or antivirus scanning powershell.exe) can be slow,
// so the key unwrap retries with a generous timeout instead of failing on the first slow attempt, and on a
// genuine failure it reports the real reason rather than a generic HOLD.
function ps(script,input,runner,{attempts=3,timeout=45000}={}){
 let reason='';
 for(let attempt=1;attempt<=attempts;attempt++){
  const r=runner('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout,windowsHide:true,maxBuffer:1<<20,env:{...process.env,TCL_KEY_IN:input}});
  const out=String(r.stdout||'').trim();
  if(!r.error&&r.status===0&&/^[A-Za-z0-9+/=]+$/.test(out))return Buffer.from(out,'base64');
  if(r.error&&(r.error.code==='ETIMEDOUT'||r.killed))reason='PowerShell did not respond within '+Math.round(timeout/1000)+'s (a cold start or antivirus scan can cause this)';
  else if(r.error&&r.error.code==='ENOENT')reason='powershell.exe was not found on PATH';
  else if(r.error)reason='could not start PowerShell ('+(r.error.code||r.error.message)+')';
  else if(r.status!==0)reason='PowerShell exited with code '+r.status+(String(r.stderr||'').trim()?' — '+String(r.stderr).trim().split(/\r?\n/)[0].slice(0,200):'');
  else reason='unexpected output from PowerShell';
  if(attempt<attempts)psSleep(500*attempt);
 }
 throw hold('Windows DPAPI HOLD: the identity key could not be protected/unprotected under this Windows account. '+reason+'. Try starting the Workbench again — the first PowerShell start after a reboot is often slow; if it persists, allow powershell.exe and this folder in your antivirus.');}
/** Loads (or creates) a 32-byte key; DPAPI-wrapped on Windows. Returns {key, protection}. */
export function loadProtectedKey(dir,{platform=process.platform,runner=spawnSync,name='key'}={}){
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const dp=path.join(dir,name+'.dpapi'),plain=path.join(dir,name+'.bin');
 for(const f of [dir,dp,plain])if(fs.existsSync(f)&&fs.lstatSync(f).isSymbolicLink())throw hold('Symlinked key path refused.');
 if(fs.existsSync(dp)){const k=ps(UNPROTECT,fs.readFileSync(dp,'utf8').trim(),runner);if(k.length!==32)throw hold('Invalid protected key.');return {key:k,protection:'WINDOWS_DPAPI_CURRENT_USER',file:dp}}
 if(fs.existsSync(plain)){const k=fs.readFileSync(plain);if(k.length!==32)throw hold('Invalid key file.');
  if(platform==='win32'){try{writeFileAtomic(dp,ps(PROTECT,k.toString('base64'),runner).toString('base64'));fs.rmSync(plain);return {key:k,protection:'WINDOWS_DPAPI_CURRENT_USER',file:dp}}catch{}}
  return {key:k,protection:'FILE_0600',file:plain}}
 const k=randomBytes(32);
 if(platform==='win32'){writeFileAtomic(dp,ps(PROTECT,k.toString('base64'),runner).toString('base64'));return {key:k,protection:'WINDOWS_DPAPI_CURRENT_USER',file:dp}}
 writeFileAtomic(plain,k);return {key:k,protection:'FILE_0600',file:plain};
}
export function rewrapKey(dir,newKey,{platform=process.platform,runner=spawnSync,name='key'}={}){
 const dp=path.join(dir,name+'.dpapi'),plain=path.join(dir,name+'.bin');
 if(platform==='win32'){writeFileAtomic(dp+'.new',ps(PROTECT,newKey.toString('base64'),runner).toString('base64'));return {pending:dp+'.new',target:dp}}
 writeFileAtomic(plain+'.new',newKey);return {pending:plain+'.new',target:plain};
}
export function sealJson(key,obj,aad){const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);c.setAAD(Buffer.from(aad));const ct=Buffer.concat([c.update(JSON.stringify(obj),'utf8'),c.final()]);return Buffer.concat([iv,c.getAuthTag(),ct])}
export function openJson(key,raw,aad){const d=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));d.setAAD(Buffer.from(aad));d.setAuthTag(raw.subarray(12,28));return JSON.parse(Buffer.concat([d.update(raw.subarray(28)),d.final()]).toString('utf8'))}

// ------------------------------- store ------------------------------------------------
const AAD='TCL_IDENTITY_V1';
export function openIdentity(privateDir,{now=()=>Date.now(),platform=process.platform,runner=spawnSync}={}){
 const dir=path.join(privateDir,'identity');
 let {key,protection}=loadProtectedKey(dir,{platform,runner});
 const file=path.join(dir,'identity.enc');
 let state={version:1,users:[],policies:{...DEFAULT_POLICIES},projectAccess:{}};
 if(fs.existsSync(file)){
  const raw=fs.readFileSync(file);
  try{state=openJson(key,raw,AAD)}catch{
   // Interrupted key rotation: the previous key may still be the valid one.
   const old=path.join(dir,'key.previous');
   if(fs.existsSync(old)){try{const k=fs.readFileSync(old);state=openJson(k,raw,AAD);key=k}catch{throw hold('Identity store integrity HOLD. Restore from a Workbench backup.')}}
   else throw hold('Identity store integrity HOLD. Restore from a Workbench backup.');
  }
  state.policies={...DEFAULT_POLICIES,...(state.policies||{})};state.projectAccess??={};
 }
 const save=()=>writeFileAtomic(file,sealJson(key,state,AAD));
 const byId=id=>{const u=state.users.find(x=>x.id===id);if(!u)throw hold('User not found.',404);return u};
 const byName=n=>state.users.find(x=>x.username===String(n||'').trim().toLowerCase());
 const activeOwners=()=>state.users.filter(u=>u.role==='owner'&&!u.disabled);
 const publicUser=u=>({id:u.id,username:u.username,displayName:u.displayName,orgId:u.orgId||'default',role:u.role,roleLabel:ROLE_LABELS[u.role],disabled:!!u.disabled,mfaEnabled:!!u.mfa?.enabled,
  recoveryCodesLeft:(u.recoveryCodes||[]).filter(c=>!c.used).length,mustChangePassword:!!u.mustChangePassword,lockedUntil:u.lockedUntil&&u.lockedUntil>now()?new Date(u.lockedUntil).toISOString():null,
  createdAt:u.createdAt,lastLoginAt:u.lastLoginAt||null,passwordChangedAt:u.passwordChangedAt||null});
 const mfaRequired=u=>state.policies.mfaRequiredRoles.includes(u.role);

 function status(){return {accountsEnabled:state.users.length>0,users:state.users.length,owners:activeOwners().length,protection,mfaEnrolled:state.users.filter(u=>u.mfa?.enabled).length}}
 function createUser({username,displayName,role,password=null,orgId='default'},{actorRole='owner',bootstrap=false}={}){
  const name=String(username||'').trim().toLowerCase();
  if(!USERNAME.test(name))throw hold('Username: 3–32 characters, starting with a letter; letters, digits, dot, dash or underscore.',400);
  if(byName(name))throw hold('That username is already in use.',409);
  if(!ROLES.includes(role))throw hold('Unknown role.',400);
  if(!bootstrap&&role==='owner'&&actorRole!=='owner')throw hold('Only an owner can create another owner.',403);
  if(bootstrap&&(state.users.length||role!=='owner'))throw hold('The first account must be an owner and can only be created once.',409);
  const temp=password==null;const pw=temp?tempPassword():String(password);
  const probs=passwordProblems(pw,{username:name,min:state.policies.passwordMinLength});if(probs.length)throw hold('Password '+probs.join(', ')+'.',400);
  if(!/^[a-z][a-z0-9-]{2,31}$/.test(String(orgId)))throw hold('Invalid organisation.',400);
  const u={id:newId(),orgId:String(orgId),username:name,displayName:String(displayName||name).trim().slice(0,60)||name,role,passwordHash:hashPassword(pw),mustChangePassword:temp,
   mfa:null,recoveryCodes:[],failed:0,lockedUntil:0,disabled:false,createdAt:new Date(now()).toISOString(),passwordChangedAt:new Date(now()).toISOString()};
  state.users.push(u);save();return {user:publicUser(u),temporaryPassword:temp?pw:null};
 }
 /** Password step. Errors never reveal whether the username exists. */
 function authenticate(username,password){
  const u=byName(username);const bad=hold('Username or password is incorrect.',401);
  if(!u){verifyPassword(password,DUMMY_HASH);throw bad}
  if(u.lockedUntil&&u.lockedUntil>now())throw hold('Account temporarily locked after repeated failures. Try again later or ask an administrator.',423);
  const ok=verifyPassword(password,u.passwordHash);
  if(!ok){u.failed=(u.failed||0)+1;const t=state.policies.lockoutThreshold;if(u.failed>=t)u.lockedUntil=now()+Math.min(24*3600_000,15*60_000*2**(u.failed-t));save();throw bad}
  if(u.disabled){verifyPassword(password,DUMMY_HASH);throw bad}
  u.failed=0;u.lockedUntil=0;
  if(!u.mfa?.enabled){u.lastLoginAt=new Date(now()).toISOString()}save();
  return {user:publicUser(u),mfaRequired:!!u.mfa?.enabled};
 }
 function verifyMfa(userId,code){
  const u=byId(userId);if(!u.mfa?.enabled)throw hold('Multi-factor authentication is not enabled for this account.',400);
  if(u.lockedUntil&&u.lockedUntil>now())throw hold('Account temporarily locked after repeated failures.',423);
  const c=String(code||'').replace(/\s/g,'');
  if(/^\d{6}$/.test(c)){const s=stepOf(now());for(const d of [0,-1,1]){const st=s+d;if(st>(u.mfa.lastStep||0)&&eq(totp(u.mfa.secret,st),c)){u.mfa.lastStep=st;u.failed=0;u.lastLoginAt=new Date(now()).toISOString();save();return {method:'totp'}}}}
  else if(/^[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i.test(c)){const h=sha('TCL-RC|'+u.id+'|'+c.toLowerCase());const rc=(u.recoveryCodes||[]).find(x=>!x.used&&eq(x.hash,h));
   if(rc){rc.used=new Date(now()).toISOString();u.failed=0;u.lastLoginAt=rc.used;save();return {method:'recovery_code',remaining:u.recoveryCodes.filter(x=>!x.used).length}}}
  u.failed=(u.failed||0)+1;const t=state.policies.lockoutThreshold;if(u.failed>=t)u.lockedUntil=now()+Math.min(24*3600_000,15*60_000*2**(u.failed-t));save();
  throw hold('That code is not valid. Codes change every 30 seconds and cannot be reused.',401);
 }
 function beginMfa(userId){const u=byId(userId);const secret=base32Encode(randomBytes(20));u.mfaPending={secret,at:now()};save();
  return {secret,secretGrouped:secret.match(/.{1,4}/g).join(' '),uri:`otpauth://totp/${encodeURIComponent('TCL Workbench:'+u.username)}?secret=${secret}&issuer=${encodeURIComponent('TCL Workbench')}&algorithm=SHA1&digits=6&period=30`}}
 const genCodes=u=>{const codes=Array.from({length:10},()=>randomBytes(6).toString('hex').match(/.{4}/g).join('-').replace(/^(\w{4}-\w{4}-\w{4}).*/,'$1'));u.recoveryCodes=codes.map(c=>({hash:sha('TCL-RC|'+u.id+'|'+c),used:null}));return codes};
 function confirmMfa(userId,code){const u=byId(userId);const p=u.mfaPending;if(!p||now()-p.at>15*60_000)throw hold('Start multi-factor setup again (the setup key expired).',400);
  const s=stepOf(now());const c=String(code||'').replace(/\s/g,'');const hit=[0,-1,1].map(d=>s+d).find(st=>eq(totp(p.secret,st),c));
  if(hit==null)throw hold('That code does not match. Check the time on your phone and try the next code.',400);
  u.mfa={enabled:true,secret:p.secret,lastStep:hit,enabledAt:new Date(now()).toISOString()};delete u.mfaPending;u.trustedDevices=[];const codes=genCodes(u);save();return {recoveryCodes:codes}}
 function regenerateRecoveryCodes(userId){const u=byId(userId);if(!u.mfa?.enabled)throw hold('Enable multi-factor authentication first.',400);const codes=genCodes(u);save();return {recoveryCodes:codes}}
 function changePassword(userId,current,next){const u=byId(userId);if(!verifyPassword(current,u.passwordHash))throw hold('Current password is incorrect.',401);
  if(eq(String(current),String(next)))throw hold('Choose a different password.',400);
  const probs=passwordProblems(next,{username:u.username,min:state.policies.passwordMinLength});if(probs.length)throw hold('Password '+probs.join(', ')+'.',400);
  u.passwordHash=hashPassword(next);u.mustChangePassword=false;u.passwordChangedAt=new Date(now()).toISOString();u.trustedDevices=[];save();return publicUser(u)}
 function guardOwner(u,change){if(u.role==='owner'&&!u.disabled&&change&&activeOwners().length<=1)throw hold('The last active owner cannot be removed, disabled or demoted.',409)}
 function updateUser(userId,{role,disabled,displayName,orgId},{actorRole,actorId}){
  const u=byId(userId);
  if(orgId!==undefined){if(actorRole!=='owner')throw hold('Only an owner can move a user to another organisation.',403);if(!/^[a-z][a-z0-9-]{2,31}$/.test(String(orgId)))throw hold('Invalid organisation.',400);u.orgId=String(orgId)}
  if((u.role==='owner'||role==='owner')&&actorRole!=='owner')throw hold('Only an owner can change an owner account or grant the owner role.',403);
  if(role!==undefined){if(!ROLES.includes(role))throw hold('Unknown role.',400);guardOwner(u,role!=='owner');u.role=role}
  if(disabled!==undefined){if(disabled&&userId===actorId)throw hold('You cannot disable your own account.',409);guardOwner(u,!!disabled);u.disabled=!!disabled}
  if(displayName!==undefined)u.displayName=String(displayName).trim().slice(0,60)||u.username;
  save();return publicUser(u);
 }
 function resetPassword(userId,{actorRole}){const u=byId(userId);if(u.role==='owner'&&actorRole!=='owner')throw hold('Only an owner can reset an owner.',403);
  const pw=tempPassword();u.passwordHash=hashPassword(pw);u.mustChangePassword=true;u.failed=0;u.lockedUntil=0;u.passwordChangedAt=new Date(now()).toISOString();u.trustedDevices=[];save();return {user:publicUser(u),temporaryPassword:pw}}
 function resetMfa(userId,{actorRole}){const u=byId(userId);if(u.role==='owner'&&actorRole!=='owner')throw hold('Only an owner can reset an owner.',403);u.mfa=null;u.recoveryCodes=[];delete u.mfaPending;u.trustedDevices=[];save();return publicUser(u)}
 /** v0.714: clear a lockout (and failed-attempt counter) WITHOUT changing the password — for an account locked out by repeated failures. */
 function unlock(userId){const u=byId(userId);u.failed=0;u.lockedUntil=0;save();return publicUser(u)}
 function deleteUser(userId,{actorRole,actorId}){const u=byId(userId);if(userId===actorId)throw hold('You cannot delete your own account.',409);if(u.role==='owner'&&actorRole!=='owner')throw hold('Only an owner can delete an owner.',403);
  guardOwner(u,true);state.users=state.users.filter(x=>x.id!==userId);for(const m of Object.values(state.projectAccess))delete m[userId];save();return {deleted:u.username}}
 /** Break-glass: someone with the local access token (i.e. file access to .private on this PC). */
 function recoverOwner(username){
  // v0.282: the local access token already proves you are at this PC, so a forgotten username is not a dead end.
  if(!String(username||'').trim()){const owners=state.users.filter(x=>x.role==='owner');if(owners.length===1)username=owners[0].username;
   else if(!owners.length)throw hold('There is no owner account yet.',404);else throw hold('There are several owner accounts: '+owners.map(x=>x.username).join(', ')+'. Enter the one to reset.',409)}
  const u=byName(username);if(!u||u.role!=='owner')throw hold('No owner account with that username.',404);
  const pw=tempPassword();u.passwordHash=hashPassword(pw);u.mustChangePassword=true;u.mfa=null;u.recoveryCodes=[];u.failed=0;u.lockedUntil=0;u.disabled=false;u.trustedDevices=[];save();return {user:publicUser(u),temporaryPassword:pw}}
 /** v0.258: "remember this device" — after a successful code, the browser may keep a device token
  * (stored here only as a SHA-256 hash) that skips the code at sign-in for trustedDeviceDays.
  * The password is still required. Tokens die when the password or MFA changes, and can be revoked. */
 const deviceLabel=ua=>{const s=String(ua||'');const b=/Edg\//.test(s)?'Edge':/OPR\//.test(s)?'Opera':/Firefox\//.test(s)?'Firefox':/Chrome\//.test(s)?'Chrome':/Safari\//.test(s)?'Safari':'Browser';
  const o=/Windows/.test(s)?'Windows':/Mac OS X/.test(s)?'macOS':/Android/.test(s)?'Android':/iPhone|iPad/.test(s)?'iOS':/Linux/.test(s)?'Linux':'unknown system';return b+' on '+o};
 const liveDevices=u=>(u.trustedDevices||[]).filter(d=>d.expiresAt>now());
 function trustDevice(userId,{userAgent}={}){const u=byId(userId);const days=state.policies.trustedDeviceDays;
  if(!days)throw hold('Remembering devices is turned off by the owner.',403);if(!u.mfa?.enabled)throw hold('Enable multi-factor authentication first.',400);
  const token=randomBytes(32).toString('base64url'),id=randomBytes(8).toString('hex');
  u.trustedDevices=[...liveDevices(u),{id,hash:sha('TCL-DEV|'+u.id+'|'+token),label:deviceLabel(userAgent),createdAt:now(),lastUsedAt:now(),expiresAt:now()+days*86400_000}].slice(-10);save();
  return {cookie:u.id+'.'+token,id,maxAgeSeconds:days*86400,expiresAt:new Date(now()+days*86400_000).toISOString()}}
 function checkTrustedDevice(userId,cookie){const u=state.users.find(x=>x.id===userId);if(!u||!u.mfa?.enabled||!state.policies.trustedDeviceDays)return false;
  const m=String(cookie||'').match(/^([a-f0-9]{8,64})\.([A-Za-z0-9_-]{40,60})$/);if(!m||m[1]!==u.id)return false;
  const h=sha('TCL-DEV|'+u.id+'|'+m[2]);const d=liveDevices(u).find(x=>eq(x.hash,h));if(!d)return false;
  d.lastUsedAt=now();u.lastLoginAt=new Date(now()).toISOString();save();return {id:d.id,label:d.label}}
 function listDevices(userId){const u=byId(userId);return liveDevices(u).map(d=>({id:d.id,label:d.label,createdAt:new Date(d.createdAt).toISOString(),lastUsedAt:new Date(d.lastUsedAt).toISOString(),expiresAt:new Date(d.expiresAt).toISOString()}))}
 function revokeDevices(userId,id=null){const u=byId(userId);const before=liveDevices(u).length;u.trustedDevices=id?liveDevices(u).filter(d=>d.id!==id):[];save();return {revoked:before-u.trustedDevices.length}}
 function setPolicies(p,{actorRole}){if(actorRole!=='owner')throw hold('Only an owner can change security policies.',403);
  const n={...state.policies};
  if(p.mfaRequiredRoles!==undefined){const r=[...new Set((p.mfaRequiredRoles||[]).filter(x=>ROLES.includes(x)))];for(const must of ['owner','admin','approver'])if(!r.includes(must))r.push(must);n.mfaRequiredRoles=r}
  for(const k of ['fourEyesProduction'])if(p[k]!==undefined)n[k]=!!p[k];
  const num=(k,lo,hi)=>{if(p[k]!==undefined){const v=Number(p[k]);if(!Number.isInteger(v)||v<lo||v>hi)throw hold(k+' must be '+lo+'–'+hi+'.',400);n[k]=v}};
  num('stepUpMinutes',1,60);num('trustedDeviceDays',0,90);num('sessionIdleMinutes',5,240);num('sessionMaxHours',1,24);num('passwordMinLength',12,64);num('lockoutThreshold',3,10);
  state.policies=n;save();return n}
 function grantProject(projectId,userId,role){if(!/^[a-f0-9]{24}$/.test(projectId))throw hold('Invalid project.',400);byId(userId);
  const m=state.projectAccess[projectId]??={};if(role==null||role==='none')delete m[userId];else{if(!PROJECT_ROLES.includes(role))throw hold('Project role must be engineer or viewer.',400);m[userId]=role}save();return {...m}}
 function projectRole(user,projectId){if(!user)return null;if(['owner','admin','approver'].includes(user.role))return user.role==='approver'?'viewer':'engineer';
  const r=state.projectAccess[projectId]?.[user.id]||null;if(!r)return null;return user.role==='viewer'?'viewer':r}
 function forgetProject(projectId){if(state.projectAccess[projectId]){delete state.projectAccess[projectId];save()}}
 function rotateKey(){
  const nk=randomBytes(32);const {pending,target}=rewrapKey(dir,nk,{platform,runner});
  fs.writeFileSync(path.join(dir,'key.previous'),key,{mode:0o600});
  writeFileAtomic(file+'.new',sealJson(nk,state,AAD));
  fs.renameSync(pending,target);fs.renameSync(file+'.new',file);key=nk;fs.rmSync(path.join(dir,'key.previous'),{force:true});
  return {store:'identity',protection,rotatedAt:new Date(now()).toISOString()};
 }
 return {status,createUser,authenticate,verifyMfa,beginMfa,confirmMfa,regenerateRecoveryCodes,changePassword,updateUser,resetPassword,resetMfa,unlock,deleteUser,recoverOwner,
  setPolicies,grantProject,projectRole,forgetProject,rotateKey,mfaRequired,trustDevice,checkTrustedDevice,listDevices,revokeDevices,
  user:id=>{const u=state.users.find(x=>x.id===id);return u?publicUser(u):null},list:()=>state.users.map(publicUser),policies:()=>({...state.policies}),
  projectAccess:id=>({...(state.projectAccess[id]||{})}),protection:()=>protection,
  /** Plain key for the encrypted backup payload only (cross-PC disaster recovery). */
  escrowKey:()=>Buffer.from(key)};
}
