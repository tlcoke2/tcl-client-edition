/** TCL v0.210.0 — Phases 199–210 HTTP layer: sign-in, MFA, step-up, self-service,
 * user/role/project administration, policies, Workbench backups and recovery,
 * key rotation, platform posture and diagnostics.
 *
 * Setup mode: until the first owner account exists the Workbench behaves exactly as
 * before (the local access token opens an owner session). Creating the owner account
 * ends setup mode: from then on everyone signs in with a named account and the access
 * token is only a break-glass recovery credential (proof of file access on this PC).
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {randomBytes,timingSafeEqual} from 'node:crypto';
import {routeRule,authorize,permissionsFor} from './phase200-access.mjs';
import {ROLES,ROLE_LABELS} from './phase199-identity.mjs';
import {RESTORE_CONFIRMATION} from './phase206-workbench-backup.mjs';
import {writeFileAtomic,checkProgramIntegrity,redactText} from './phase208-reliability.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
export const RECOVER_PHRASE='RECOVER OWNER',ROTATE_PHRASE='ROTATE KEYS',DELETE_USER_PHRASE='DELETE USER';
const SETUP_USER=Object.freeze({id:'setup-owner',username:'owner',displayName:'Local owner',role:'owner'});
const same=(a,b)=>{const x=Buffer.from(String(a)),y=Buffer.from(String(b));return x.length===y.length&&timingSafeEqual(x,y)};

export function createWorkbenchAccess({base,privateDir,version,accessToken,identity,sessions,backups,errorLog,audit,host,secure=false,deployVault=null,rotateShipKey=async()=>null,now=()=>Date.now(),commercial=null,projectOrg=()=>null,enterprise=null,repairRoutes=null,shieldRoutes=null}){
 const opsFile=path.join(privateDir,'workbench-ops.json');
 const ops=()=>{try{return JSON.parse(fs.readFileSync(opsFile,'utf8'))}catch{return {}}};
 const setOps=patch=>writeFileAtomic(opsFile,JSON.stringify({...ops(),...patch},null,2));
 const challenges=new Map();const attempts=new Map();
 const cookieOf=req=>(req.headers.cookie||'').match(/(?:^|;\s*)sid=([A-Za-z0-9_-]+)/)?.[1]||null;
 const sec=secure?'; Secure':''; // v0.594: Secure cookies when served behind HTTPS (hosted/Railway)
 const setCookie=sid=>({'Set-Cookie':`sid=${sid}; HttpOnly; SameSite=Strict; Path=/${sec}; Max-Age=${identity.policies().sessionMaxHours*3600}`});
 const clearCookie={'Set-Cookie':`sid=; HttpOnly; SameSite=Strict; Path=/${sec}; Max-Age=0`};
 // v0.258: "remember this device" cookie — only ever sent to /api/auth/*, never readable by page scripts.
 const deviceOf=req=>(req.headers.cookie||'').match(/(?:^|;\s*)tdev=([A-Za-z0-9_.-]+)/)?.[1]||null;
 const deviceCookie=(v,maxAge)=>`tdev=${v}; HttpOnly; SameSite=Strict; Path=/api/auth${sec}; Max-Age=${maxAge}`;
 /** Sliding one-minute windows: a global ceiling plus a per-key (username / endpoint) limit. */
 const throttle=(key='global',limit=8)=>{const t=now();for(const [k,lim] of [['*',40],[key,limit]]){const a=attempts.get(k)||[];while(a.length&&a[0]<t-60_000)a.shift();if(a.length>=lim)throw hold('Too many sign-in attempts. Wait a minute.',429);a.push(t);attempts.set(k,a)}};
 const restrictionFor=u=>u.mustChangePassword?'password':(identity.mfaRequired(u)&&!u.mfaEnabled?'mfa':null);

 /** Resolves the session context for a request (null if not signed in). */
 function resolve(req){
  const s=sessions.get(cookieOf(req));if(!s)return null;
  if(!s.setup){const u=identity.user(s.userId);if(!u||u.disabled){sessions.revoke({userId:s.userId});return null}s.user=u}
  else if(identity.status().accountsEnabled){sessions.revoke({userId:SETUP_USER.id});return null}
  return {user:s.user,session:s,setup:!!s.setup,restricted:s.restricted||null,mfaEnabled:!!s.user.mfaEnabled,fresh:sessions.fresh(s)};
 }
 function me(ctx){const p=identity.policies();return {user:{id:ctx.user.id,username:ctx.user.username,displayName:ctx.user.displayName,role:ctx.user.role,roleLabel:ROLE_LABELS[ctx.user.role],mfaEnabled:!!ctx.user.mfaEnabled,recoveryCodesLeft:ctx.user.recoveryCodesLeft??null},
  setupMode:ctx.setup,restricted:ctx.restricted,permissions:permissionsFor(ctx.user.role),stepUpFresh:ctx.fresh,policies:{stepUpMinutes:p.stepUpMinutes,sessionIdleMinutes:p.sessionIdleMinutes,mfaRequired:identity.mfaRequired(ctx.user)},version}}
 /** Gate run for every /api request after resolve(). Returns a denial object or null. */
 function guard(ctx,method,pathname){
  const rule=routeRule(method,pathname);
  return authorize({ctx,rule,projectRole:(u,pid)=>{if(ctx.setup)return 'engineer';const org=projectOrg(pid);if(u.role!=='owner'&&org&&org!==(u.orgId||'default'))return null;return identity.projectRole(u,pid)},policies:identity.policies()});
 }
 const visibleProjects=(ctx,list)=>{if(ctx.setup||ctx.user.role==='owner')return list;const mine=list.filter(p=>(p.orgId||'default')===(ctx.user.orgId||'default'));return ['admin','approver'].includes(ctx.user.role)?mine:mine.filter(p=>identity.projectRole(ctx.user,p.id))};

 // ------------------------------- public (pre-session) --------------------------------
 async function handlePublic(req,res,pathname,o){try{return await handlePublicInner(req,res,pathname,o)}catch(e){if(e.statusCode){o.reply(res,e.statusCode,{error:String(e.message).slice(0,300)});return true}if(/Request too large|Malformed JSON/.test(e.message)){o.reply(res,400,{error:e.message});return true}throw e}}
 async function handlePublicInner(req,res,pathname,{reply,bodyJson}){
  if(req.method==='GET'&&pathname==='/api/auth/state'){const st=identity.status();return reply(res,200,{accountsEnabled:st.accountsEnabled,version,trustedDeviceDays:identity.policies().trustedDeviceDays}),true}
  if(req.method!=='POST')return false;
  if(pathname==='/api/login'){throttle('token',8);const b=await bodyJson(req);
   if(identity.status().accountsEnabled){audit('auth.token_login_refused',{});reply(res,409,{error:'This Workbench uses named accounts. Sign in with your username and password.',accounts:true});return true}
   if(!same(b.token||'',accessToken)){audit('auth.login_denied',{source:'loopback'});reply(res,401,{error:'Incorrect local access token.'});return true}
   const sid=sessions.create(SETUP_USER,{setup:true,userAgent:req.headers['user-agent']});audit('auth.login',{source:'loopback',mode:'setup'});
   reply(res,200,{ok:true,setupMode:true},setCookie(sid));return true}
  if(pathname==='/api/auth/login'){const b=await bodyJson(req,4000);throttle('user:'+String(b.username||'').trim().toLowerCase().slice(0,40),8);
   if(!identity.status().accountsEnabled){reply(res,409,{error:'No accounts exist yet. Open the Workbench with Start-ControlCentre.ps1 and create the owner account.'});return true}
   let r;try{r=identity.authenticate(b.username,b.password)}catch(e){audit('auth.signin_failed',{username:String(b.username||'').slice(0,32).toLowerCase(),reason:e.statusCode===423?'locked':'invalid'});throw e}
   if(r.mfaRequired){const dev=identity.checkTrustedDevice(r.user.id,deviceOf(req));
    if(dev){const restricted=restrictionFor(r.user);const sid=sessions.create(r.user,{restricted,userAgent:req.headers['user-agent']});audit('auth.signin',{username:r.user.username,mfa:'trusted_device',device:dev.label,restricted:restricted||'none'});
     reply(res,200,{ok:true,restricted,trustedDevice:true},setCookie(sid));return true}
    const c=randomBytes(24).toString('base64url');challenges.set(c,{userId:r.user.id,at:now(),tries:0});for(const [k,v] of challenges)if(now()-v.at>300_000)challenges.delete(k);
    reply(res,200,{mfaRequired:true,challenge:c});return true}
   const restricted=restrictionFor(r.user);const sid=sessions.create(r.user,{restricted,userAgent:req.headers['user-agent']});audit('auth.signin',{username:r.user.username,mfa:false,restricted:restricted||'none'});
   reply(res,200,{ok:true,restricted},setCookie(sid));return true}
  if(pathname==='/api/auth/mfa'){throttle('mfa',20);const b=await bodyJson(req,2000);const ch=challenges.get(String(b.challenge||''));
   if(!ch||now()-ch.at>300_000){challenges.delete(String(b.challenge||''));reply(res,401,{error:'Sign-in expired. Enter your password again.'});return true}
   if(++ch.tries>5){challenges.delete(b.challenge);reply(res,429,{error:'Too many codes tried. Sign in again.'});return true}
   const u0=identity.user(ch.userId);let m;try{m=identity.verifyMfa(ch.userId,b.code)}catch(e){audit('auth.mfa_failed',{username:u0?.username||'?'});throw e}
   challenges.delete(b.challenge);const u=identity.user(ch.userId);const restricted=restrictionFor(u);
   const sid=sessions.create(u,{mfa:true,restricted,userAgent:req.headers['user-agent']});audit('auth.signin',{username:u.username,mfa:m.method,restricted:restricted||'none'});
   const cookies=[setCookie(sid)['Set-Cookie']];let remembered=null;
   if(b.remember===true&&m.method==='totp'){try{const t=identity.trustDevice(u.id,{userAgent:req.headers['user-agent']});cookies.push(deviceCookie(t.cookie,t.maxAgeSeconds));remembered=t.expiresAt;audit('auth.device_trusted',{username:u.username})}catch{}}
   reply(res,200,{ok:true,restricted,recoveryCodesLeft:m.remaining??null,rememberedUntil:remembered},{'Set-Cookie':cookies});return true}
  if(pathname==='/api/auth/recover'){throttle('recover',4);const b=await bodyJson(req,4000);
   if(!same(b.token||'',accessToken)){audit('auth.recover_denied',{});reply(res,401,{error:'Incorrect local access token.'});return true}
   if(b.confirmation!==RECOVER_PHRASE){reply(res,403,{error:'Type '+RECOVER_PHRASE+' to reset an owner account.'});return true}
   const r=identity.recoverOwner(b.username);sessions.revoke({userId:r.user.id});audit('auth.owner_recovered',{username:r.user.username});
   reply(res,200,{username:r.user.username,temporaryPassword:r.temporaryPassword,note:'Sign in with this temporary password, choose a new one and set up multi-factor authentication again.'});return true}
  return false;
 }

 // ------------------------------- signed-in endpoints ---------------------------------
 async function handle(req,res,pathname,ctx,o){try{return await handleInner(req,res,pathname,ctx,o)}catch(e){if(e.statusCode){o.reply(res,e.statusCode,{error:String(e.message).slice(0,300),...(e.statusCode===401&&/authenticator/.test(e.message)?{}:{})});return true}if(/Request too large|Malformed JSON/.test(e.message)){o.reply(res,400,{error:e.message});return true}throw e}}
 async function handleInner(req,res,pathname,ctx,{reply,bodyJson,url}){
  const post=req.method==='POST';
  if(pathname==='/api/auth/logout'&&post){sessions.revoke({short:ctx.session.short});audit('auth.signout',{});reply(res,200,{ok:true},clearCookie);return true}
  if(pathname==='/api/auth/step-up'&&post){const b=await bodyJson(req,1000);if(ctx.setup||!ctx.mfaEnabled){reply(res,200,{ok:true,fresh:true});return true}
   identity.verifyMfa(ctx.user.id,b.code);ctx.session.mfaAt=now();audit('auth.step_up',{});reply(res,200,{ok:true,fresh:true});return true}
  if(pathname==='/api/me'&&!post){reply(res,200,me(ctx));return true}
  if(pathname==='/api/me/password'&&post){if(ctx.setup)throw hold('Create the owner account first.',400);const b=await bodyJson(req,2000);
   const u=identity.changePassword(ctx.user.id,b.current,b.next);sessions.revoke({userId:u.id,exceptKey:ctx.session.key});ctx.session.user=u;ctx.session.restricted=restrictionFor(u);sessions.refreshUser(u);
   audit('auth.password_changed',{});reply(res,200,me({...ctx,user:u,restricted:ctx.session.restricted}));return true}
  if(pathname==='/api/me/mfa/begin'&&post){if(ctx.setup)throw hold('Create the owner account first.',400);if(ctx.user.mfaEnabled&&!ctx.fresh){reply(res,401,{error:'Confirm with your current authenticator code first.',stepUp:true});return true}
   reply(res,200,identity.beginMfa(ctx.user.id));return true}
  if(pathname==='/api/me/mfa/confirm'&&post){const b=await bodyJson(req,1000);const r=identity.confirmMfa(ctx.user.id,b.code);const u=identity.user(ctx.user.id);
   ctx.session.user=u;ctx.session.mfaAt=now();ctx.session.restricted=restrictionFor(u);sessions.revoke({userId:u.id,exceptKey:ctx.session.key});audit('auth.mfa_enabled',{});
   reply(res,200,{recoveryCodes:r.recoveryCodes,me:me({...ctx,user:u,restricted:ctx.session.restricted,mfaEnabled:true,fresh:true})});return true}
  if(pathname==='/api/me/mfa/recovery-codes'&&post){if(!ctx.fresh){reply(res,401,{error:'Confirm with your authenticator code first.',stepUp:true});return true}
   const r=identity.regenerateRecoveryCodes(ctx.user.id);audit('auth.recovery_codes_regenerated',{});reply(res,200,r);return true}
  if(pathname==='/api/me/devices'&&!post){reply(res,200,{devices:ctx.setup?[]:identity.listDevices(ctx.user.id),days:identity.policies().trustedDeviceDays});return true}
  if(pathname==='/api/me/devices/revoke'&&post){if(ctx.setup)throw hold('Create the owner account first.',400);const b=await bodyJson(req,500);const r=identity.revokeDevices(ctx.user.id,b.all?null:String(b.id||''));audit('auth.devices_revoked',{count:r.revoked});
   reply(res,200,r,b.all?{'Set-Cookie':deviceCookie('',0)}:{});return true}
  if(pathname==='/api/me/sessions'&&!post){reply(res,200,{sessions:sessions.list(ctx.user.id).map(s=>({...s,current:s.id===ctx.session.short}))});return true}
  if(pathname==='/api/me/sessions/revoke'&&post){const b=await bodyJson(req,500);const n=b.all?sessions.revoke({userId:ctx.user.id,exceptKey:ctx.session.key}):sessions.revoke({userId:ctx.user.id,short:String(b.id||'')});audit('auth.sessions_revoked',{count:n});reply(res,200,{revoked:n});return true}

  if(!pathname.startsWith('/api/admin/'))return false;
  const actor={actorRole:ctx.user.role,actorId:ctx.user.id};
  const myOrg=ctx.user.orgId||'default';
  // Administrators manage only their own organisation; owners manage every organisation.
  const sameOrg=uid=>{const t=identity.user(uid);if(!t)throw hold('User not found.',404);if(ctx.user.role!=='owner'&&(t.orgId||'default')!==myOrg)throw hold('That user belongs to another organisation.',403);return t};
  if(enterprise){const done=await enterprise(req,res,pathname,ctx,{reply,bodyJson,url});if(done)return true}
  if(shieldRoutes){const done=await shieldRoutes(req,res,pathname,ctx,{reply,bodyJson,url});if(done)return true}
  if(repairRoutes){const done=await repairRoutes(req,res,pathname,ctx,{reply,bodyJson,url});if(done)return true}
  // users
  if(pathname==='/api/admin/users'&&!post){reply(res,200,{users:identity.list().filter(u=>ctx.user.role==='owner'||ctx.setup||(u.orgId||'default')===myOrg),orgs:commercial?commercial.orgs().map(o=>({id:o.id,name:o.name})):[{id:'default',name:'Default organisation'}],roles:ROLES.map(r=>({id:r,label:ROLE_LABELS[r]})),sessions:sessions.list(),status:identity.status(),setupMode:ctx.setup});return true}
  if(pathname==='/api/admin/users'&&post){const b=await bodyJson(req,4000);
   if(ctx.setup){const r=identity.createUser({username:b.username,displayName:b.displayName,role:'owner',password:b.password},{bootstrap:true});
    sessions.revoke({userId:SETUP_USER.id});audit('admin.owner_created',{username:r.user.username});reply(res,201,{user:r.user,signInRequired:true},clearCookie);return true}
   const orgId=ctx.user.role==='owner'&&b.orgId?String(b.orgId):myOrg;if(commercial){commercial.org(orgId);const lic=commercial.licenceStatus();const active=identity.list().filter(u=>!u.disabled);
    if(active.length>=lic.seats)throw hold('Your '+lic.label+' plan allows '+lic.seats+' active user(s). Install a licence with more seats or disable unused accounts.',402);
    commercial.checkLimit(orgId,'user',{users:active.filter(u=>(u.orgId||'default')===orgId).length})}
   const r=identity.createUser({username:b.username,displayName:b.displayName,role:b.role,orgId},actor);audit('admin.user_created',{username:r.user.username,role:r.user.role});
   reply(res,201,{user:r.user,temporaryPassword:r.temporaryPassword});return true}
  let m=pathname.match(/^\/api\/admin\/users\/([a-f0-9]{16})(?:\/(reset-password|reset-mfa|delete|revoke-sessions))?$/);
  if(m&&post){const [,uid,op]=m;const b=await bodyJson(req,2000);if(ctx.setup)throw hold('Create the owner account first.',400);sameOrg(uid);if(b.orgId!==undefined&&commercial)commercial.org(String(b.orgId));
   if(!op){const u=identity.updateUser(uid,{role:b.role,disabled:b.disabled,displayName:b.displayName,orgId:b.orgId},actor);if(u.disabled)sessions.revoke({userId:uid});else sessions.refreshUser(u);
    audit('admin.user_updated',{username:u.username,role:u.role,disabled:u.disabled});reply(res,200,{user:u});return true}
   if(op==='reset-password'){const r=identity.resetPassword(uid,actor);sessions.revoke({userId:uid});audit('admin.password_reset',{username:r.user.username});reply(res,200,r);return true}
   if(op==='reset-mfa'){const u=identity.resetMfa(uid,actor);sessions.revoke({userId:uid});audit('admin.mfa_reset',{username:u.username});reply(res,200,{user:u});return true}
   if(op==='revoke-sessions'){const n=sessions.revoke({userId:uid});audit('admin.sessions_revoked',{user:uid,count:n});reply(res,200,{revoked:n});return true}
   if(op==='delete'){if(b.confirmation!==DELETE_USER_PHRASE)throw hold('Type '+DELETE_USER_PHRASE+' to delete this account.',403);const r=identity.deleteUser(uid,actor);sessions.revoke({userId:uid});audit('admin.user_deleted',{username:r.deleted});reply(res,200,r);return true}}
  if(pathname==='/api/admin/policies'){if(!post){reply(res,200,{policies:identity.policies()});return true}
   const b=await bodyJson(req,2000);const p=identity.setPolicies(b.policies||{},actor);audit('admin.policies_changed',{fourEyes:p.fourEyesProduction,mfaRoles:p.mfaRequiredRoles.join('+'),idle:p.sessionIdleMinutes});reply(res,200,{policies:p});return true}
  m=pathname.match(/^\/api\/admin\/projects\/([a-f0-9]{24})\/access$/);
  if(m){const po=projectOrg(m[1]);if(ctx.user.role!=='owner'&&po&&po!==myOrg)throw hold('That project belongs to another organisation.',403);
   if(!post){reply(res,200,{access:identity.projectAccess(m[1])});return true}const b=await bodyJson(req,1000);const tu=sameOrg(String(b.userId||''));if(po&&(tu.orgId||'default')!==po)throw hold('That user belongs to another organisation than the project.',403);const a=identity.grantProject(m[1],String(b.userId||''),b.role??null);
   audit('admin.project_access',{id:m[1],user:String(b.userId).slice(0,16),role:b.role||'none'});reply(res,200,{access:a});return true}
  // backups & recovery
  if(pathname==='/api/admin/backups'&&!post){reply(res,200,{backups:backups.list(),recoveryKit:backups.kit(),lastBackupHours:Number.isFinite(backups.lastBackupAge())?Math.round(backups.lastBackupAge()/3600_000*10)/10:null,ops:ops(),protection:backups.protection()});return true}
  if(pathname==='/api/admin/backups'&&post){const r=backups.create({reason:'manual'});setOps({lastBackup:r.createdAt,lastBackupVerified:r.verification.ok});reply(res,201,{backup:r});return true}
  m=pathname.match(/^\/api\/admin\/backups\/([a-z0-9-]{8,80})\/(verify|drill|restore)$/);
  if(m&&post){const b=await bodyJson(req,1000);
   if(m[2]==='verify'){const v=backups.verify(m[1]);setOps({lastVerify:new Date(now()).toISOString(),lastVerifyOk:v.ok});audit('workbench.backup_verified',{id:m[1],ok:v.ok});reply(res,200,{verification:v});return true}
   if(m[2]==='drill'){const d=backups.drill(m[1]);setOps({lastDrill:d.at,lastDrillOk:d.ok});reply(res,200,{drill:d});return true}
   if(m[2]==='restore'){const r=backups.stageRestore(m[1],{confirmation:b.confirmation});reply(res,200,{restore:r});return true}}
  if(pathname==='/api/admin/recovery-kit'&&post){const b=await bodyJson(req,2000);const k=backups.createRecoveryKit(b.passphrase);setOps({recoveryKitAt:k.createdAt});reply(res,200,{kit:k});return true}
  if(pathname==='/api/admin/keys'&&!post){reply(res,200,{keys:keyInventory(),lastRotation:ops().lastKeyRotation||null});return true}
  if(pathname==='/api/admin/keys/rotate'&&post){const b=await bodyJson(req,1000);if(b.confirmation!==ROTATE_PHRASE)throw hold('Type '+ROTATE_PHRASE+' to rotate the encryption keys.',403);
   const before=backups.create({reason:'before-key-rotation'});const done=[identity.rotateKey(),await rotateShipKey(),backups.rotateKey()].filter(Boolean);
   const after=backups.create({reason:'after-key-rotation'});setOps({lastKeyRotation:new Date(now()).toISOString()});audit('admin.keys_rotated',{stores:done.map(d=>d.store).join('+'),backup:after.id});
   reply(res,200,{rotated:done,backupBefore:before.id,backupAfter:after.id});return true}
  if(pathname==='/api/admin/posture'&&!post){reply(res,200,{posture:posture()});return true}
  if(pathname==='/api/admin/audit'&&!post){const limit=Math.max(1,Math.min(100,parseInt(url.searchParams.get('limit'),10)||50));reply(res,200,auditRecent(limit));return true}
  if(pathname==='/api/admin/errors'&&!post){reply(res,200,{errors:errorLog.recent(50)});return true}
  if(pathname==='/api/admin/diagnostics'&&!post){const d=diagnostics();audit('admin.diagnostics_exported',{});
   res.writeHead(200,{'Content-Type':'application/json','Content-Disposition':'attachment; filename="TCL-Workbench-diagnostics.json"','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(d,null,2));return true}
  return false;
 }
 let auditRecent=()=>({events:[],integrity:{ok:true}});
 function keyInventory(){const out=[];
  (function walk(d,rel,depth){if(depth>3||!fs.existsSync(d))return;for(const e of fs.readdirSync(d,{withFileTypes:true})){const r=rel?rel+'/'+e.name:e.name;const f=path.join(d,e.name);
   if(e.isDirectory()){if(!['react-builds','runs','proposals','tmp'].includes(e.name))walk(f,r,depth+1);continue}
   if(/(?:^|[-.])key(?:\.bin|\.dpapi)?$|\.key$|key\.bin$|key\.dpapi$|signing\.key$|access\.token$/.test(e.name)){const st=fs.statSync(f);
    out.push({file:'.private/'+r,bytes:st.size,protection:e.name.endsWith('.dpapi')?'WINDOWS_DPAPI':e.name==='access.token'?'BREAK_GLASS_TOKEN':'FILE_0600',ageDays:Math.floor((now()-st.mtimeMs)/86400_000)})}}})(privateDir,'',0);
  return out.sort((a,b)=>a.file.localeCompare(b.file))}
 function posture(){
  const st=identity.status(),users=identity.list(),p=identity.policies(),o=ops(),c=[];
  const add=(id,status,detail,fix='')=>c.push({id,status,detail,fix});
  add('NAMED_ACCOUNTS',st.accountsEnabled?'PASS':'WARN',st.accountsEnabled?st.users+' account(s)':'Setup mode: the local access token opens an owner session.','Create the owner account in Administration → Users.');
  const priv=users.filter(u=>['owner','admin','approver'].includes(u.role)&&!u.disabled);const noMfa=priv.filter(u=>!u.mfaEnabled);
  add('MFA_PRIVILEGED',!st.accountsEnabled?'WARN':noMfa.length?'FAIL':'PASS',noMfa.length?'Without MFA: '+noMfa.map(u=>u.username).join(', '):priv.length+' privileged account(s), all with MFA','Each privileged user enrols an authenticator app.');
  add('MFA_POLICY',p.mfaRequiredRoles.length===ROLES.length?'PASS':'WARN','MFA required for: '+p.mfaRequiredRoles.join(', '),'Require MFA for every role in Policies.');
  add('OWNER_REDUNDANCY',st.owners>=2?'PASS':st.accountsEnabled?'WARN':'WARN',st.owners+' active owner(s)','A second owner (or a tested recovery procedure) avoids lock-out.');
  add('FOUR_EYES_PRODUCTION',p.fourEyesProduction?'PASS':'WARN',p.fourEyesProduction?'Production must be approved by someone other than the person who started the release':'One person can start and approve a production release','Enable in Policies once a second approver exists.');
  add('SESSION_POLICY',p.sessionIdleMinutes<=30&&p.sessionMaxHours<=8?'PASS':'WARN','Idle '+p.sessionIdleMinutes+' min, maximum '+p.sessionMaxHours+' h, step-up '+p.stepUpMinutes+' min');
  const age=backups.lastBackupAge();add('BACKUP_RECENT',age<26*3600_000?'PASS':Number.isFinite(age)?'WARN':'FAIL',Number.isFinite(age)?'Last backup '+Math.round(age/3600_000)+' h ago':'No Workbench backup yet','Administration → Backups → Back up now.');
  const last=backups.list()[0];add('BACKUP_VERIFIED',last?(backups.verify(last.id).ok?'PASS':'FAIL'):'FAIL',last?'Latest backup '+last.id:'Nothing to verify');
  const drillAge=o.lastDrill?now()-Date.parse(o.lastDrill):Infinity;add('DR_DRILL',o.lastDrillOk&&drillAge<31*86400_000?'PASS':'WARN',o.lastDrill?'Last drill '+o.lastDrill.slice(0,10)+' — '+(o.lastDrillOk?'passed':'FAILED'):'No disaster-recovery drill yet','Run a restore drill monthly.');
  add('RECOVERY_KIT',backups.kit()?'PASS':'WARN',backups.kit()?'Recovery kit '+backups.kit().fingerprint:'No recovery kit: backups can only be restored on this PC','Create a recovery kit and store it offline.');
  add('KEY_PROTECTION',identity.protection().startsWith('WINDOWS')&&backups.protection().startsWith('WINDOWS')?'PASS':'WARN','Identity key: '+identity.protection()+'; backup key: '+backups.protection());
  const rot=o.lastKeyRotation?now()-Date.parse(o.lastKeyRotation):Infinity;add('KEY_ROTATION',rot<366*86400_000?'PASS':'WARN',o.lastKeyRotation?'Last rotated '+o.lastKeyRotation.slice(0,10):'Keys never rotated','Rotate yearly or after any suspected exposure.');
  const a=auditRecent(1).integrity;add('AUDIT_CHAIN',a.ok?'PASS':'FAIL',a.ok?a.count+' events, HMAC chain intact':'BROKEN: '+a.reason);
  const integ=checkProgramIntegrity(base);add('PROGRAM_INTEGRITY',integ.status==='VERIFIED'?'PASS':integ.status==='NO_MANIFEST'?'WARN':'FAIL',integ.status==='VERIFIED'?integ.checked+' program files match the release manifest':integ.status==='CHANGED'?'Changed: '+[...integ.modified,...integ.missing.map(x=>x+' (missing)')].slice(0,6).join(', '):integ.status);
  if(commercial){const L=commercial.licenceStatus();add('LICENCE',L.status==='VALID'||L.status==='INTERNAL'?'PASS':L.status==='GRACE'?'WARN':'FAIL',L.label+(L.licensee?' · '+L.licensee:'')+(L.validUntil?' · valid until '+L.validUntil.slice(0,10):'')+(L.note?' · '+L.note:''))}
  if(deployVault){const v=deployVault.status();const envOnly=Object.entries(v).filter(([,x])=>x.source==='TEMPORARY_PROCESS_ENVIRONMENT').map(([k])=>k);add('DEPLOY_TOKENS',envOnly.length?'WARN':'PASS',envOnly.length?'Token(s) from process environment: '+envOnly.join(', '):'Deployment tokens only from the DPAPI vault (or not configured)')}
  add('LOOPBACK_ONLY',host==='127.0.0.1'?'PASS':'FAIL','Listening on '+host);
  const errs=errorLog.recent(200).filter(e=>now()-Date.parse(e.at)<86400_000).length;add('ERRORS_24H',errs?'WARN':'PASS',errs+' unexpected server error(s) in 24 h');
  const counts=c.reduce((m,x)=>(m[x.status]=(m[x.status]||0)+1,m),{});
  return {checks:c,counts,status:counts.FAIL?'ACTION_REQUIRED':counts.WARN?'REVIEW':'STRONG',at:new Date(now()).toISOString()};
 }
 function diagnostics(){return {format:'TCL-WORKBENCH-DIAGNOSTICS-1',generatedAt:new Date(now()).toISOString(),version,node:process.version,platform:os.platform()+' '+os.release(),arch:os.arch(),
  uptimeMinutes:Math.round(process.uptime()/60),memoryMb:Math.round(process.memoryUsage().rss/1e6),identity:identity.status(),sessions:sessions.count(),posture:posture(),
  programIntegrity:checkProgramIntegrity(base),recentErrors:errorLog.recent(30),backups:backups.list().slice(0,5),
  notice:'Contains no passwords, tokens, keys or project source. Error messages are redacted.'}}
 return {resolve,guard,handlePublic,handle,me,visibleProjects,posture,setAuditRecent:fn=>{auditRecent=fn},ops,setOps,SETUP_USER};
}
