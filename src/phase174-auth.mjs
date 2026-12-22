/** TCL v0.174.0 — Phase 163/172: platform-owned authentication and role-based access
 * control for generated React + Node + PostgreSQL applications.
 *
 * Security properties of the generated module (server/tcl-auth.mjs):
 *  - scrypt password hashing (N=16384, r=8, p=1, 64-byte key, per-user 16-byte salt),
 *    constant-time comparison and a dummy hash for unknown users (no user enumeration).
 *  - Sessions: 256-bit random tokens; only their SHA-256 is stored; HttpOnly,
 *    SameSite=Strict cookie; 12-hour expiry; optional Secure flag; logout deletes.
 *  - CSRF: state-changing requests must be same-origin (Origin header check) and
 *    SameSite=Strict prevents cross-site cookie use.
 *  - Brute-force throttling: 5 failures per (IP, email) → 15-minute lockout.
 *  - Roles: admin / staff / viewer (configurable); viewers are read-only.
 *  - First administrator is created from one-time bootstrap environment variables
 *    and must change the password on first sign-in in deployed environments.
 * The model may USE this module but can never write or replace it.
 */
const hold=(message,statusCode=400)=>Object.assign(new Error(message),{statusCode});
export const DEFAULT_ROLES=Object.freeze(['admin','staff','viewer']);
export function normalizeRoles(list){
 const roles=[...new Set((Array.isArray(list)?list:DEFAULT_ROLES).map(r=>String(r).toLowerCase().replace(/[^a-z0-9_]/g,'').slice(0,24)).filter(Boolean))].slice(0,8);
 if(!roles.includes('admin'))roles.unshift('admin');if(!roles.includes('viewer'))roles.push('viewer');
 return roles;
}
export const AUTH_MIGRATION=`-- 000_tcl_auth.sql — platform-owned authentication schema. Do not edit.
CREATE TABLE IF NOT EXISTS tcl_users (
  id bigserial PRIMARY KEY,
  email text NOT NULL UNIQUE,
  name text NOT NULL,
  role text NOT NULL,
  password_hash text NOT NULL,
  active boolean NOT NULL DEFAULT true,
  must_change_password boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS tcl_sessions (
  token_hash text PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES tcl_users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS tcl_sessions_user_idx ON tcl_sessions(user_id);
`;
export function authModule(roles){
 const r=normalizeRoles(roles);
 return `// tcl-auth.mjs — platform-owned by TCL Build & Ship Studio. Generated code imports it; never edit.
import {scrypt as scryptCb,randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
import {query} from './db.mjs';
import {sendJson,readJson,HttpError,securityEvent} from './tcl-http.mjs';
const scrypt=promisify(scryptCb);
export const ROLES=Object.freeze(${JSON.stringify(r)});
const COOKIE='tcl_session',SESSION_HOURS=12,PARAMS={N:16384,r:8,p:1,maxmem:64*1024*1024};
const sha=t=>createHash('sha256').update(String(t)).digest('hex');
export async function hashPassword(pw){const salt=randomBytes(16);const key=await scrypt(String(pw),salt,64,PARAMS);return 'scrypt$16384$8$1$'+salt.toString('base64')+'$'+key.toString('base64')}
async function verifyPassword(pw,stored){
 const [alg,N,r,p,s,k]=String(stored).split('$');if(alg!=='scrypt'||!s||!k)return false;
 const key=Buffer.from(k,'base64');const got=await scrypt(String(pw),Buffer.from(s,'base64'),key.length,{N:+N,r:+r,p:+p,maxmem:PARAMS.maxmem});
 return got.length===key.length&&timingSafeEqual(got,key);
}
const DUMMY='scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA==$'+Buffer.alloc(64).toString('base64');
function policy(pw){if(typeof pw!=='string'||pw.length<12||pw.length>200)throw new HttpError(400,'Password must be 12–200 characters');if(!/[A-Za-z]/.test(pw)||!/[0-9]/.test(pw))throw new HttpError(400,'Password must contain letters and numbers')}
const attempts=new Map();
function throttle(key,req,res,email){const a=attempts.get(key);if(a&&a.until>Date.now()){securityEvent('auth.locked_attempt',req,{status:429,account:idHash(email)});tag(res);throw new HttpError(429,'Too many sign-in attempts. Try again in 15 minutes.')}}
function failed(key){const a=attempts.get(key)||{n:0,until:0};a.n++;let locked=false;if(a.n>=5){a.until=Date.now()+15*60_000;a.n=0;locked=true}attempts.set(key,a);if(attempts.size>10_000)attempts.clear();return locked}
const tag=res=>{if(res)res.tclEvent=true};
const idHash=e=>sha('tcl-event|'+e).slice(0,12);
function cookies(req){const out={};for(const part of String(req.headers.cookie||'').split(';')){const i=part.indexOf('=');if(i>0)out[part.slice(0,i).trim()]=decodeURIComponent(part.slice(i+1).trim())}return out}
function sameOrigin(req){const o=req.headers.origin;if(!o)return true;try{return new URL(o).host===req.headers.host}catch{return false}}
function setCookie(res,token,maxAge){res.setHeader('Set-Cookie',COOKIE+'='+token+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+maxAge+(process.env.TCL_COOKIE_SECURE==='1'?'; Secure':''))}
export async function currentUser(req){
 const t=cookies(req)[COOKIE];if(!t)return null;if(!/^[A-Za-z0-9_-]{40,}$/.test(t)){securityEvent('auth.session_invalid',req,{reason:'malformed'});return null}
 const r=await query('SELECT u.id,u.email,u.name,u.role,u.must_change_password FROM tcl_sessions s JOIN tcl_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active=true',[sha(t)]);
 if(!r.rows[0])securityEvent('auth.session_invalid',req,{reason:'unknown_or_expired'});
 return r.rows[0]||null;
}
/** Returns the signed-in user or throws 401/403. Pass roles to restrict access. */
export async function requireUser(req,roles=null){
 if(!['GET','HEAD','OPTIONS'].includes(req.method)&&!sameOrigin(req)){securityEvent('csrf.blocked',req,{status:403,origin:String(req.headers.origin||'').slice(0,100)});req.tclCsrf=true;throw new HttpError(403,'Cross-origin request refused')}
 const u=await currentUser(req);if(!u)throw new HttpError(401,'Sign in required');
 if(roles&&!roles.includes(u.role)){securityEvent('access.denied',req,{status:403,user:u.id,role:u.role,reason:'role'});req.tclDenied=true;throw new HttpError(403,'Your role does not allow this action')}
 return u;
}
export const canWrite=u=>!!u&&u.role!=='viewer';
export async function ensureBootstrapAdmin(){
 const e=String(process.env.TCL_BOOTSTRAP_ADMIN_EMAIL||'').toLowerCase(),p=process.env.TCL_BOOTSTRAP_ADMIN_PASSWORD;if(!e||!p)return;
 const c=await query('SELECT count(*)::int AS n FROM tcl_users');if(c.rows[0].n>0)return;
 await query('INSERT INTO tcl_users(email,name,role,password_hash,must_change_password) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (email) DO NOTHING',[e,'Administrator','admin',await hashPassword(p),process.env.TCL_BOOTSTRAP_MUST_CHANGE!=='0']);
}
const USER_COLS='id,email,name,role,active,must_change_password,created_at';
/** Handles /api/auth/*. Returns true when the request was handled. */
export async function handleAuth(req,res,url){
 if(!url.pathname.startsWith('/api/auth/'))return false;
 if(!['GET','HEAD'].includes(req.method)&&!sameOrigin(req)){securityEvent('csrf.blocked',req,{status:403,origin:String(req.headers.origin||'').slice(0,100)});tag(res);throw new HttpError(403,'Cross-origin request refused')}
 const ip=req.socket?.remoteAddress||'';
 if(url.pathname==='/api/auth/login'&&req.method==='POST'){
  await ensureBootstrapAdmin();
  const b=await readJson(req,10_000);const email=String(b?.email||'').trim().toLowerCase().slice(0,200),key=ip+'|'+email;throttle(key,req,res,email);
  const r=await query('SELECT id,password_hash,active FROM tcl_users WHERE email=$1',[email]);const u=r.rows[0];
  const ok=(await verifyPassword(String(b?.password||''),u?.password_hash||DUMMY))&&u?.active===true;
  if(!ok){const locked=failed(key);securityEvent('auth.login_failed',req,{status:401,account:idHash(email),known:!!u});if(locked)securityEvent('auth.lockout',req,{account:idHash(email)});tag(res);throw new HttpError(401,'Email or password is incorrect')}
  attempts.delete(key);const token=randomBytes(32).toString('base64url');
  await query('INSERT INTO tcl_sessions(token_hash,user_id,expires_at) VALUES ($1,$2,now()+make_interval(hours=>$3))',[sha(token),u.id,SESSION_HOURS]);
  await query('DELETE FROM tcl_sessions WHERE expires_at<now()');
  setCookie(res,token,SESSION_HOURS*3600);securityEvent('auth.login_succeeded',req,{user:u.id});
  const me=await query('SELECT '+USER_COLS+' FROM tcl_users WHERE id=$1',[u.id]);sendJson(res,200,{user:me.rows[0]});return true;
 }
 if(url.pathname==='/api/auth/logout'&&req.method==='POST'){const t=cookies(req)[COOKIE];if(t)await query('DELETE FROM tcl_sessions WHERE token_hash=$1',[sha(t)]);setCookie(res,'',0);securityEvent('auth.logout',req);sendJson(res,200,{ok:true});return true}
 if(url.pathname==='/api/auth/me'&&req.method==='GET'){const u=await currentUser(req);if(!u)throw new HttpError(401,'Sign in required');sendJson(res,200,{user:u,roles:ROLES});return true}
 if(url.pathname==='/api/auth/password'&&req.method==='POST'){
  const u=await requireUser(req);const b=await readJson(req,10_000);policy(b?.newPassword);
  const r=await query('SELECT password_hash FROM tcl_users WHERE id=$1',[u.id]);
  if(!(await verifyPassword(String(b?.currentPassword||''),r.rows[0].password_hash))){securityEvent('auth.password_change_failed',req,{status:400,user:u.id});tag(res);throw new HttpError(400,'Current password is incorrect')}
  await query('UPDATE tcl_users SET password_hash=$1,must_change_password=false,updated_at=now() WHERE id=$2',[await hashPassword(b.newPassword),u.id]);
  await query('DELETE FROM tcl_sessions WHERE user_id=$1 AND token_hash<>$2',[u.id,sha(cookies(req)[COOKIE])]);securityEvent('auth.password_changed',req,{user:u.id});sendJson(res,200,{ok:true});return true;
 }
 if(url.pathname==='/api/auth/users'){
  await requireUser(req,['admin']);
  if(req.method==='GET'){const r=await query('SELECT '+USER_COLS+' FROM tcl_users ORDER BY id');sendJson(res,200,r.rows);return true}
  if(req.method==='POST'){
   const b=await readJson(req,10_000);const email=String(b?.email||'').trim().toLowerCase(),name=String(b?.name||'').trim().slice(0,120),role=String(b?.role||'');
   if(!/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(email)||email.length>200)throw new HttpError(400,'A valid email is required');
   if(!ROLES.includes(role))throw new HttpError(400,'Unknown role');policy(b?.password);
   try{const r=await query('INSERT INTO tcl_users(email,name,role,password_hash,must_change_password) VALUES ($1,$2,$3,$4,true) RETURNING '+USER_COLS,[email,name||email,role,await hashPassword(b.password)]);securityEvent('admin.user_created',req,{target:r.rows[0].id,role});sendJson(res,201,r.rows[0])}
   catch(e){if(e.code==='23505')throw new HttpError(409,'A user with this email already exists');throw e}
   return true;
  }
  throw new HttpError(405,'Method not allowed');
 }
 const m=url.pathname.match(/^\\/api\\/auth\\/users\\/(\\d+)$/);
 if(m&&req.method==='PUT'){
  const admin=await requireUser(req,['admin']);const id=Number(m[1]);const b=await readJson(req,10_000);
  if(b?.role!==undefined&&!ROLES.includes(b.role))throw new HttpError(400,'Unknown role');
  if(id===admin.id&&((b?.role&&b.role!=='admin')||b?.active===false))throw new HttpError(400,'You cannot demote or deactivate your own account');
  const r=await query('UPDATE tcl_users SET role=COALESCE($1,role),active=COALESCE($2,active),updated_at=now() WHERE id=$3 RETURNING '+USER_COLS,[b?.role??null,typeof b?.active==='boolean'?b.active:null,id]);
  if(!r.rows[0])throw new HttpError(404,'User not found');
  if(b?.active===false||b?.role)await query('DELETE FROM tcl_sessions WHERE user_id=$1',[id]);
  securityEvent('admin.user_updated',req,{user:admin.id,target:id,role:b?.role??null,active:typeof b?.active==='boolean'?b.active:null});
  sendJson(res,200,r.rows[0]);return true;
 }
 throw new HttpError(404,'Not found');
}
/** TEST HELPER: creates a user with the given role and returns a Cookie header value. */
export async function testSession(role='admin'){
 if(!ROLES.includes(role))throw new Error('Unknown role '+role);
 const email='test-'+randomBytes(6).toString('hex')+'@example.test';
 const r=await query('INSERT INTO tcl_users(email,name,role,password_hash) VALUES ($1,$2,$3,$4) RETURNING id',[email,'Test '+role,role,await hashPassword(randomBytes(12).toString('hex')+'1a')]);
 const token=randomBytes(32).toString('base64url');
 await query('INSERT INTO tcl_sessions(token_hash,user_id,expires_at) VALUES ($1,$2,now()+make_interval(hours=>$3))',[sha(token),r.rows[0].id,1]);
 return COOKIE+'='+token;
}
`;
}
export function authRules(roles){
 const r=normalizeRoles(roles);
 return `
AUTHENTICATION IS ENABLED (roles: ${r.join(', ')}). The platform provides server/tcl-auth.mjs and migrations/000_tcl_auth.sql — never create, copy or modify them, and never create your own users/sessions tables or password hashing.
- server/db.mjs must also export: export const query=(text,params)=>pool.query(text,params);
- server/server.mjs: import {handleAuth,requireUser,canWrite} from './tcl-auth.mjs'; at the top of API handling: if(await handleAuth(req,res,url))return;
- EVERY other /api/ route must start with const user=await requireUser(req); (401 when signed out). POST/PUT/DELETE must also check if(!canWrite(user))throw new HttpError(403,'Read-only role'); admin-only features use await requireUser(req,['admin']).
- Frontend: on load GET /api/auth/me; on 401 show a sign-in form (email, password → POST /api/auth/login JSON); after sign-in show the app with the user's name, role and a Sign out button (POST /api/auth/logout). If user.must_change_password is true, show a change-password form first (POST /api/auth/password {currentPassword,newPassword}; 12+ chars with letters and numbers). Admins get a Users page: list (GET /api/auth/users), create (POST /api/auth/users {email,name,role,password}), change role/deactivate (PUT /api/auth/users/{id} {role,active}). Hide create/edit/delete controls from viewers.
- Tests: import {testSession} from '../server/tcl-auth.mjs'; const cookie=await testSession('admin'); send headers {cookie}. Include tests proving: an unauthenticated API call returns 401, and a 'viewer' gets 403 when creating a record.`;
}
export function validateRoles(spec){return normalizeRoles(spec?.auth?.roles)}
export {hold};
