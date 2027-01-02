/** TCL v0.654.0 — Phases 643–654 (R42): self-service client signup.
 *
 * A potential customer signs up from the public portal (linked from the website). Signup creates their
 * client login + their own workspace on the hosted portal, but PENDING: the account is created disabled and
 * cannot sign in until the owner activates it (after payment). The pending signup rides the publish channel
 * back to the owner's console (same one-directional, owner-initiated pull as client actions); the owner's
 * activate/reject decision rides the next publish back up, and on activation the hosted account is enabled
 * (optionally with scanning switched on). The customer then signs in with the password THEY chose — no
 * one-time-password hand-off.
 *
 * Pure helpers (validate / slug / the store rules) are unit-tested; identity creation + enabling happen in
 * the server where the identity store lives.
 */
import fs from 'node:fs';import path from 'node:path';import {randomBytes} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';

export const SIGNUP_STATUSES=Object.freeze(['pending','activated','rejected']);
const DECIDED=Object.freeze(['activated','rejected']);
const USER_RE=/^[a-z][a-z0-9-]{2,31}$/;
const ORG_RE=/^[a-z][a-z0-9-]{2,31}$/;
const clip=(s,n)=>String(s==null?'':s).replace(/\s+/g,' ').trim().slice(0,n);

/** Turn a free-text workspace/company name into a valid orgId slug. Pure. */
export function slugOrg(workspace){
 let s=String(workspace||'').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,'').slice(0,32);
 if(!s)return ''; // empty/blank workspace → no slug (validateSignup rejects it)
 if(!/^[a-z]/.test(s))s='org-'+s;
 s=s.replace(/-+$/,'').slice(0,32).replace(/-+$/,'');
 return ORG_RE.test(s)?s:'';
}

/** Validate a public signup submission. Pure. passwordMinLength defaults to 12. */
export function validateSignup({name,username,password,workspace,email}={},{passwordMinLength=12}={}){
 const problems=[];
 const n=clip(name,60),u=clip(username,32).toLowerCase(),w=clip(workspace,60),e=clip(email,120);
 if(n.length<2)problems.push('your name');
 if(!USER_RE.test(u))problems.push('a username (3–32 chars, start with a letter; letters, numbers and hyphens)');
 if(String(password||'').length<passwordMinLength)problems.push('a password of at least '+passwordMinLength+' characters');
 const orgId=slugOrg(w);
 if(!orgId)problems.push('a workspace/company name');
 if(e&&!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e))problems.push('a valid email (or leave it blank)');
 return {ok:problems.length===0,problems,name:n,username:u,workspace:w,orgId,email:e||null};
}

/** A pending-signup record for owner review. The password is NOT stored here (identity holds it). Pure. */
export function buildSignup({name,username,orgId,workspace,email}={},{now=Date.now(),id=null}={}){
 const t=new Date(now).toISOString();
 return {id:id||randomBytes(8).toString('hex'),name:clip(name,60),username:clip(username,32).toLowerCase(),
  orgId:String(orgId),workspace:clip(workspace,60),email:email?clip(email,120):null,
  status:'pending',createdAt:t,updatedAt:t};
}
export function signupView(r){return {id:r.id,name:r.name,username:r.username,workspace:r.workspace,email:r.email,status:r.status,createdAt:r.createdAt,updatedAt:r.updatedAt};}

/** Persisted signup store. Mirrors the client-actions store: owner pulls the inbox, decides, syncs back. */
export function openSignups({dir},{now=()=>Date.now()}={}){
 fs.mkdirSync(dir,{recursive:true});const file=path.join(dir,'client-signups.json');
 const load=()=>{try{const a=JSON.parse(fs.readFileSync(file,'utf8'));return Array.isArray(a)?a:[]}catch{return []}};
 const save=a=>writeFileAtomic(file,JSON.stringify(a,null,2));
 return {
  create(rec){const a=load();a.push(rec);save(a);return rec;},
  byUsername(u){return load().find(r=>r.username===String(u||'').toLowerCase())||null;},
  byId(id){return load().find(r=>r.id===id)||null;},
  listAll(){return load().sort((x,y)=>y.createdAt.localeCompare(x.createdAt));},
  inboxAll(){return load().sort((x,y)=>y.createdAt.localeCompare(x.createdAt)).slice(0,500).map(signupView);},
  counts(){const a=load();return {total:a.length,pending:a.filter(r=>r.status==='pending').length};},
  emailForOrg(orgId){const a=load().filter(r=>String(r.orgId)===String(orgId)&&r.email).sort((x,y)=>String(y.createdAt).localeCompare(String(x.createdAt)));return a.length?a[0].email:null;}, // v0.786: client contact email for notifications
  setStatus(id,status,{by=null,scan=undefined}={}){if(!DECIDED.includes(status))return {error:'Unknown decision.'};
   const a=load();const r=a.find(x=>x.id===id);if(!r)return {error:'Signup not found.'};
   r.status=status;r.decidedBy=by||r.decidedBy||null;if(scan!==undefined)r.scan=!!scan;r.updatedAt=new Date(now()).toISOString();save(a);return {ok:true,signup:r};},
  /** Owner (local) side: add newly-pulled signups; never downgrade a local decision. */
  mergeInbox(items){const a=load();const ids=new Set(a.map(r=>r.id));let added=0;
   for(const it of (items||[])){if(!it||!it.id||ids.has(it.id))continue;
    a.push({id:String(it.id),name:clip(it.name,60),username:clip(it.username,32).toLowerCase(),orgId:String(it.orgId||''),workspace:clip(it.workspace,60),email:it.email?clip(it.email,120):null,status:SIGNUP_STATUSES.includes(it.status)?it.status:'pending',createdAt:it.createdAt||new Date(now()).toISOString(),updatedAt:it.updatedAt||new Date(now()).toISOString()});ids.add(it.id);added++;}
   if(added)save(a);return {added};},
  decisionsToSync(){return load().filter(r=>DECIDED.includes(r.status)).map(r=>({id:r.id,username:r.username,orgId:r.orgId,status:r.status,scan:!!r.scan}));},
  /** Hosted side marks its own record once the owner's decision has been applied to the account. */
  applyDecisionStatus(id,status){const a=load();const r=a.find(x=>x.id===id);if(!r||!DECIDED.includes(status)||r.status===status)return {applied:0};r.status=status;r.updatedAt=new Date(now()).toISOString();save(a);return {applied:1};},
 };
}
