/** TCL v0.570.0 — Phases 547–558... (R35): client requests.
 *
 * The first client write action: a client can submit a change request or report an issue against their own
 * workspace, and the owner sees every request to triage. Strictly scoped — a request is stamped with the
 * caller's own orgId by the server, and a client only ever sees their own org's requests. The store holds
 * no secrets. Pure helpers (validate/build/clientView) are unit-tested; the store persists to JSON.
 */
import fs from 'node:fs';import path from 'node:path';import {randomBytes} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';
export const REQUEST_STATUSES=Object.freeze(['open','acknowledged','in_progress','closed']);
const clip=(s,n)=>String(s==null?'':s).replace(/\s+/g,' ').trim().slice(0,n);
const clipBody=(s,n)=>String(s==null?'':s).trim().slice(0,n);

/** Validate a client-submitted request. Pure. */
export function validateRequest({subject,body}={}){
 const s=clip(subject,120),b=clipBody(body,4000);const problems=[];
 if(s.length<3)problems.push('a subject (at least 3 characters)');
 if(b.length<5)problems.push('a description (at least 5 characters)');
 return {ok:problems.length===0,problems,subject:s,body:b};
}
/** Build a stored request record from a validated submission. Pure (id/time injectable for tests). */
export function buildRequest({orgId,user,subject,body,appTitle}={},{now=Date.now(),id=null}={}){
 const t=new Date(now).toISOString();
 return {id:id||randomBytes(8).toString('hex'),orgId:String(orgId||'default'),
  appTitle:appTitle?clip(appTitle,120):null,subject:clip(subject,120),body:clipBody(body,4000),
  status:'open',by:(user&&(user.displayName||user.username))||'client',createdAt:t,updatedAt:t};
}
/** The safe projection a client is allowed to see (no orgId of others, no internal fields beyond their own). */
export function clientView(r){return {id:r.id,appTitle:r.appTitle,subject:r.subject,body:r.body,status:r.status,createdAt:r.createdAt,updatedAt:r.updatedAt};}

/** Persisted store. Scoping is enforced by the caller passing the authenticated orgId to listForOrg/create. */
export function openClientRequests({dir},{now=()=>Date.now()}={}){
 fs.mkdirSync(dir,{recursive:true});const file=path.join(dir,'client-requests.json');
 const load=()=>{try{const a=JSON.parse(fs.readFileSync(file,'utf8'));return Array.isArray(a)?a:[]}catch{return []}};
 const save=a=>writeFileAtomic(file,JSON.stringify(a,null,2));
 return {
  create(rec){const a=load();a.push(rec);save(a);return rec;},
  listForOrg(orgId){return load().filter(r=>r.orgId===String(orgId||'default')).sort((x,y)=>y.createdAt.localeCompare(x.createdAt)).map(clientView);},
  listAll(){return load().sort((x,y)=>y.createdAt.localeCompare(x.createdAt));},
  counts(){const a=load();return {total:a.length,open:a.filter(r=>r.status==='open').length};},
  setStatus(id,status){if(!REQUEST_STATUSES.includes(status))return {error:'Unknown status.'};
   const a=load();const r=a.find(x=>x.id===id);if(!r)return {error:'Request not found.'};
   r.status=status;r.updatedAt=new Date(now()).toISOString();save(a);return {ok:true,request:r};},
 };
}
