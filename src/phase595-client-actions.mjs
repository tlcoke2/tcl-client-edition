/** TCL v0.618.0 — Phases 607–618 (R39): self-service gated actions.
 *
 * A client can request an action on one of their OWN apps — restart, rebuild or redeploy — from the hosted
 * portal. The request is only ever a REQUEST: it is queued (status 'requested') and nothing runs. On the
 * owner's next publish the hosted endpoint returns the org's queued actions (a pull the LOCAL platform
 * initiates — the hosted side never reaches inward); the owner approves or rejects locally, and those
 * decisions ride the next publish back up so the client sees the outcome. Status is owned by the owner
 * (local); the hosted store only records client-created requests and the last decision for display.
 *
 * Pure helpers (validate/build/view, the merge + decision rules) are unit-tested; the store persists to JSON.
 */
import fs from 'node:fs';import path from 'node:path';import {randomBytes} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';

export const ACTION_TYPES=Object.freeze(['restart','rebuild','redeploy']);
export const ACTION_STATUSES=Object.freeze(['requested','approved','rejected','done']);
const DECIDED=Object.freeze(['approved','rejected','done']);
const clip=(s,n)=>String(s==null?'':s).replace(/\s+/g,' ').trim().slice(0,n);

/** Validate a client-submitted action request. Pure. */
export function validateActionRequest({action,appTitle,note}={}){
 const a=clip(action,20).toLowerCase(),t=clip(appTitle,120),n=clip(note,500);const problems=[];
 if(!ACTION_TYPES.includes(a))problems.push('a valid action ('+ACTION_TYPES.join(', ')+')');
 if(t.length<1)problems.push('which app it applies to');
 return {ok:problems.length===0,problems,action:a,appTitle:t,note:n};
}
/** Build a stored action-request record from a validated submission. Pure (id/time injectable). */
export function buildActionRequest({orgId,user,appId,appTitle,action,note}={},{now=Date.now(),id=null}={}){
 const t=new Date(now).toISOString();
 return {id:id||randomBytes(8).toString('hex'),orgId:String(orgId||'default'),
  appId:appId?clip(appId,64):null,appTitle:clip(appTitle,120),action:clip(action,20).toLowerCase(),note:clip(note,500),
  status:'requested',by:(user&&(user.displayName||user.username))||'client',createdAt:t,updatedAt:t};
}
/** Safe projection a client may see. */
export function clientActionView(r){return {id:r.id,appTitle:r.appTitle,action:r.action,note:r.note,status:r.status,createdAt:r.createdAt,updatedAt:r.updatedAt};}
/** The shape the hosted endpoint returns to the owner on publish (inbox item). */
export function inboxView(r){return {id:r.id,orgId:r.orgId,appId:r.appId,appTitle:r.appTitle,action:r.action,note:r.note,status:r.status,by:r.by,createdAt:r.createdAt,updatedAt:r.updatedAt};}

/** Persisted store. Scoping is enforced by the caller passing the authenticated orgId. */
export function openClientActions({dir},{now=()=>Date.now()}={}){
 fs.mkdirSync(dir,{recursive:true});const file=path.join(dir,'client-actions.json');
 const load=()=>{try{const a=JSON.parse(fs.readFileSync(file,'utf8'));return Array.isArray(a)?a:[]}catch{return []}};
 const save=a=>writeFileAtomic(file,JSON.stringify(a,null,2));
 const api={
  create(rec){const a=load();a.push(rec);save(a);return rec;},
  listForOrg(orgId){return load().filter(r=>r.orgId===String(orgId||'default')).sort((x,y)=>y.createdAt.localeCompare(x.createdAt)).map(clientActionView);},
  listAll(){return load().sort((x,y)=>y.createdAt.localeCompare(x.createdAt));},
  inboxForOrg(orgId){return load().filter(r=>r.orgId===String(orgId||'default')).sort((x,y)=>y.createdAt.localeCompare(x.createdAt)).slice(0,200).map(inboxView);},
  counts(){const a=load();return {total:a.length,pending:a.filter(r=>r.status==='requested').length};},
  setStatus(id,status,{by=null}={}){if(!DECIDED.includes(status))return {error:'Unknown decision.'};
   const a=load();const r=a.find(x=>x.id===id);if(!r)return {error:'Action not found.'};
   r.status=status;r.decidedBy=by||r.decidedBy||null;r.updatedAt=new Date(now()).toISOString();save(a);return {ok:true,action:r};},
  /** Owner (local) side: merge the hosted inbox in — ADD new ids only, never downgrade a local decision. */
  mergeInbox(items){const a=load();const byId=new Map(a.map(r=>[r.id,r]));let added=0;
   for(const it of (items||[])){if(!it||!it.id)continue;if(byId.has(it.id))continue;
    a.push({id:String(it.id),orgId:String(it.orgId||'default'),appId:it.appId||null,appTitle:clip(it.appTitle,120),action:clip(it.action,20).toLowerCase(),note:clip(it.note,500),status:ACTION_STATUSES.includes(it.status)?it.status:'requested',by:clip(it.by,60)||'client',createdAt:it.createdAt||new Date(now()).toISOString(),updatedAt:it.updatedAt||new Date(now()).toISOString()});added++;}
   if(added)save(a);return {added};},
  /** The decisions the owner has made, to send up on publish. */
  decisionsToSync(){return load().filter(r=>DECIDED.includes(r.status)).map(r=>({id:r.id,status:r.status}));},
  /** Hosted side: apply owner decisions arriving in a publish. */
  applyDecisions(decisions){const a=load();const byId=new Map(a.map(r=>[r.id,r]));let applied=0;
   for(const d of (decisions||[])){if(!d||!DECIDED.includes(d.status))continue;const r=byId.get(String(d.id));if(!r||r.status===d.status)continue;r.status=d.status;r.updatedAt=new Date(now()).toISOString();applied++;}
   if(applied)save(a);return {applied};},
 };
 return api;
}
