/** TCL v0.714.0 — Phases 703–714 (R47): client account recovery.
 *
 * Client accounts live on the hosted portal, so the owner could never reset or unlock them from the local
 * workbench. This closes that gap over the existing publish channel: the hosted side reports each org's client
 * roster in the ingest response; the owner reviews it on the workbench and queues an action (reset password,
 * unlock, disable, enable); the action rides up in the next publish body; the hosted side applies it to its
 * identity store and returns the result (a temporary password for a reset) in the same response for the owner
 * to hand to the client. No client password ever travels up the wire — only the owner's instruction does.
 */
import fs from 'node:fs';import path from 'node:path';
import {writeFileAtomic} from './phase208-reliability.mjs';

export const ACCOUNT_ACTIONS=Object.freeze(['reset','unlock','disable','enable']);
const clip=(s,n)=>String(s==null?'':s).replace(/\s+/g,' ').trim().slice(0,n);

const viewUser=u=>({username:u.username,displayName:u.displayName||u.username,orgId:u.orgId||'default',
   disabled:!!u.disabled,locked:!!u.lockedUntil,mustChangePassword:!!u.mustChangePassword});

/** The client roster for one org, taken from the hosted identity store. Pure w.r.t. the identity snapshot. */
export function rosterFromIdentity(identity,orgId){
 return (identity.list?identity.list():[]).filter(u=>u.role==='client'&&(u.orgId||'default')===orgId).map(viewUser);
}

/** EVERY client account on this hosted box, across all orgs. The box is multi-tenant but one owner operates it,
 *  so recovery must see all clients — not only those whose org matches the snapshot being published (v0.726 fix). */
export function rosterAllFromIdentity(identity){
 return (identity.list?identity.list():[]).filter(u=>u.role==='client').map(viewUser);
}

/** Hosted side: apply one owner account-decision to the identity store. Returns a result (temp pw on reset). */
export function applyAccountDecision(identity,{username,orgId='default',action}={}){
 const u=username?(identity.list?identity.list():[]).find(x=>x.username===String(username).toLowerCase()&&(x.orgId||'default')===orgId&&x.role==='client'):null;
 if(!u)return {username,action,ok:false,error:'No such client account.'};
 if(!ACCOUNT_ACTIONS.includes(action))return {username,action,ok:false,error:'Unknown action.'};
 try{
  if(action==='reset'){const r=identity.resetPassword(u.id,{actorRole:'owner'});return {username:u.username,action,ok:true,temporaryPassword:r.temporaryPassword};}
  if(action==='unlock'){identity.unlock(u.id);return {username:u.username,action,ok:true};}
  if(action==='disable'){identity.updateUser(u.id,{disabled:true},{actorRole:'owner',actorId:'system-recovery'});return {username:u.username,action,ok:true};}
  if(action==='enable'){identity.updateUser(u.id,{disabled:false},{actorRole:'owner',actorId:'system-recovery'});return {username:u.username,action,ok:true};}
 }catch(e){return {username:u.username,action,ok:false,error:String(e&&e.message||e)};}
 return {username:u.username,action,ok:false,error:'Unhandled.'};
}

/** Owner (local) side: the pulled roster, a queue of actions to sync up, and recent results to display. */
export function openAccountRecovery({dir},{now=()=>Date.now()}={}){
 fs.mkdirSync(dir,{recursive:true});
 const rosterFile=path.join(dir,'roster.json'),actionsFile=path.join(dir,'actions.json'),resultsFile=path.join(dir,'results.json');
 const load=(f,d)=>{try{const v=JSON.parse(fs.readFileSync(f,'utf8'));return v??d}catch{return d}};
 const save=(f,v)=>writeFileAtomic(f,JSON.stringify(v,null,2));
 return {
  // v0.726: the roster is a single global list for the whole box, not keyed per publish-org.
  saveRoster(items){const clients=(items||[]).map(c=>({username:clip(c.username,32),displayName:clip(c.displayName,60),orgId:String(c.orgId||'default'),disabled:!!c.disabled,locked:!!c.locked,mustChangePassword:!!c.mustChangePassword}));
   save(rosterFile,{at:new Date(now()).toISOString(),clients});},
  rosterAll(){const o=load(rosterFile,{clients:[]});return (Array.isArray(o)?[]:(o.clients||[])).slice().sort((a,b)=>a.username.localeCompare(b.username));},
  queueAction({username,orgId='default',action}){if(!ACCOUNT_ACTIONS.includes(action))return {ok:false,error:'Unknown action.'};
   const a=load(actionsFile,[]);a.push({id:(now().toString(36)+Math.random().toString(36).slice(2,8)),username:clip(username,32).toLowerCase(),orgId:String(orgId),action,queuedAt:new Date(now()).toISOString()});save(actionsFile,a);return {ok:true};},
  pending(){return load(actionsFile,[]);},
  toSyncAll(){return load(actionsFile,[]).map(a=>({username:a.username,orgId:a.orgId,action:a.action}));},
  clearAll(){save(actionsFile,[]);},
  recordResults(items){if(!items||!items.length)return;const r=load(resultsFile,[]);
   for(const it of items)r.unshift({username:clip(it.username,32),action:clip(it.action,16),ok:it.ok!==false,temporaryPassword:it.temporaryPassword||null,error:it.error||null,at:new Date(now()).toISOString()});
   save(resultsFile,r.slice(0,50));},
  recentResults(){return load(resultsFile,[]);},
 };
}
