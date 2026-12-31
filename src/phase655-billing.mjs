/** TCL v0.702.0 — Phases 691–702 (R46): plans / paywall + first-client onboarding.
 *
 * Turns the security scan into a paid product. A client picks a plan in the portal and is sent to a PayPal
 * checkout that pays the owner's PayPal account; the upgrade is recorded PENDING and rides the publish channel
 * up to the owner's console (same bidirectional ingest as signups/actions). The owner confirms the payment
 * landed in PayPal and activates the plan; the decision rides back down and the hosted side marks the plan
 * active, which switches scanning on for that client and sets their monthly scan allowance.
 *
 * No PayPal API secret ever sits on the shared hosted box — payment is a plain Website-Payments-Standard
 * checkout link, and the owner is the one who confirms receipt. Pure helpers are unit-tested.
 */
import fs from 'node:fs';import path from 'node:path';import {randomBytes} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';

// Plan catalogue. monthlyScans null = unlimited; 0 = none. Prices are USD for the PayPal checkout.
export const PLANS=Object.freeze([
 Object.freeze({id:'free',   name:'Free',    priceUSD:0,  scanEnabled:false, monthlyScans:0,
   blurb:'Workspace access. Security scanning not included.'}),
 Object.freeze({id:'starter',name:'Starter', priceUSD:19, scanEnabled:true,  monthlyScans:25,
   blurb:'Site, code & exposure scanning — up to 25 scans a month.'}),
 Object.freeze({id:'pro',    name:'Pro',     priceUSD:59, scanEnabled:true,  monthlyScans:null,
   blurb:'Unlimited site, code & exposure scanning.'}),
]);
const BY_ID=Object.freeze(Object.fromEntries(PLANS.map(p=>[p.id,p])));
export function getPlan(id){return BY_ID[String(id||'').toLowerCase()]||BY_ID.free;}
export function isPaidPlan(id){const p=BY_ID[String(id||'').toLowerCase()];return !!(p&&p.priceUSD>0);}
const STATUSES=Object.freeze(['none','pending','active','rejected']);
const DECIDED=Object.freeze(['active','rejected']);

/** Website-Payments-Standard checkout URL that pays `email` the plan price. Pure; no secret required. */
export function paypalCheckoutUrl({email,planId,orderRef,currency='USD'}={}){
 const plan=getPlan(planId);if(!plan||plan.priceUSD<=0)return null;
 if(!String(email||'').trim())return null; // no configured receiver → no online checkout; client requests a link instead
 const q=new URLSearchParams({cmd:'_xclick',business:String(email||''),
  item_name:'TCL Security — '+plan.name+' plan (monthly)',amount:plan.priceUSD.toFixed(2),
  currency_code:currency,custom:String(orderRef||''),no_shipping:'1'});
 return 'https://www.paypal.com/cgi-bin/webscr?'+q.toString();
}

const ORG_RE=/^[a-z][a-z0-9-]{2,31}$/;
const clip=(s,n)=>String(s==null?'':s).replace(/\s+/g,' ').trim().slice(0,n);
export function subscriptionView(r){return r?{orgId:r.orgId,plan:r.plan,status:r.status,requestedPlan:r.requestedPlan||null,orderRef:r.orderRef||null,note:r.note||null,contact:r.contact||null,updatedAt:r.updatedAt}:null;}

/** Persisted per-org subscription store. Shared by both sides (own dir each), like the signup store. */
export function openBilling({dir,ownerEmail=''},{now=()=>Date.now()}={}){
 fs.mkdirSync(dir,{recursive:true});const file=path.join(dir,'subscriptions.json');
 const load=()=>{try{const o=JSON.parse(fs.readFileSync(file,'utf8'));return o&&typeof o==='object'&&!Array.isArray(o)?o:{}}catch{return {}}};
 const save=o=>writeFileAtomic(file,JSON.stringify(o,null,2));
 const rec=(all,org)=>all[org]||(all[org]={orgId:org,plan:'free',status:'none',requestedPlan:null,orderRef:null,createdAt:new Date(now()).toISOString(),updatedAt:new Date(now()).toISOString()});
 return {
  /** Client (hosted) side: request an upgrade to a paid plan → pending + a fresh PayPal order reference. */
  requestUpgrade(orgId,planId,{note='',contact=''}={}){
   const org=String(orgId||'');if(!ORG_RE.test(org))return {ok:false,error:'Unknown workspace.'};
   if(!isPaidPlan(planId))return {ok:false,error:'Choose a paid plan to upgrade.'};
   const all=load(),r=rec(all,org);
   r.status='pending';r.requestedPlan=getPlan(planId).id;r.orderRef='tcl-'+org+'-'+randomBytes(5).toString('hex');
   r.note=clip(note,500);r.contact=clip(contact,160);r.updatedAt=new Date(now()).toISOString();
   save(all);
   const checkoutUrl=paypalCheckoutUrl({email:ownerEmail,planId:r.requestedPlan,orderRef:r.orderRef});
   return {ok:true,orgId:org,planId:r.requestedPlan,orderRef:r.orderRef,checkoutUrl,online:!!checkoutUrl};
  },
  get(orgId){return subscriptionView(load()[String(orgId||'')]||null);},
  currentPlan(orgId){const r=load()[String(orgId||'')];return getPlan(r&&r.status==='active'?r.plan:'free');},
  scanEnabledFor(orgId){return this.currentPlan(orgId).scanEnabled;},
  monthlyLimitFor(orgId){return this.currentPlan(orgId).monthlyScans;},
  listAll(){return Object.values(load()).sort((a,b)=>String(b.updatedAt).localeCompare(String(a.updatedAt))).map(subscriptionView);},
  counts(){const a=Object.values(load());return {total:a.length,pending:a.filter(r=>r.status==='pending').length,active:a.filter(r=>r.status==='active').length};},
  inboxAll(){return Object.values(load()).filter(r=>r.status==='pending').map(r=>({orgId:r.orgId,requestedPlan:r.requestedPlan,orderRef:r.orderRef,note:r.note||null,contact:r.contact||null,status:r.status,updatedAt:r.updatedAt}));},
  /** Owner (local) side: pull pending upgrade requests; never clobber a decision already made locally. */
  mergeInbox(items){const all=load();let added=0;
   for(const it of (items||[])){if(!it||!ORG_RE.test(String(it.orgId||'')))continue;const r=all[it.orgId];
    if(r&&DECIDED.includes(r.status))continue; // keep a local decision
    all[it.orgId]={orgId:it.orgId,plan:(r&&r.plan)||'free',status:'pending',requestedPlan:getPlan(it.requestedPlan).id,orderRef:it.orderRef||null,note:clip(it.note,500)||null,contact:clip(it.contact,160)||null,createdAt:(r&&r.createdAt)||new Date(now()).toISOString(),updatedAt:new Date(now()).toISOString()};added++;}
   if(added)save(all);return {added};},
  /** Owner decides. active → the requested plan becomes the plan; rejected → stays/returns to free. */
  setStatus(orgId,status,{by=null}={}){if(!DECIDED.includes(status))return {error:'Unknown decision.'};
   const all=load(),r=all[String(orgId||'')];if(!r)return {error:'No request for that workspace.'};
   if(status==='active'){r.plan=getPlan(r.requestedPlan).id;r.status='active';}
   else {r.status='rejected';}
   r.decidedBy=by||r.decidedBy||null;r.updatedAt=new Date(now()).toISOString();save(all);return {ok:true,subscription:subscriptionView(r)};},
  decisionsToSync(){return Object.values(load()).filter(r=>DECIDED.includes(r.status)).map(r=>({orgId:r.orgId,plan:r.plan,status:r.status,requestedPlan:r.requestedPlan||null}));},
  /** Hosted side applies the owner's decision to its own record. */
  applyDecision({orgId,plan,status}={}){const all=load(),r=all[String(orgId||'')];if(!r||!DECIDED.includes(status))return {applied:0};
   if(status==='active'){r.plan=getPlan(plan).id;r.status='active';r.requestedPlan=null;}
   else {r.status='none';r.requestedPlan=null;}
   r.updatedAt=new Date(now()).toISOString();save(all);return {applied:1};},
 };
}
