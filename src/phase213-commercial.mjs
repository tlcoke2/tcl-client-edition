/** TCL v0.222.0 — Phases 213–216: commercial management.
 * - Organisations (customer accounts) with administrator-managed membership and limits.
 * - Licences: signed (Ed25519) by the licence issuer; plan, seats, organisations, features
 *   and validity are enforced offline. The vendor issues licences from its own Workbench
 *   with an issuer key protected by Windows DPAPI. Without a licence the Workbench runs the
 *   "Internal" plan: one organisation, all engineering features — nothing you use today is lost.
 * - Usage management: per-organisation monthly usage (builds, verified revisions, AI calls,
 *   tokens and estimated cloud cost, deployments, releases), limits and CSV cost allocation.
 * - Support operations: service records linked to diagnostics.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash,generateKeyPairSync,createPrivateKey,createPublicKey,sign as edSign,verify as edVerify} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';
import {loadProtectedKey,sealJson,openJson} from './phase199-identity.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const sha=x=>createHash('sha256').update(x).digest('hex');
export const DEFAULT_ORG='default';
export const PLANS=Object.freeze({
 internal:{label:'Internal (unlicensed)',organisations:1,seats:25,features:['build','verify','security','release','backups','extensions']},
 team:{label:'Team',organisations:3,seats:25,features:['build','verify','security','release','backups','extensions']},
 enterprise:{label:'Enterprise',organisations:500,seats:5000,features:['build','verify','security','release','backups','extensions','multi-organisation','support']}});
export const FEATURES=Object.freeze(['build','verify','security','release','backups','extensions','multi-organisation','support']);
const ORG_ID=/^[a-z][a-z0-9-]{2,31}$/;
const canonical=o=>JSON.stringify(Object.keys(o).sort().reduce((a,k)=>(a[k]=o[k],a),{}));

export function verifyLicence(lic,issuerKeys,{now=Date.now()}={}){
 if(!lic||lic.format!=='TCL-LICENCE-1')return {ok:false,reason:'Not a TCL licence file.'};
 const {signature,...body}=lic;
 const key=issuerKeys.find(k=>k.fingerprint===body.issuer);if(!key)return {ok:false,reason:'Licence issuer '+String(body.issuer).slice(0,24)+' is not trusted by this Workbench.'};
 let ok=false;try{ok=edVerify(null,Buffer.from(canonical(body)),createPublicKey(key.publicKey),Buffer.from(String(signature),'base64'))}catch{}
 if(!ok)return {ok:false,reason:'Licence signature is invalid (the file was altered or not issued by the trusted issuer).'};
 if(!PLANS[body.plan])return {ok:false,reason:'Unknown plan.'};
 if(Date.parse(body.validFrom)>now)return {ok:false,reason:'Licence not valid until '+body.validFrom.slice(0,10)+'.'};
 const end=Date.parse(body.validUntil);const graceDays=14;
 if(end+graceDays*86400_000<now)return {ok:false,reason:'Licence expired on '+body.validUntil.slice(0,10)+'.',expired:true};
 return {ok:true,inGrace:end<now,licence:body};
}

export function openCommercial(privateDir,{now=()=>Date.now(),platform=process.platform,runner=undefined,audit=()=>{}}={}){
 const dir=path.join(privateDir,'commercial');const file=path.join(dir,'commercial.enc');
 const {key}=loadProtectedKey(dir,{platform,runner});
 let state={orgs:[{id:DEFAULT_ORG,name:'Default organisation',createdAt:new Date(now()).toISOString(),limits:{}}],licence:null,issuerKeys:[],issuer:null,support:[],usage:{}};
 if(fs.existsSync(file)){try{state={...state,...openJson(key,fs.readFileSync(file),'TCL_COMMERCIAL_V1')}}catch{throw hold('Commercial store integrity HOLD. Restore from a Workbench backup.')}}
 const save=()=>writeFileAtomic(file,sealJson(key,state,'TCL_COMMERCIAL_V1'));
 const iso=()=>new Date(now()).toISOString();const month=()=>iso().slice(0,7);
 // ------------------------------ licence -------------------------------------------
 function licenceStatus(){
  if(!state.licence)return {plan:'internal',...PLANS.internal,licensed:false,status:'INTERNAL',note:'No licence installed: internal use with one organisation.'};
  const v=verifyLicence(state.licence,state.issuerKeys,{now:now()});
  if(!v.ok)return {plan:'internal',...PLANS.internal,licensed:false,status:'INVALID',note:v.reason+' Running with Internal plan limits.'};
  const L=v.licence;return {plan:L.plan,label:PLANS[L.plan].label,licensed:true,status:v.inGrace?'GRACE':'VALID',licensee:L.licensee,licenceId:L.licenceId,
   seats:L.seats,organisations:L.organisations,features:L.features,validUntil:L.validUntil,note:v.inGrace?'Licence expired — 14-day grace period. Renew now.':null};
 }
 const has=f=>licenceStatus().features.includes(f);
 function requireFeature(f){if(!has(f))throw hold('Your licence ('+licenceStatus().label+') does not include "'+f+'".',402)}
 function installLicence(lic,{actorRole}){if(actorRole!=='owner')throw hold('Only an owner can install a licence.',403);
  const v=verifyLicence(lic,state.issuerKeys,{now:now()});if(!v.ok)throw hold(v.reason,400);state.licence=lic;save();audit('commercial.licence_installed',{plan:lic.plan,licensee:String(lic.licensee).slice(0,60),until:lic.validUntil});return licenceStatus()}
 function trustIssuer(publicKeyPem,{actorRole,label='Licence issuer'}){if(actorRole!=='owner')throw hold('Only an owner can trust a licence issuer.',403);
  let k;try{k=createPublicKey(publicKeyPem)}catch{throw hold('Not a public key.',400)}if(k.asymmetricKeyType!=='ed25519')throw hold('Licence issuer keys must be Ed25519.',400);
  const fingerprint='sha256:'+sha(k.export({type:'spki',format:'der'})).slice(0,32);
  if(!state.issuerKeys.some(x=>x.fingerprint===fingerprint))state.issuerKeys.push({fingerprint,publicKey:k.export({type:'spki',format:'pem'}),label:String(label).slice(0,60),addedAt:iso()});save();return {fingerprint}}
 /** Vendor side: create this Workbench's issuer key (private half sealed in the encrypted store) and trust it. */
 function initIssuer({actorRole,name}){if(actorRole!=='owner')throw hold('Only an owner can create the licence issuer.',403);if(state.issuer)return {fingerprint:state.issuer.fingerprint,existing:true};
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');const pub=publicKey.export({type:'spki',format:'pem'});
  const fp=trustIssuer(pub,{actorRole,label:'This Workbench ('+String(name||'issuer').slice(0,40)+')'}).fingerprint;
  state.issuer={fingerprint:fp,name:String(name||'Thueman Coke Limited').slice(0,80),publicKey:pub,privateKey:privateKey.export({type:'pkcs8',format:'pem'}),createdAt:iso()};save();
  audit('commercial.issuer_created',{fingerprint:fp});return {fingerprint:fp,publicKey:pub}}
 function issueLicence({licensee,plan,seats,organisations,validDays=365,features=null},{actorRole}){
  if(actorRole!=='owner')throw hold('Only an owner can issue licences.',403);if(!state.issuer)throw hold('Create the licence issuer first.',400);
  if(!PLANS[plan]||plan==='internal')throw hold('Plan must be team or enterprise.',400);
  const name=String(licensee||'').trim();if(name.length<2||name.length>120)throw hold('Licensee name is required.',400);
  const P=PLANS[plan];const days=Math.max(1,Math.min(1100,parseInt(validDays,10)||365));
  const body={format:'TCL-LICENCE-1',licenceId:'LIC-'+randomBytes(6).toString('hex').toUpperCase(),issuer:state.issuer.fingerprint,issuerName:state.issuer.name,licensee:name,plan,
   seats:Math.max(1,Math.min(P.seats,parseInt(seats,10)||P.seats)),organisations:Math.max(1,Math.min(P.organisations,parseInt(organisations,10)||P.organisations)),
   features:(Array.isArray(features)?features.filter(f=>P.features.includes(f)):P.features).sort(),issuedAt:iso(),validFrom:iso(),validUntil:new Date(now()+days*86400_000).toISOString()};
  const signature=edSign(null,Buffer.from(canonical(body)),createPrivateKey(state.issuer.privateKey)).toString('base64');
  audit('commercial.licence_issued',{licenceId:body.licenceId,licensee:name.slice(0,60),plan,until:body.validUntil.slice(0,10)});
  return {...body,signature};
 }
 // ------------------------------ organisations ----------------------------------------
 const org=id=>{const o=state.orgs.find(x=>x.id===id);if(!o)throw hold('Organisation not found.',404);return o};
 function createOrg({id,name},{actorRole}){if(actorRole!=='owner')throw hold('Only an owner can create organisations.',403);
  const oid=String(id||'').trim().toLowerCase();if(!ORG_ID.test(oid))throw hold('Organisation ID: 3–32 lowercase letters, digits or dashes, starting with a letter.',400);
  if(state.orgs.some(o=>o.id===oid))throw hold('That organisation ID exists.',409);
  const L=licenceStatus();if(state.orgs.length>=L.organisations)throw hold('Your '+L.label+' plan allows '+L.organisations+' organisation(s). Install a licence that includes more.',402);
  const o={id:oid,name:String(name||oid).trim().slice(0,80),createdAt:iso(),limits:{}};state.orgs.push(o);save();audit('commercial.org_created',{org:oid});return o}
 function updateOrg(id,{name,limits,disabled},{actorRole}){if(actorRole!=='owner')throw hold('Only an owner can change organisations.',403);const o=org(id);
  if(name!==undefined)o.name=String(name).trim().slice(0,80)||o.name;
  if(disabled!==undefined){if(id===DEFAULT_ORG&&disabled)throw hold('The default organisation cannot be disabled.',409);o.disabled=!!disabled}
  if(limits!==undefined){const n={};for(const [k,lo,hi] of [['monthlyCloudUsd',0,100000],['maxProjects',1,10000],['buildsPerDay',1,10000],['maxUsers',1,5000]]){const v=limits[k];if(v===null||v===''||v===undefined)continue;const x=Number(v);if(!Number.isFinite(x)||x<lo||x>hi)throw hold(k+' must be '+lo+'–'+hi+'.',400);n[k]=x}o.limits=n}
  save();audit('commercial.org_updated',{org:id});return o}
 // ------------------------------ usage --------------------------------------------------
 function record(orgId,kind,amount=1,extra={}){const m=month();const o=state.usage[m]??={};const u=o[orgId||DEFAULT_ORG]??={};u[kind]=(u[kind]||0)+amount;
  for(const [k,v] of Object.entries(extra))if(typeof v==='number')u[k]=(u[k]||0)+v;
  const months=Object.keys(state.usage).sort();for(const old of months.slice(0,Math.max(0,months.length-24)))delete state.usage[old];save()}
 function usageFor(orgId,m=month()){return {...(state.usage[m]?.[orgId]||{})}}
 /** Throws if an organisation limit would be exceeded. */
 function checkLimit(orgId,kind,{current=0,projects=0,users=0,todayBuilds=0}={}){const o=org(orgId||DEFAULT_ORG);if(o.disabled)throw hold('Organisation '+o.name+' is disabled.',403);const L=o.limits||{};
  if(kind==='project'&&L.maxProjects!=null&&projects>=L.maxProjects)throw hold('Organisation limit: '+L.maxProjects+' project(s).',402);
  if(kind==='build'&&L.buildsPerDay!=null&&todayBuilds>=L.buildsPerDay)throw hold('Organisation limit: '+L.buildsPerDay+' build(s) per day.',402);
  if(kind==='user'&&L.maxUsers!=null&&users>=L.maxUsers)throw hold('Organisation limit: '+L.maxUsers+' user(s).',402);
  if(kind==='cloud'&&L.monthlyCloudUsd!=null&&current>=L.monthlyCloudUsd)throw hold('Organisation monthly cloud AI budget ($'+L.monthlyCloudUsd+') reached.',402)}
 function report(m=month()){const rows=Object.entries(state.usage[m]||{}).map(([orgId,u])=>({org:orgId,name:state.orgs.find(o=>o.id===orgId)?.name||orgId,...u}));return {month:m,rows}}
 function csv(m=month()){const r=report(m);const cols=['org','name','builds','verified','aiCalls','inputTokens','outputTokens','cloudCostUsd','previews','deployments','releases','productionReleases'];
  const esc=v=>{const s=String(v??0);return /[",\n]/.test(s)||/^[=+\-@]/.test(s)?'"'+s.replace(/^([=+\-@])/,"'$1").replace(/"/g,'""')+'"':s};
  return [cols.join(','),...r.rows.map(x=>cols.map(c=>esc(c==='cloudCostUsd'?(+(x[c]||0)).toFixed(4):x[c])).join(','))].join('\r\n')+'\r\n'}
 // ------------------------------ support records -------------------------------------
 function addSupport({title,severity='normal',description='',diagnosticsRef=null},{actor}){const t=String(title||'').trim();if(t.length<4)throw hold('Give the support record a title.',400);
  if(!['low','normal','high','critical'].includes(severity))throw hold('Unknown severity.',400);
  const rec={id:'SR-'+String(state.support.length+1).padStart(4,'0'),title:t.slice(0,140),severity,description:String(description).slice(0,4000),diagnosticsRef:diagnosticsRef?String(diagnosticsRef).slice(0,40):null,status:'OPEN',openedBy:actor,openedAt:iso(),notes:[]};
  state.support.push(rec);if(state.support.length>500)state.support.splice(0,state.support.length-500);save();audit('support.record_opened',{id:rec.id,severity});return rec}
 function updateSupport(id,{status,note},{actor}){const r=state.support.find(x=>x.id===id);if(!r)throw hold('Support record not found.',404);
  if(note)r.notes.push({at:iso(),by:actor,text:String(note).slice(0,2000)});if(status){if(!['OPEN','IN_PROGRESS','RESOLVED','CLOSED'].includes(status))throw hold('Unknown status.',400);r.status=status;if(status==='RESOLVED')r.resolvedAt=iso()}
  save();audit('support.record_updated',{id,status:r.status});return r}
 return {licenceStatus,has,requireFeature,installLicence,trustIssuer,initIssuer,issueLicence,issuerInfo:()=>state.issuer?{fingerprint:state.issuer.fingerprint,name:state.issuer.name,publicKey:state.issuer.publicKey,createdAt:state.issuer.createdAt}:null,
  issuers:()=>state.issuerKeys.map(({fingerprint,label,addedAt})=>({fingerprint,label,addedAt})),
  orgs:()=>state.orgs.map(o=>({...o})),org:id=>({...org(id)}),createOrg,updateOrg,record,usageFor,checkLimit,report,csv,
  support:()=>[...state.support].reverse(),addSupport,updateSupport,escrowKey:()=>Buffer.from(key)};
}
