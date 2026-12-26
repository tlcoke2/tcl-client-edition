/** TCL v0.222.0 — Phases 217–218: extensibility.
 * 1. Event webhooks — HTTPS notifications (Teams, Slack, ticketing, your own services) for
 *    audit events such as builds verified, releases awaiting approval or production live.
 *    Payloads are signed (HMAC-SHA256, X-TCL-Signature) and contain no secrets or source.
 *    Delivery is asynchronous with bounded retries and a delivery log.
 * 2. Rule packs — owner-installed, declarative quality/security rules that run as the
 *    CUSTOM_RULES gate on every build (no code execution, bounded regular expressions).
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHmac,createHash} from 'node:crypto';
import {writeFileAtomic,redactText} from './phase208-reliability.mjs';
import {loadProtectedKey,sealJson,openJson} from './phase199-identity.mjs';
import {validHostname} from './phase188-cloud-http.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
export const WEBHOOK_EVENTS=Object.freeze(['ship.revision_verified','ship.acceptance_assessed','ship.preview_started','ship.deploy_finished','ship.finding_triaged','release.started','release.awaiting_acceptance',
 'release.production_approved','release.production_live','release.failed','release.production_rolled_back','ship.incident_opened','workbench.backup_created','workbench.dr_drill',
 'auth.owner_recovered','admin.user_created','admin.keys_rotated','support.record_opened','ship.build_finished','ai.budget_warning','ai.budget_reached','app.down','app.recovered','shield.alert','shield.lockdown_on']);
const SAFE_DETAIL=new Set(['id','revision','run','decision','passed','status','stage','commit','deployment','org','actor','severity','ok','files','verified','digest','reason','username','role','plan']);
const NESTED=/\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]/;

export function validateRulePack(pack){
 if(!pack||pack.format!=='TCL-RULE-PACK-1')throw hold('Not a TCL rule pack (format TCL-RULE-PACK-1).',400);
 const name=String(pack.name||'').trim();if(!/^[A-Za-z0-9 ._-]{3,60}$/.test(name))throw hold('Rule pack name: 3–60 letters, digits, spaces, dots or dashes.',400);
 if(!/^\d+\.\d+\.\d+$/.test(String(pack.version||'')))throw hold('Rule pack version must look like 1.0.0.',400);
 if(!Array.isArray(pack.rules)||!pack.rules.length||pack.rules.length>100)throw hold('A rule pack needs 1–100 rules.',400);
 const rules=pack.rules.map((r,i)=>{
  const id=String(r.id||'');if(!/^[A-Z][A-Z0-9_]{2,40}$/.test(id))throw hold('Rule '+(i+1)+': id must be UPPER_SNAKE_CASE.',400);
  for(const k of ['files','pattern'])if(typeof r[k]!=='string'||!r[k]||r[k].length>300)throw hold('Rule '+id+': '+k+' must be a regular expression of up to 300 characters.',400);
  if(NESTED.test(r.pattern)||NESTED.test(r.files))throw hold('Rule '+id+': nested quantifiers are not allowed (they can hang the build).',400);
  let fre,pre;try{fre=new RegExp(r.files);pre=new RegExp(r.pattern,'m')}catch(e){throw hold('Rule '+id+': invalid regular expression ('+e.message.slice(0,80)+').',400)}
  const severity=r.severity==='WARN'?'WARN':'FAIL';const mode=r.mode==='require'?'require':'forbid';
  return {id,title:String(r.title||id).slice(0,120),files:r.files,pattern:r.pattern,severity,mode,message:String(r.message||r.title||id).slice(0,240)};
 });
 return {format:'TCL-RULE-PACK-1',name,version:pack.version,description:String(pack.description||'').slice(0,400),rules,sha256:createHash('sha256').update(JSON.stringify(rules)).digest('hex')};
}
/** Runs enabled rule packs over generated files → one gate. */
export function runRulePacks(packs,files){
 const fails=[],warns=[];let checked=0;
 for(const pk of packs)for(const r of pk.rules){const fre=new RegExp(r.files),pre=new RegExp(r.pattern,'m');
  const targets=Object.entries(files).filter(([n])=>fre.test(n));checked++;
  if(r.mode==='forbid'){for(const [n,c] of targets){const s=String(c).slice(0,400_000);const m=pre.exec(s);if(m){const line=s.slice(0,m.index).split('\n').length;(r.severity==='FAIL'?fails:warns).push(pk.name+'/'+r.id+': '+n+':'+line+' — '+r.message)}}}
  else if(targets.length&&!targets.some(([,c])=>pre.test(String(c).slice(0,400_000))))(r.severity==='FAIL'?fails:warns).push(pk.name+'/'+r.id+': '+r.message+' (none of '+targets.length+' matching file(s) satisfies it)');}
 return {gate:'CUSTOM_RULES',status:fails.length?'FAIL':warns.length?'WARN':'PASS',details:[...fails,...warns].slice(0,12),checked};
}

export function openExtensions(privateDir,{fetchFn=globalThis.fetch,now=()=>Date.now(),audit=()=>{},sleep=ms=>new Promise(r=>setTimeout(r,ms)),platform=process.platform,runner=undefined}={}){
 const dir=path.join(privateDir,'extensions');const file=path.join(dir,'extensions.enc');
 // Webhook signing secrets are sealed (AES-256-GCM, key protected by DPAPI on Windows).
 const {key}=loadProtectedKey(dir,{platform,runner});
 let state={webhooks:[],packs:[],deliveries:[]};try{if(fs.existsSync(file))state={...state,...openJson(key,fs.readFileSync(file),'TCL_EXTENSIONS_V1')}}catch{throw hold('Extensions store integrity HOLD. Restore it from a Workbench backup.')}
 const save=()=>writeFileAtomic(file,sealJson(key,state,'TCL_EXTENSIONS_V1'));
 const iso=()=>new Date(now()).toISOString();
 // ------------------------------- webhooks ----------------------------------------------
 function addWebhook({name,url,events,orgId=null},{actorRole}){
  if(!['owner','admin'].includes(actorRole))throw hold('Only an owner or administrator can add webhooks.',403);
  let u;try{u=new URL(String(url))}catch{throw hold('Enter a full https:// URL.',400)}
  if(u.protocol!=='https:'||u.username||u.password||!validHostname(u.hostname)||/^(?:localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(u.hostname))throw hold('Webhooks must use https:// to a public host name (no IP addresses, credentials or internal hosts).',400);
  const ev=[...new Set((events||[]).filter(e=>WEBHOOK_EVENTS.includes(e)))];if(!ev.length)throw hold('Choose at least one event.',400);
  if(state.webhooks.length>=20)throw hold('At most 20 webhooks.',409);
  const w={id:'wh-'+randomBytes(5).toString('hex'),name:String(name||u.hostname).slice(0,60),url:u.href,host:u.hostname,events:ev,orgId:orgId||null,secret:randomBytes(24).toString('base64url'),enabled:true,createdAt:iso(),failures:0};
  state.webhooks.push(w);save();audit('extensions.webhook_added',{id:w.id,host:w.host,events:ev.length});
  return {...publicHook(w),secret:w.secret,note:'Copy the signing secret now; it is not shown again. Verify X-TCL-Signature = "sha256=" + HMAC-SHA256(secret, X-TCL-Timestamp + "." + body).'};
 }
 const publicHook=w=>({id:w.id,name:w.name,host:w.host,url:w.url.replace(/([?&][^=]+=)[^&]+/g,'$1…'),events:w.events,orgId:w.orgId,enabled:w.enabled,createdAt:w.createdAt,failures:w.failures,lastDelivery:w.lastDelivery||null});
 function removeWebhook(id,{actorRole}){if(!['owner','admin'].includes(actorRole))throw hold('Not allowed.',403);const n=state.webhooks.length;state.webhooks=state.webhooks.filter(w=>w.id!==id);if(n===state.webhooks.length)throw hold('Webhook not found.',404);save();audit('extensions.webhook_removed',{id});return {removed:id}}
 function setWebhook(id,{enabled},{actorRole}){if(!['owner','admin'].includes(actorRole))throw hold('Not allowed.',403);const w=state.webhooks.find(x=>x.id===id);if(!w)throw hold('Webhook not found.',404);w.enabled=!!enabled;if(enabled)w.failures=0;save();return publicHook(w)}
 async function deliver(w,payload){
  const body=JSON.stringify(payload);const ts=String(Math.floor(now()/1000));const sig='sha256='+createHmac('sha256',w.secret).update(ts+'.'+body).digest('hex');
  let status=0,err=null;
  for(let attempt=1;attempt<=3;attempt++){
   const ac=new AbortController();const t=setTimeout(()=>ac.abort(),10_000);
   try{const r=await fetchFn(w.url,{method:'POST',redirect:'manual',signal:ac.signal,headers:{'Content-Type':'application/json','User-Agent':'TCL-Engineering-Platform/0.678.0','X-TCL-Event':payload.event,'X-TCL-Delivery':payload.delivery,'X-TCL-Timestamp':ts,'X-TCL-Signature':sig},body});
    status=r.status;try{await r.arrayBuffer()}catch{}if(status>=200&&status<300){err=null;break}err='HTTP '+status}
   catch(e){err=e.name==='AbortError'?'timed out':String(e.message).slice(0,80)}finally{clearTimeout(t)}
   if(attempt<3)await sleep(1000*attempt*attempt);
  }
  w.lastDelivery={at:iso(),event:payload.event,ok:!err,status,error:err};w.failures=err?w.failures+1:0;if(w.failures>=20){w.enabled=false;w.lastDelivery.error+=' — disabled after 20 consecutive failures'}
  state.deliveries.push({at:iso(),webhook:w.id,event:payload.event,delivery:payload.delivery,ok:!err,status,error:err});if(state.deliveries.length>200)state.deliveries.splice(0,state.deliveries.length-200);save();
  return !err;
 }
 /** Called for every audit event (never throws, never blocks the caller). */
 function onEvent(type,detail={},{orgOf=()=>null}={}){
  const targets=state.webhooks.filter(w=>w.enabled&&w.events.includes(type));if(!targets.length)return [];
  const org=detail.id&&/^[a-f0-9]{24}$/.test(String(detail.id))?orgOf(String(detail.id)):null;
  const clean=Object.fromEntries(Object.entries(detail).filter(([k])=>SAFE_DETAIL.has(k)).map(([k,v])=>[k,redactText(String(v)).slice(0,160)]));
  const payload={event:type,delivery:randomBytes(8).toString('hex'),at:iso(),source:'TCL Engineering Platform',org,detail:clean};
  return targets.filter(w=>!w.orgId||w.orgId===org).map(w=>deliver(w,payload).catch(()=>false));
 }
 async function test(id,{actorRole}){if(!['owner','admin'].includes(actorRole))throw hold('Not allowed.',403);const w=state.webhooks.find(x=>x.id===id);if(!w)throw hold('Webhook not found.',404);
  const ok=await deliver(w,{event:'tcl.test',delivery:randomBytes(8).toString('hex'),at:iso(),source:'TCL Engineering Platform',org:w.orgId,detail:{message:'Test delivery from the TCL Workbench.'}});return {ok,lastDelivery:w.lastDelivery}}
 // ------------------------------- rule packs --------------------------------------------
 function installPack(raw,{actorRole}){if(actorRole!=='owner')throw hold('Only an owner can install rule packs.',403);const pk=validateRulePack(raw);
  state.packs=state.packs.filter(p=>p.name!==pk.name);state.packs.push({...pk,enabled:true,installedAt:iso()});save();audit('extensions.rule_pack_installed',{name:pk.name,version:pk.version,rules:pk.rules.length});return pk}
 function setPack(name,{enabled},{actorRole}){if(actorRole!=='owner')throw hold('Only an owner can change rule packs.',403);const p=state.packs.find(x=>x.name===name);if(!p)throw hold('Rule pack not found.',404);p.enabled=!!enabled;save();audit('extensions.rule_pack_'+(enabled?'enabled':'disabled'),{name});return {name,enabled:p.enabled}}
 function removePack(name,{actorRole}){if(actorRole!=='owner')throw hold('Only an owner can remove rule packs.',403);const n=state.packs.length;state.packs=state.packs.filter(p=>p.name!==name);if(n===state.packs.length)throw hold('Rule pack not found.',404);save();audit('extensions.rule_pack_removed',{name});return {removed:name}}
 return {addWebhook,removeWebhook,setWebhook,test,onEvent,webhooks:()=>state.webhooks.map(publicHook),deliveries:()=>[...state.deliveries].reverse().slice(0,50),
  escrowKey:()=>Buffer.from(key),installPack,setPack,removePack,packs:()=>state.packs.map(({rules,...p})=>({...p,rules:rules.length,ruleList:rules.map(r=>({id:r.id,title:r.title,severity:r.severity,mode:r.mode}))})),activePacks:()=>state.packs.filter(p=>p.enabled)};
}
