/** TCL v0.198.0 — Phase 191: Cloudflare connector (API v4, scoped token).
 * Authorised DNS configuration only: CNAME/TXT records for the project's own
 * hostname inside a zone the owner listed. TCL plans first (showing every
 * create/update), applies only that exact plan after the owner types the
 * approval phrase, snapshots what it changed and can revert it. It never deletes
 * records it did not create and never touches A/AAAA/MX/NS records.
 */
import {createHash} from 'node:crypto';
import {validHostname} from './phase188-cloud-http.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const API='https://api.cloudflare.com/client/v4';
export const DNS_CONFIRMATION='APPLY DNS CHANGES';
export const ALLOWED_TYPES=Object.freeze(['CNAME','TXT']);
const sha=x=>createHash('sha256').update(x).digest('hex');
const norm=s=>String(s||'').trim().toLowerCase().replace(/\.$/,'');

export function createCloudflare({http,getToken,zoneName}){
 const zone=norm(zoneName);if(!validHostname(zone))throw hold('Cloudflare zone must be a domain name such as example.com.',400);
 const token=()=>{const t=getToken('cloudflare');if(!t)throw hold('Cloudflare token is not configured. Run: node Manage-TCL-Deploy-Keys.mjs cloudflare store');return t};
 const call=(path,o={})=>http.request('cloudflare',API+path,{...o,token:token()}).then(r=>{if(r.json&&r.json.success===false)throw hold('Cloudflare: '+String(r.json.errors?.[0]?.message||'request failed').slice(0,200),502);return r});
 let zoneId=null;
 async function verify(){const r=await call('/user/tokens/verify');return {active:r.json?.result?.status==='active',status:r.json?.result?.status||'unknown'}}
 async function zoneInfo(){if(zoneId)return {id:zoneId,name:zone};const r=await call('/zones?name='+encodeURIComponent(zone)+'&per_page=5');const z=(r.json.result||[]).find(x=>norm(x.name)===zone);
  if(!z)throw hold('Zone '+zone+' is not visible to this token. Limit the token to this zone with DNS Edit and Zone Read.',404);zoneId=z.id;return {id:z.id,name:z.name,status:z.status}}
 function inZone(name){const n=norm(name);return n===zone||n.endsWith('.'+zone)}
 async function recordsFor(name){const z=await zoneInfo();const r=await call('/zones/'+z.id+'/dns_records?per_page=100&name='+encodeURIComponent(norm(name)));
  return (r.json.result||[]).map(x=>({id:x.id,type:x.type,name:norm(x.name),content:String(x.content),proxied:!!x.proxied,ttl:x.ttl}))}
 /**
  * Desired: [{type,name,content}] (normally from Railway's custom-domain DNS requirements).
  * hostname: the project's authorised hostname — every record must be it or below it.
  */
 async function plan({hostname,desired,proxied=false}){
  const host=norm(hostname);if(!validHostname(host)||!inZone(host))throw hold('Hostname '+host+' is not inside the authorised zone '+zone+'.',403);
  if(!Array.isArray(desired)||!desired.length||desired.length>6)throw hold('Nothing to configure.',400);
  const changes=[],blocked=[];
  for(const d of desired){
   const type=String(d.type||'').toUpperCase(),name=norm(d.name),content=String(d.content||'').trim().replace(/\.$/,'');
   if(!ALLOWED_TYPES.includes(type)){blocked.push(type+' '+name+': only CNAME and TXT records can be managed by TCL');continue}
   if(!(name===host||name.endsWith('.'+host))){blocked.push(type+' '+name+': outside the authorised hostname '+host);continue}
   if(!content||content.length>2048||(type==='CNAME'&&!validHostname(content))){blocked.push(type+' '+name+': invalid target');continue}
   const existing=await recordsFor(name);
   const conflict=existing.filter(e=>type==='CNAME'?e.type!=='CNAME':e.type==='CNAME');
   if(conflict.length){blocked.push(name+' already has '+conflict.map(c=>c.type).join('/')+' record(s); TCL will not replace them — remove them yourself if intended');continue}
   const same=existing.find(e=>e.type===type&&(type==='CNAME'||e.content.replace(/^"|"$/g,'')===content));
   const wantProxy=type==='CNAME'?!!proxied:false;
   if(same&&norm(same.content.replace(/^"|"$/g,''))===norm(content)&&same.proxied===wantProxy){changes.push({action:'keep',type,name,content,proxied:wantProxy,id:same.id});continue}
   if(same)changes.push({action:'update',type,name,content,proxied:wantProxy,id:same.id,before:{content:same.content,proxied:same.proxied,ttl:same.ttl}});
   else changes.push({action:'create',type,name,content,proxied:wantProxy});
  }
  const body={zone,hostname:host,changes,blocked};const digest=sha(JSON.stringify(body));
  return {...body,digest,apex:host===zone,confirmation:DNS_CONFIRMATION,
   notes:[proxied?'Proxied through Cloudflare: set SSL/TLS mode to Full (strict) so traffic to Railway stays encrypted.':'DNS only (not proxied): Railway issues and renews the TLS certificate for this hostname.',
    ...(host===zone?['Apex hostname: Cloudflare flattens the CNAME automatically.']:[])]};
 }
 async function apply(p,{confirmation}){
  if(confirmation!==DNS_CONFIRMATION)throw hold('Type '+DNS_CONFIRMATION+' to change DNS records.',403);
  if(p.blocked?.length)throw hold('The DNS plan has blocked items; resolve them first.');
  const fresh=await plan({hostname:p.hostname,desired:p.changes.map(c=>({type:c.type,name:c.name,content:c.content})),proxied:p.changes.some(c=>c.type==='CNAME'&&c.proxied)});
  if(fresh.digest!==p.digest)throw hold('DNS changed since the plan was made. Review the new plan.');
  const z=await zoneInfo();const applied=[];
  try{
   for(const c of fresh.changes){
    if(c.action==='keep')continue;
    if(c.action==='create'){const r=await call('/zones/'+z.id+'/dns_records',{method:'POST',body:{type:c.type,name:c.name,content:c.content,ttl:1,proxied:c.proxied,comment:'Managed by TCL Engineering Platform'}});applied.push({...c,id:r.json.result.id})}
    else{await call('/zones/'+z.id+'/dns_records/'+c.id,{method:'PATCH',body:{content:c.content,proxied:c.proxied,ttl:1}});applied.push(c)}
   }
  }catch(e){const undone=await revert(applied).catch(()=>[]);throw hold('DNS change failed and '+undone.length+' completed change(s) were reverted: '+String(e.message).slice(0,200))}
  return {applied,digest:fresh.digest,snapshot:applied.map(a=>({action:a.action,id:a.id,type:a.type,name:a.name,before:a.before||null}))};
 }
 /** Reverts TCL's own changes: deletes records it created, restores records it updated. */
 async function revert(snapshot){
  const z=await zoneInfo();const done=[];
  for(const s of [...snapshot].reverse()){
   if(s.action==='create'&&s.id){await call('/zones/'+z.id+'/dns_records/'+s.id,{method:'DELETE'});done.push({deleted:s.name})}
   else if(s.action==='update'&&s.id&&s.before){await call('/zones/'+z.id+'/dns_records/'+s.id,{method:'PATCH',body:{content:s.before.content,proxied:s.before.proxied,ttl:s.before.ttl||1}});done.push({restored:s.name})}
  }
  return done;
 }
 return {zone,verify,zoneInfo,recordsFor,plan,apply,revert};
}
/** Converts Railway's custom-domain DNS requirements into Cloudflare records. */
export function desiredFromRailway(records,{hostname,zone}){
 const z=norm(zone);
 return (records||[]).filter(r=>r&&r.requiredValue&&/^(CNAME|TXT)$/i.test(String(r.recordType||'').replace(/^DNS_RECORD_TYPE_/,''))).map(r=>{
  const type=String(r.recordType).replace(/^DNS_RECORD_TYPE_/,'').toUpperCase();
  const label=norm(r.hostlabel);const name=r.fqdn?norm(r.fqdn):(label&&label!=='@'?label+'.'+z:z);
  return {type,name,content:String(r.requiredValue)};
 });
}
