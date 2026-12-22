/** TCL v0.222.0 — HTTP routes for commercial management, extensions, monitoring and updates.
 * Permissions and step-up are enforced before these run (phase200 rules); owner-only
 * operations are re-checked inside the modules.
 */
import fs from 'node:fs';
import path from 'node:path';
import {WEBHOOK_EVENTS} from './phase215-extensions.mjs';
import {verifyUpdate} from './phase219-monitoring.mjs';
import {FEATURES,PLANS} from './phase213-commercial.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});

export function createEnterpriseRoutes({base,version,commercial,extensions,monitoring,identity,diagnosticsRef=()=>null}){
 return async function(req,res,pathname,ctx,{reply,bodyJson,url}){
  const post=req.method==='POST';const actor={actorRole:ctx.user.role,actor:ctx.user.username};
  // ---------- commercial
  if(pathname==='/api/admin/commercial'&&!post){
   const m=String(url.searchParams.get('month')||new Date().toISOString().slice(0,7));if(!/^\d{4}-\d{2}$/.test(m))throw hold('Month must be YYYY-MM.',400);
   const owner=ctx.user.role==='owner';const rep=commercial.report(m);
   reply(res,200,{licence:commercial.licenceStatus(),plans:Object.fromEntries(Object.entries(PLANS).map(([k,v])=>[k,{label:v.label,organisations:v.organisations,seats:v.seats}])),features:FEATURES,
    orgs:commercial.orgs().filter(o=>owner||o.id===(ctx.user.orgId||'default')).map(o=>({...o,users:identity.list().filter(u=>(u.orgId||'default')===o.id).length})),
    usage:{month:m,rows:rep.rows.filter(r=>owner||r.org===(ctx.user.orgId||'default'))},issuer:owner?commercial.issuerInfo():null,issuers:owner?commercial.issuers():[],seatsUsed:identity.list().filter(u=>!u.disabled).length});return true}
  if(pathname==='/api/admin/usage.csv'&&!post){const m=String(url.searchParams.get('month')||new Date().toISOString().slice(0,7));if(!/^\d{4}-\d{2}$/.test(m))throw hold('Month must be YYYY-MM.',400);
   if(ctx.user.role!=='owner')throw hold('Only an owner can export cost allocation for all organisations.',403);
   res.writeHead(200,{'Content-Type':'text/csv; charset=utf-8','Content-Disposition':'attachment; filename="TCL-usage-'+m+'.csv"','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(commercial.csv(m));return true}
  if(pathname==='/api/admin/orgs'&&post){const b=await bodyJson(req,2000);reply(res,201,{org:commercial.createOrg(b,actor)});return true}
  let m=pathname.match(/^\/api\/admin\/orgs\/([a-z0-9-]{3,32})$/);
  if(m&&post){const b=await bodyJson(req,2000);reply(res,200,{org:commercial.updateOrg(m[1],b,actor)});return true}
  if(pathname==='/api/admin/licence'&&post){const b=await bodyJson(req,20_000);reply(res,200,{licence:commercial.installLicence(b.licence,actor)});return true}
  if(pathname==='/api/admin/licence/issuer'&&post){const b=await bodyJson(req,2000);reply(res,200,{issuer:commercial.initIssuer({...actor,name:b.name})});return true}
  if(pathname==='/api/admin/licence/trust'&&post){const b=await bodyJson(req,4000);reply(res,200,commercial.trustIssuer(String(b.publicKey||''),{...actor,label:b.label}));return true}
  if(pathname==='/api/admin/licence/issue'&&post){const b=await bodyJson(req,4000);reply(res,200,{licence:commercial.issueLicence(b,actor)});return true}
  // ---------- support
  if(pathname==='/api/admin/support'){if(!post){reply(res,200,{records:commercial.support()});return true}
   const b=await bodyJson(req,8000);reply(res,201,{record:commercial.addSupport({...b,diagnosticsRef:b.diagnosticsRef||diagnosticsRef()},{actor:ctx.user.username})});return true}
  m=pathname.match(/^\/api\/admin\/support\/(SR-\d{4})$/);
  if(m&&post){const b=await bodyJson(req,4000);reply(res,200,{record:commercial.updateSupport(m[1],b,{actor:ctx.user.username})});return true}
  // ---------- extensions
  if(pathname==='/api/admin/extensions'&&!post){reply(res,200,{webhooks:extensions.webhooks(),deliveries:extensions.deliveries(),events:WEBHOOK_EVENTS,packs:extensions.packs()});return true}
  if(pathname==='/api/admin/webhooks'&&post){const b=await bodyJson(req,4000);reply(res,201,{webhook:extensions.addWebhook({...b,orgId:ctx.user.role==='owner'?(b.orgId||null):(ctx.user.orgId||'default')},actor)});return true}
  m=pathname.match(/^\/api\/admin\/webhooks\/(wh-[a-f0-9]{10})\/(test|remove|toggle)$/);
  if(m&&post){const b=await bodyJson(req,500);
   if(m[2]==='test'){reply(res,200,await extensions.test(m[1],actor));return true}
   if(m[2]==='remove'){reply(res,200,extensions.removeWebhook(m[1],actor));return true}
   reply(res,200,{webhook:extensions.setWebhook(m[1],{enabled:!!b.enabled},actor)});return true}
  if(pathname==='/api/admin/rule-packs'&&post){const b=await bodyJson(req,200_000);reply(res,201,{pack:extensions.installPack(b.pack,actor)});return true}
  m=pathname.match(/^\/api\/admin\/rule-packs\/([A-Za-z0-9 ._%-]{3,80})\/(toggle|remove)$/);
  if(m&&post){const name=decodeURIComponent(m[1]);const b=await bodyJson(req,500);
   reply(res,200,m[2]==='remove'?extensions.removePack(name,actor):extensions.setPack(name,{enabled:!!b.enabled},actor));return true}
  // ---------- monitoring & updates
  if(pathname==='/api/admin/monitoring'&&!post){reply(res,200,{monitoring:await monitoring.snapshot()});return true}
  if(pathname==='/api/admin/updates/verify'&&post){const b=await bodyJson(req,400_000);
   const pinned=fs.existsSync(path.join(base,'TCL-RELEASE-SIGNING.pub'))?fs.readFileSync(path.join(base,'TCL-RELEASE-SIGNING.pub'),'utf8'):null;
   reply(res,200,{update:verifyUpdate({manifestText:String(b.manifest||''),signatureB64:String(b.signature||''),pinnedPem:pinned,runningVersion:version,channel:'stable'})});return true}
  return false;
 };
}
