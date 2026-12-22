/** TCL v0.234.0 — Phase 231: Repair Center HTTP routes (/api/admin/repair/*).
 * Permissions and step-up are enforced before these run (phase200 rules).
 */
import {instructions,repairScript,ISSUES} from './phase223-issues.mjs';
import {buildSupportBundle,askClaude} from './phase226-support.mjs';
const hold=(m,c=409)=>Object.assign(new Error(m),{statusCode:c});
async function readRaw(req,max){const chunks=[];let n=0;for await(const c of req){n+=c.length;if(n>max)throw hold('Upload is larger than '+Math.round(max/1048576)+' MB.',413);chunks.push(c)}return Buffer.concat(chunks)}
const MODEL_RE=/^[A-Za-z0-9_.:/-]{1,80}$/;

export function createRepairRoutes({repair,fixpacks,version,bundleInputs,gateway,preferredCloud,portRef=()=>null,cleanup=null,coalesce=null}){
 const bundle=async()=>{const scan=await repair.scan({deep:false});return buildSupportBundle({version,scan,...(await bundleInputs()),history:repair.history(30)})};
 return async function(req,res,pathname,ctx,{reply,bodyJson,url}){
  if(!pathname.startsWith('/api/admin/repair'))return false;
  const post=req.method==='POST';const actor=ctx.user.username;
  if(pathname==='/api/admin/repair/scan'&&!post){reply(res,200,{scan:await repair.scan(),policy:repair.policy(),background:repair.background(),fixpacks:fixpacks.list()});return true}
  if(pathname==='/api/admin/repair/fix'&&post){const b=await bodyJson(req,2000);
   if(b.model!=null&&!MODEL_RE.test(String(b.model)))throw hold('Invalid model name.',400);
   reply(res,200,{result:await repair.fix(String(b.key||''),{project:b.project?String(b.project):null,model:b.model||null,engine:b.engine||null,actor})});return true}
  let m=pathname.match(/^\/api\/admin\/repair\/(instructions|script)\/(TCL-E\d{3})$/);
  if(m&&!post){if(!ISSUES[m[2]])throw hold('Unknown issue code.',404);const model=url.searchParams.get('model');const c={version,model:model&&MODEL_RE.test(model)?model:null};
   if(m[1]==='instructions'){reply(res,200,{instructions:instructions(m[2],c)});return true}
   res.writeHead(200,{'Content-Type':'text/plain; charset=utf-8','Content-Disposition':'attachment; filename="Repair-'+m[2]+'.ps1"','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(repairScript(m[2],c));return true}
  if(pathname==='/api/admin/repair/bundle'&&!post){const md=await bundle();
   res.writeHead(200,{'Content-Type':'text/markdown; charset=utf-8','Content-Disposition':'attachment; filename="TCL-support-bundle-'+new Date().toISOString().slice(0,10)+'.md"','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(md);return true}
  if(pathname==='/api/admin/repair/ask-claude'&&post){const b=await bodyJson(req,1000);
   if(b.confirm!==true)throw hold('Confirm that the redacted support bundle may be sent to Anthropic.',400);
   const md=await bundle();reply(res,200,{plan:await askClaude({gateway,bundle:md,engine:preferredCloud()}),bytes:Buffer.byteLength(md)});return true}
  if(pathname==='/api/admin/repair/settings'){if(!post){reply(res,200,{policy:repair.policy()});return true}
   const b=await bodyJson(req,2000);reply(res,200,{policy:repair.setPolicy(b)});return true}
  if(pathname==='/api/admin/repair/history'&&!post){reply(res,200,{history:repair.history(100),background:repair.background()});return true}
  if(pathname==='/api/admin/repair/fixpacks'&&!post){reply(res,200,{fixpacks:fixpacks.list(),feedUrl:repair.policy().feedUrl});return true}
  if(pathname==='/api/admin/repair/fixpacks/upload'&&post){
   if(!/application\/(?:zip|octet-stream|x-zip-compressed)/i.test(req.headers['content-type']||''))throw hold('Upload the fix pack .zip file.',415);
   const buf=await readRaw(req,60*1024*1024);reply(res,201,{fixpack:fixpacks.stage(buf,{source:'upload by '+actor})});return true}
  if(pathname==='/api/admin/repair/fixpacks/check'&&post){reply(res,200,await fixpacks.check(repair.policy().feedUrl));return true}
  if(pathname==='/api/admin/repair/fixpacks/download'&&post){const b=await bodyJson(req,2000);
   const feed=await fixpacks.check(repair.policy().feedUrl);const item=feed.available.find(x=>x.release===String(b.release||''));if(!item)throw hold('That fix pack is not offered by the fix feed for this version.',404);
   reply(res,201,{fixpack:await fixpacks.download(item)});return true}
  m=pathname.match(/^\/api\/admin\/repair\/fixpacks\/(\d+\.\d+\.\d+)\/apply$/);
  if(m&&post){const b=await bodyJson(req,1000);if(b.confirmation!=='APPLY '+m[1])throw hold('Type APPLY '+m[1]+' to confirm.',400);
   reply(res,202,{result:fixpacks.apply(m[1],{port:portRef()})});return true}
  // v0.246: Cleanup Center (owner only; moves to the Workbench trash; Empty trash is permanent)
  if(cleanup&&pathname.startsWith('/api/admin/repair/cleanup')){
   if(post&&coalesce)coalesce.invalidate('cleanup-scan');
   if(pathname==='/api/admin/repair/cleanup'&&!post){const scan=coalesce?await coalesce.wrap('cleanup-scan',4000,()=>cleanup.scan()):await cleanup.scan();reply(res,200,{scan,trash:cleanup.trash()});return true}
   if(pathname==='/api/admin/repair/cleanup/quarantine'&&post){const b=await bodyJson(req,200_000);reply(res,200,{result:await cleanup.quarantine(b.ids,{confirmData:b.confirmData||null}),trash:cleanup.trash()});return true}
   // v0.294: speed, settings, automatic clean-up and Docker disk compaction
   if(pathname==='/api/admin/repair/cleanup/drive'&&!post){reply(res,200,cleanup.drive());return true}
   if(pathname==='/api/admin/repair/cleanup/settings'&&post){const b=await bodyJson(req,2000);reply(res,200,{settings:cleanup.setSettings(b)});return true}
   if(pathname==='/api/admin/repair/cleanup/free-memory'&&post){reply(res,200,await cleanup.freeMemory());return true}
   if(pathname==='/api/admin/repair/cleanup/auto-now'&&post){reply(res,200,{result:await cleanup.autoClean(),trash:cleanup.trash()});return true}
   if(pathname==='/api/admin/repair/cleanup/compact-script'&&!post){const c=cleanup.compact();
    res.writeHead(200,{'Content-Type':'text/plain; charset=utf-8','Content-Disposition':'attachment; filename="'+c.filename+'"','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(c.script);return true}
   if(pathname==='/api/admin/repair/cleanup/compact-launcher'&&!post){const c=cleanup.compact();
    res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="'+c.launcherName+'"','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(c.launcher);return true}
   if(pathname==='/api/admin/repair/cleanup/restore'&&post){const b=await bodyJson(req,2000);reply(res,200,{result:cleanup.restore(b.batch),trash:cleanup.trash()});return true}
   if(pathname==='/api/admin/repair/cleanup/empty'&&post){const b=await bodyJson(req,2000);if(b.confirmation!=='EMPTY TRASH')throw hold('Type EMPTY TRASH to delete the trash permanently.',400);
    reply(res,200,{result:cleanup.empty({batch:b.batch||null}),trash:cleanup.trash()});return true}
  }
  return false;
 };
}
