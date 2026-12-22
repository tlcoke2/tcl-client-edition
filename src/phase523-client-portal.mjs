/** TCL v0.534.0 — Phases 523–534: client portal (read-only).
 *
 * The client module: a clean, bounded view for an external client, strictly scoped to their OWN
 * workspace (orgId). It carries only safe, client-appropriate fields — app title, status, grade and
 * last-updated — and nothing about the engine, build internals, other clients, the security centre,
 * keys or secrets. Pure: the caller supplies the signed-in user and the raw lists; this filters and
 * shapes. The orgId is taken from the authenticated user by the server, never from a request parameter.
 */
const safeStatus=s=>{const v=String(s||'unknown').toLowerCase();return ['live','running','stopped','building','failed','draft','unknown'].includes(v)?v:'unknown';};

/** Build the client's own-workspace view. `user.orgId` is authoritative; nothing outside it is included. */
export function buildClientPortal({user,orgs=[],projects=[],health=null}={}){
 const orgId=(user&&user.orgId)||'default';
 const org=orgs.find(o=>o.id===orgId)||{id:orgId,name:orgId};
 const healthApps=(health&&health.apps)||[];
 const apps=projects
  .filter(p=>((p.orgId||'default')===orgId))
  .map(p=>{
   const h=healthApps.find(a=>a.id===p.id)||{};
   return {title:String(p.name||p.title||p.id),status:safeStatus(p.status||h.status),grade:h.grade||null,updatedAt:p.updatedAt||p.lastBuildAt||null};
  })
  .sort((a,b)=>a.title.localeCompare(b.title));
 return {
  org:{id:org.id,name:org.name},
  displayName:(user&&(user.displayName||user.username))||null,
  apps,appCount:apps.length,
  reportAvailable:apps.length>0,
  generatedAt:new Date().toISOString(),
 };
}
