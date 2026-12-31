/** TCL v0.606.0 — Phases 595–606 (R38): publish / sync.
 *
 * Local-first stays the source of truth. The owner's LOCAL platform publishes a per-client workspace
 * snapshot (apps, grades, open requests, team roster) to the hosted Client Edition. The hosted endpoint
 * stores it per-org and serves the portal FROM the snapshot — it never reaches back into the local
 * platform, so no inbound path to the owner's machine is ever opened. Publishing also PROVISIONS each
 * client login on the hosted endpoint (role=client, scoped to that client's OWN orgId, one-time password
 * returned to the owner to hand over). The ingest channel is authenticated by a shared Bearer token,
 * constant-time compared; the snapshot is re-validated and re-shaped on arrival (the wire is never trusted).
 *
 * Pure core + injected fs/fetch so the publish rules and the public-exposure boundary stay unit-tested.
 */
import fs from 'node:fs';
import crypto from 'node:crypto';

const ORG_RE=/^[a-z][a-z0-9-]{2,31}$/;
const USER_RE=/^[a-z][a-z0-9-]{2,31}$/;
const safeStatus=s=>{const v=String(s||'unknown').toLowerCase();return ['live','running','stopped','building','failed','draft','unknown'].includes(v)?v:'unknown';};
const str=(v,n)=>String(v==null?'':v).slice(0,n);

/** Build one client's snapshot from local platform data. Strictly scoped to a single orgId. Pure. */
export function buildSnapshot({orgId,org=null,projects=[],health=null,requests=[],members=[],scanEnabled=false}={}){
 if(!ORG_RE.test(String(orgId||'')))throw Object.assign(new Error('Invalid organisation.'),{statusCode:400});
 const healthApps=(health&&health.apps)||[];
 const apps=(projects||[]).filter(p=>((p.orgId||'default')===orgId)).map(p=>{
  const h=healthApps.find(a=>a.id===p.id)||{};
  return {id:str(p.id,64),title:str(p.name||p.title||p.id,120),status:safeStatus(p.status||h.status),grade:h.grade?str(h.grade,8):null,updatedAt:p.updatedAt||p.lastBuildAt||null};
 }).sort((a,b)=>a.title.localeCompare(b.title));
 return {
  v:1,
  orgId:String(orgId),
  org:{id:String(orgId),name:str((org&&org.name)||orgId,120)},
  apps,appCount:apps.length,
  requests:(requests||[]).slice(0,500).map(r=>({id:str(r.id,64),subject:str(r.subject,200),status:str(r.status||'open',40),createdAt:r.createdAt||null})),
  members:(members||[]).filter(m=>m&&m.username).slice(0,500).map(m=>({username:str(m.username,32).toLowerCase(),displayName:str(m.displayName||m.username,60)})),
  scanEnabled:!!scanEnabled,
  generatedAt:new Date().toISOString(),
 };
}

/** Validate + defensively re-shape an inbound snapshot (hosted side). Returns {ok,problems,snapshot}. */
export function validateSnapshot(body){
 const problems=[];const b=body&&typeof body==='object'?body:{};
 if(!ORG_RE.test(String(b.orgId||'')))problems.push('a valid orgId');
 if(!Array.isArray(b.apps))problems.push('an apps array');
 else if(b.apps.length>1000)problems.push('at most 1000 apps');
 if(b.members!==undefined&&!Array.isArray(b.members))problems.push('members as an array');
 if(problems.length)return {ok:false,problems};
 const snapshot={
  v:1,
  orgId:String(b.orgId),
  org:{id:String(b.orgId),name:str((b.org&&b.org.name)||b.orgId,120)},
  apps:(b.apps||[]).slice(0,1000).map(a=>({id:str(a.id,64),title:str(a.title,120),status:safeStatus(a.status),grade:a.grade?str(a.grade,8):null,updatedAt:a.updatedAt||null})),
  appCount:0,
  requests:(Array.isArray(b.requests)?b.requests:[]).slice(0,500).map(r=>({id:str(r.id,64),subject:str(r.subject,200),status:str(r.status||'open',40),createdAt:r.createdAt||null})),
  members:(Array.isArray(b.members)?b.members:[]).slice(0,500).map(m=>({username:str(m.username,32).toLowerCase(),displayName:str(m.displayName||m.username,60)})).filter(m=>USER_RE.test(m.username)),
  scanEnabled:!!b.scanEnabled,
  generatedAt:b.generatedAt||null,
  receivedAt:new Date().toISOString(),
 };
 snapshot.appCount=snapshot.apps.length;
 return {ok:true,snapshot};
}

/** Constant-time Bearer-token check for the ingest channel. */
export function ingestAuthOk(headers,token){
 if(!token)return false;
 const h=String((headers&&(headers.authorization||headers.Authorization))||'');
 const m=h.match(/^Bearer\s+(.+)$/i);if(!m)return false;
 const a=Buffer.from(m[1]),b=Buffer.from(String(token));
 return a.length===b.length&&crypto.timingSafeEqual(a,b);
}

/** Portal response built FROM a stored snapshot (hosted read path). Mirrors buildClientPortal's shape. */
export function portalFromSnapshot(snapshot,{user=null}={}){
 const s=snapshot||{};
 const apps=(s.apps||[]).map(a=>({title:a.title,status:a.status,grade:a.grade||null,updatedAt:a.updatedAt||null}));
 return {
  org:{id:(s.org&&s.org.id)||s.orgId||'default',name:(s.org&&s.org.name)||s.orgId||'default'},
  displayName:(user&&(user.displayName||user.username))||null,
  apps,appCount:apps.length,
  reportAvailable:apps.length>0,
  scanEnabled:!!s.scanEnabled,
  hosted:true,
  publishedAt:s.generatedAt||null,
  generatedAt:new Date().toISOString(),
 };
}

/** Minimal, self-contained HTML report rendered from a stored snapshot (hosted download path). */
export function renderSnapshotReportHtml(snapshot){
 const s=snapshot||{};
 const esc=t=>String(t==null?'':t).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
 const rows=(s.apps||[]).map(a=>`<tr><td>${esc(a.title)}</td><td>${esc(a.status)}</td><td>${esc(a.grade||'—')}</td><td>${esc(a.updatedAt||'—')}</td></tr>`).join('');
 return `<!doctype html><html lang="en"><meta charset="utf-8"><title>Workspace report — ${esc((s.org&&s.org.name)||s.orgId||'')}</title>`+
  `<style>body{font:14px system-ui,Segoe UI,Arial;margin:40px;color:#0f172a}h1{font-size:20px}table{border-collapse:collapse;margin-top:16px;width:100%}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e2e8f0}th{color:#475569;font-size:12px;text-transform:uppercase;letter-spacing:.04em}.muted{color:#64748b;font-size:12px}</style>`+
  `<h1>${esc((s.org&&s.org.name)||s.orgId||'Workspace')}</h1>`+
  `<p class="muted">${(s.apps||[]).length} app(s) · published ${esc(s.generatedAt||'')}</p>`+
  `<table><thead><tr><th>App</th><th>Status</th><th>Grade</th><th>Updated</th></tr></thead><tbody>${rows||'<tr><td colspan="4" class="muted">No apps published yet.</td></tr>'}</tbody></table></html>`;
}

/** Per-org snapshot store on disk (hosted side). fsImpl injectable for tests. */
export function createSnapshotStore(dir,{fsImpl=fs}={}){
 const FS=fsImpl;
 const file=orgId=>`${dir}/${String(orgId).replace(/[^a-z0-9-]/g,'')}.json`;
 return {
  dir,
  put(snapshot){FS.mkdirSync(dir,{recursive:true});FS.writeFileSync(file(snapshot.orgId),JSON.stringify(snapshot));return snapshot;},
  get(orgId){if(!ORG_RE.test(String(orgId||'')))return null;try{return JSON.parse(FS.readFileSync(file(orgId),'utf8'));}catch{return null;}},
  list(){try{return FS.readdirSync(dir).filter(f=>f.endsWith('.json')).map(f=>f.slice(0,-5));}catch{return [];}},
 };
}

/** Publish one snapshot (plus the owner's action decisions) to a hosted endpoint's /api/ingest, and
 *  return the hosted inbox of queued client actions. fetchImpl injectable. */
export async function publishSnapshot({endpoint,token,snapshot,actionDecisions=[],signupDecisions=[],billingDecisions=[],accountDecisions=[]},{fetchImpl=null}={}){
 const f=fetchImpl||globalThis.fetch;
 if(typeof f!=='function')throw new Error('No fetch implementation available.');
 const url=String(endpoint||'').replace(/\/+$/,'')+'/api/ingest';
 const payload={...snapshot,actionDecisions:Array.isArray(actionDecisions)?actionDecisions:[],signupDecisions:Array.isArray(signupDecisions)?signupDecisions:[],billingDecisions:Array.isArray(billingDecisions)?billingDecisions:[],accountDecisions:Array.isArray(accountDecisions)?accountDecisions:[]};
 const res=await f(url,{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+String(token||''),'x-tcl-action':'1'},body:JSON.stringify(payload)});
 let data=null;try{data=await res.json();}catch{}
 return {ok:!!res.ok,status:res.status||0,provisioned:(data&&data.provisioned)||[],inbox:(data&&data.inbox)||{actions:[]},error:res.ok?null:((data&&data.error)||('HTTP '+(res.status||0)))};
}
