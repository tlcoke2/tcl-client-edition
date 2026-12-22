/** TCL v0.402.0 — Phases 391–394: Team & Client Workspaces.
 *
 * A consolidated per-client console built on the platform's existing tenancy primitive — organisations.
 * Each organisation IS a client workspace: users and projects already carry an orgId, and access control
 * (visibleProjects) already isolates a client's team to that client's projects. This layer does not add a
 * second tenancy model; it brings one client's team, projects and health together in one view so the
 * owner (or an administrator) can see, per client: who is on the team, what has been built, and how it is
 * doing.
 *
 * Pure and fully tested. It composes already-computed, access-scoped inputs (organisations, users,
 * projects, the platform-health view) into rollups; it reads only and changes nothing. Creating a
 * workspace and moving a member into one continue to go through the existing owner-only endpoints
 * (organisations, users) — this module never widens who can do those.
 */
const clip=(s,n)=>String(s??'').slice(0,n);
const orgOf=x=>(x&&x.orgId)||'default';

/** Worst (most severe) letter grade among a set, or null. A<B<…<F, so the max char is the worst. */
export function worstGrade(grades){
 const g=grades.filter(Boolean);
 return g.length?g.reduce((m,x)=>x>m?x:m):null;
}

/** One client workspace rollup from an organisation + the platform's users, projects and health. */
export function buildWorkspace(org,{users=[],projects=[],healthById=new Map()}={}){
 const id=org&&org.id?org.id:'default';
 const members=users.filter(u=>orgOf(u)===id).map(u=>({
  id:u.id,username:u.username,displayName:u.displayName,role:u.role,roleLabel:u.roleLabel||u.role,
  disabled:!!u.disabled,mfaEnabled:!!u.mfaEnabled,
 })).sort((a,b)=>String(a.username).localeCompare(String(b.username)));
 const projects2=projects.filter(p=>orgOf(p)===id).map(p=>{
  const h=healthById.get(p.id)||null;
  return {id:p.id,title:clip(p.title,80),profile:p.profile||null,createdAt:p.createdAt||null,
   live:!!p.live,url:(p.live&&p.live.url)||(h&&h.url)||null,
   grade:h?h.grade:null,band:h&&h.health?h.health.band:null,
   revisions:p.revisions??null};
 }).sort((a,b)=>String(a.title).localeCompare(String(b.title)));
 const bands=projects2.map(p=>p.band);
 const summary={
  appsLive:projects2.filter(p=>p.live).length,
  healthy:bands.filter(b=>b==='healthy').length,
  down:bands.filter(b=>b==='down').length,
  needsAttention:bands.filter(b=>b==='needs-you'||b==='flaky').length,
  worstGrade:worstGrade(projects2.map(p=>p.grade)),
 };
 const roleCounts={};for(const m of members)roleCounts[m.role]=(roleCounts[m.role]||0)+1;
 return {id,name:clip(org&&org.name||id,80),createdAt:(org&&org.createdAt)||null,limits:(org&&org.limits)||{},
  isDefault:id==='default',
  memberCount:members.length,members,roleCounts,
  projectCount:projects2.length,projects:projects2,summary};
}

/** All client workspaces, most-populated first (the "Unassigned / Default" workspace always last). */
export function buildWorkspaces({orgs=[],users=[],projects=[],health=null,now=Date.now()}={}){
 const healthById=new Map(((health&&health.apps)||[]).map(a=>[a.id,a]));
 const list=(orgs||[]).map(o=>buildWorkspace(o,{users,projects,healthById}));
 list.sort((a,b)=>(a.isDefault?1:0)-(b.isDefault?1:0)||b.projectCount-a.projectCount||b.memberCount-a.memberCount||String(a.name).localeCompare(String(b.name)));
 const totals={
  workspaces:list.length,
  clients:list.filter(w=>!w.isDefault).length,
  members:users.length,
  projects:projects.length,
  liveApps:list.reduce((n,w)=>n+w.summary.appsLive,0),
 };
 return {generatedAt:new Date(now).toISOString(),totals,workspaces:list};
}

/** Validate an organisation id the way the platform does elsewhere (lowercase slug). Pure helper so the
 *  UI can check before calling the existing owner-only create-organisation endpoint. */
export function validWorkspaceId(id){return /^[a-z][a-z0-9-]{2,31}$/.test(String(id||''));}
