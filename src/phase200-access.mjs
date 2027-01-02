/** TCL v0.210.0 — Phases 202–204: role-based access control, project permissions,
 * administrative approval policies, step-up authentication and session protection.
 *
 * Every API request is classified by `routeRule(method, path)` into a permission,
 * an optional project scope and whether a fresh MFA step-up is required. Requests
 * are denied unless the signed-in role holds the permission (default deny for any
 * write that is not classified). Sessions are server-side, rotate on sign-in, expire
 * after an idle period and an absolute lifetime, and can be revoked.
 */
import {randomBytes,createHash} from 'node:crypto';
import {AsyncLocalStorage} from 'node:async_hooks';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});

export const PERMISSIONS=Object.freeze({
 'portal.view':['client','owner','admin'],
 'portal.request':['client','owner','admin'],
 'portal.team':['client','owner','admin'],
 'workbench.read':['owner','admin','approver','engineer','viewer'],
 'workbench.operate':['owner','admin','engineer'],
 'project.read':['owner','admin','approver','engineer','viewer'],
 'project.create':['owner','admin','engineer'],
 'project.write':['owner','admin','engineer'],
 'project.delete':['owner','admin'],
 'release.operate':['owner','admin','engineer'],
 'release.manage':['owner','admin'],
 'release.approve':['owner','admin','approver'],
 'security.triage':['owner','admin','engineer'],
 'security.accept_risk':['owner','admin','approver'],
 'security.respond':['owner','admin'],
 'data.restore':['owner','admin'],
 'secrets.reveal':['owner','admin'],
 'admin.settings':['owner','admin'],
 'admin.users':['owner','admin'],
 'admin.view':['owner','admin'],
 'admin.backup':['owner','admin'],
 'admin.restore':['owner'],
 'admin.keys':['owner'],
 'admin.policies':['owner'],
 'admin.commercial':['owner'],
 'admin.support':['owner','admin'],
 'admin.extensions':['owner','admin'],
 'admin.repair':['owner','admin'],
 'admin.cleanup':['owner'],
 'security.shield':['owner','admin'],
 'app.backups':['owner'],
 'assistant.ask':['owner','admin'],
 'self':['owner','admin','approver','engineer','viewer','client'] // v0.630: clients manage their own account (change password, sign out)
});
export const can=(role,perm)=>!!PERMISSIONS[perm]?.includes(role);
export const permissionsFor=role=>Object.keys(PERMISSIONS).filter(p=>can(role,p));

const P='\\/api\\/ship\\/projects\\/([a-f0-9]{24})';
/** Ordered rules: first match wins. stepUp = needs MFA within the step-up window. */
const RULES=[
 // self-service and session endpoints (any signed-in user, including restricted sessions where noted)
 [/^\/api\/me(?:\/.*)?$/,'*','self',{restrictedOk:true}],
 [/^\/api\/auth\/(?:logout|step-up)$/,'POST','self',{restrictedOk:true}],
 [/^\/api\/system$/,'GET','self',{restrictedOk:true}],
 // v0.534: client portal (read-only); the handler scopes every response to the caller's own orgId.
 [/^\/api\/portal(?:\/.*)?$/,'GET','portal.view'],
 [/^\/api\/portal\/team\/(?:invite|remove)$/,'POST','portal.team'], // team management needs the distinct portal.team perm — must precede the broad rule
 // v0.762: every other client portal POST (requests, actions, scan/site|code|exposure, ownership/*, billing/upgrade, alerts/read, and future ones)
 // is allowed at the route-guard with portal.request; each handler still checks its own permission and scopes to the caller's orgId.
 [/^\/api\/portal\/.*$/,'POST','portal.request'],
 [/^\/api\/admin\/client-requests\/status$/,'POST','admin.view'],
 // administration
 [/^\/api\/admin\/users(?:\/[a-f0-9]{16})?$/,'GET','admin.users'],
 [/^\/api\/admin\/users(?:\/[a-f0-9]{16}(?:\/(?:reset-password|reset-mfa|delete|revoke-sessions))?)?$/,'POST','admin.users',{stepUp:true}],
 [/^\/api\/admin\/policies$/,'GET','admin.view'],[/^\/api\/admin\/policies$/,'POST','admin.policies',{stepUp:true}],
 [/^\/api\/admin\/projects\/[a-f0-9]{24}\/access$/,'GET','admin.users'],[/^\/api\/admin\/projects\/[a-f0-9]{24}\/access$/,'POST','admin.users',{stepUp:true}],
 [/^\/api\/admin\/backups\/[a-z0-9-]{8,80}\/restore$/,'POST','admin.restore',{stepUp:true}],
 [/^\/api\/admin\/(?:backups(?:\/[a-z0-9-]{8,80}\/(?:verify|drill))?|recovery-kit)$/,'POST','admin.backup',{stepUp:true}],
 [/^\/api\/admin\/keys\/rotate$/,'POST','admin.keys',{stepUp:true}],
 [/^\/api\/admin\/(?:orgs(?:\/[a-z0-9-]{3,32})?|licence(?:\/(?:issuer|trust|issue))?)$/,'POST','admin.commercial',{stepUp:true}],
 [/^\/api\/admin\/support(?:\/SR-\d{4})?$/,'POST','admin.support'],
 [/^\/api\/admin\/(?:webhooks(?:\/wh-[a-f0-9]{10}\/(?:test|remove|toggle))?|rule-packs(?:\/[A-Za-z0-9 ._%-]{3,80}\/(?:toggle|remove))?)$/,'POST','admin.extensions',{stepUp:true}],
 [/^\/api\/admin\/updates\/verify$/,'POST','admin.view'],
 // v0.306: Shield — lockdown can be turned ON without step-up (emergencies); ending it and changing settings needs step-up.
 [/^\/api\/admin\/shield\/(?:settings|lockdown\/off)$/,'POST','security.shield',{stepUp:true}],
 [/^\/api\/admin\/shield\/(?:lockdown\/on|unblock|drills|pc-check)$/,'POST','security.shield'],
 [/^\/api\/admin\/shield\/targets(?:\/tgt-[a-f0-9]{12}\/(?:verify|assess|paths))?$/,'POST','security.shield'],
 [/^\/api\/admin\/shield\/targets\/tgt-[a-f0-9]{12}\/remove$/,'POST','security.shield',{stepUp:true}],
 [/^\/api\/admin\/shield\/rollout$/,'POST','security.shield',{stepUp:true}],
 // v0.354: client-app data backups (owner only; restore and export need step-up).
 [/^\/api\/admin\/app-backups$/,'GET','app.backups'],
 [/^\/api\/admin\/app-backups\/[a-f0-9]{24}\/(?:backup|list|settings)$/,'POST','app.backups'],
 [/^\/api\/admin\/app-backups\/[a-f0-9]{24}\/(?:restore|export)$/,'POST','app.backups',{stepUp:true}],
 // v0.390: local "Ask the platform" assistant (owner/admin; read-only, grounded).
 [/^\/api\/admin\/assistant\/ask$/,'POST','assistant.ask'],
 // v0.414: move a project between client workspaces (owner only).
 [/^\/api\/admin\/workspaces\/move$/,'POST','admin.commercial'],
 // v0.438: Bot-Resistance Center (owner/admin).
 [/^\/api\/admin\/security\/bot-scan$/,'POST','security.shield'],
 [/^\/api\/admin\/security\/bot-guard\.js$/,'GET','security.shield'],
 // v0.450: fix guide + standalone Bot-Guard app (owner/admin).
 [/^\/api\/admin\/security\/bot-fix-guide$/,'POST','security.shield'],
 [/^\/api\/admin\/security\/bot-guard-app\.mjs$/,'GET','security.shield'],
 // v0.462: continuous security monitoring (owner/admin).
 [/^\/api\/admin\/security\/monitor\/(?:run|settings|ack)$/,'POST','security.shield'],
 // v0.306: Cleanup Center actions are owner-only (previously fell through to workbench.operate).
 [/^\/api\/admin\/repair\/cleanup\/(?:settings|free-memory|auto-now)$/,'POST','admin.cleanup'],
 // v0.234: Repair Center
 [/^\/api\/admin\/repair\/(?:settings|ask-claude|fixpacks\/upload|fixpacks\/download|fixpacks\/\d+\.\d+\.\d+\/apply)$/,'POST','admin.repair',{stepUp:true}],
 [/^\/api\/admin\/repair\/cleanup\/(?:quarantine|empty)$/,'POST','admin.cleanup',{stepUp:true}],
 [/^\/api\/admin\/repair\/cleanup\/restore$/,'POST','admin.cleanup'],
 [/^\/api\/admin\/repair\/cleanup$/,'GET','admin.cleanup'],
 [/^\/api\/admin\/repair\/(?:fix|fixpacks\/check)$/,'POST','admin.repair'],
 [/^\/api\/admin\/repair\/(?:instructions|script)\/TCL-E\d{3}$/,'GET','admin.view'],
 [/^\/api\/admin\/[a-z0-9\/-]+$/,'GET','admin.view'],
 // security events / self-test of the Workbench itself
 [/^\/api\/security\/simulate$/,'POST','admin.view'],
 [/^\/api\/security\/events$/,'GET','admin.view'],
 // Build & Ship: release pipeline
 [new RegExp('^'+P+'\\/release\\/runs\\/[a-f0-9]{16}\\/(?:accept|approve)$'),'POST','release.approve',{project:1,stepUp:true}],
 [new RegExp('^'+P+'\\/release\\/rollback$'),'POST','release.approve',{project:1,stepUp:true}],
 [new RegExp('^'+P+'\\/release\\/admin$'),'POST','secrets.reveal',{project:1,stepUp:true}],
 [new RegExp('^'+P+'\\/release\\/(?:config|create-repo|protect|dns-apply|dns-revert)$'),'POST','release.manage',{project:1,stepUp:true}],
 [new RegExp('^'+P+'\\/release(?:\\/.*)?$'),'POST','release.operate',{project:1,projectRole:'engineer'}],
 // Build & Ship: Security Center
 [new RegExp('^'+P+'\\/security\\/backups\\/[\\w-]{6,80}\\/restore$'),'POST','data.restore',{project:1,stepUp:true}],
 [new RegExp('^'+P+'\\/security\\/respond$'),'POST','security.respond',{project:1,stepUp:true}],
 [new RegExp('^'+P+'\\/security\\/triage$'),'POST','security.triage',{project:1,projectRole:'engineer'}],
 [new RegExp('^'+P+'\\/security(?:\\/.*)?$'),'POST','project.write',{project:1,projectRole:'engineer'}],
 // Build & Ship: projects
 [new RegExp('^'+P+'\\/credentials$'),'POST','secrets.reveal',{project:1,stepUp:true}],
 // v0.258: My Apps — logs can contain customer data, so reading them needs write access to the project.
 [new RegExp('^'+P+'\\/app-logs$'),'GET','project.write',{project:1,projectRole:'engineer'}],
 [new RegExp('^'+P+'\\/app-(?:restart|check)$'),'POST','project.write',{project:1,projectRole:'engineer'}],
 [new RegExp('^'+P+'\\/delete$'),'POST','project.delete',{project:1,stepUp:true}],
 [new RegExp('^'+P+'(?:\\/.*)?$'),'POST','project.write',{project:1,projectRole:'engineer'}],
 [new RegExp('^'+P+'(?:\\/.*)?$'),'GET','project.read',{project:1,projectRole:'viewer'}],
 [/^\/api\/ship\/projects$/,'POST','project.create'],
 // v0.270: Simple Studio — describing an idea creates a project.
 [/^\/api\/ship\/simple\/(?:understand|start)$/,'POST','project.create'],
 [/^\/api\/ship\/settings$/,'POST','admin.settings',{stepUp:true}],
 [/^\/api\/ship\/apps\/policy$/,'POST','admin.settings'],
 [/^\/api\/ship\/local-ai\/(?:benchmark|cache-clear)$/,'POST','admin.settings'],
 [/^\/api\/ship\/browser-setup\/install$/,'POST','admin.settings'],
 [/^\/api\/ship\/ai-keys\/(?:anthropic|openai)(?:\/(?:test|remove))?$/,'POST','admin.settings',{stepUp:true}],
 [/^\/api\/ship\/.*$/,'GET','project.read'],
 [/^\/api\/ship\/.*$/,'POST','workbench.operate'],
 // everything else in the original Workbench
 [/^\/api\/.*$/,'GET','workbench.read'],
 [/^\/api\/.*$/,'POST','workbench.operate']
];
export function routeRule(method,pathname){
 for(const [re,m,perm,opt={}] of RULES){if(m!=='*'&&m!==method)continue;const x=pathname.match(re);if(!x)continue;
  return {perm,projectId:opt.project?x[opt.project]:null,projectRole:opt.projectRole||null,stepUp:!!opt.stepUp,restrictedOk:!!opt.restrictedOk}}
 return {perm:'admin.view',projectId:null,stepUp:false,restrictedOk:false};
}

export const actorStore=new AsyncLocalStorage();
export const currentActor=()=>actorStore.getStore()?.user||null;

/** Server-side sessions. Cookie value is a 256-bit random ID; only its hash is kept. */
export function createSessions({now=()=>Date.now(),policies=()=>({sessionIdleMinutes:30,sessionMaxHours:8,stepUpMinutes:10})}={}){
 const map=new Map();const h=id=>createHash('sha256').update('TCL-SID|'+id).digest('hex');
 function create(user,{mfa=false,restricted=null,setup=false,userAgent=''}={}){
  const id=randomBytes(32).toString('base64url');const t=now();
  map.set(h(id),{key:h(id),short:h(id).slice(0,10),userId:user.id,user,createdAt:t,lastSeen:t,mfaAt:mfa?t:0,restricted,setup,ua:String(userAgent).slice(0,120)});
  return id;
 }
 function get(id){
  if(!id)return null;const s=map.get(h(id));if(!s)return null;const p=policies();const t=now();
  if(t-s.lastSeen>p.sessionIdleMinutes*60_000||t-s.createdAt>p.sessionMaxHours*3600_000){map.delete(s.key);return null}
  s.lastSeen=t;return s;
 }
 const fresh=s=>!!s&&s.mfaAt>0&&now()-s.mfaAt<=policies().stepUpMinutes*60_000;
 function list(userId){return [...map.values()].filter(s=>!userId||s.userId===userId).map(s=>({id:s.short,userId:s.userId,username:s.user.username,createdAt:new Date(s.createdAt).toISOString(),lastSeen:new Date(s.lastSeen).toISOString(),mfa:s.mfaAt>0,restricted:s.restricted?true:false,agent:s.ua}))}
 function revoke({userId=null,short=null,exceptKey=null}={}){let n=0;for(const [k,s] of map)if((!userId||s.userId===userId)&&(!short||s.short===short)&&k!==exceptKey){map.delete(k);n++}return n}
 function refreshUser(user){for(const s of map.values())if(s.userId===user.id)s.user=user}
 return {create,get,fresh,list,revoke,refreshUser,count:()=>map.size,hash:h};
}

/** Decides whether the request may proceed. Returns null when allowed, or {status, error, stepUp?}. */
export function authorize({ctx,rule,projectRole,policies}){
 const u=ctx.user;
 if(ctx.restricted&&!rule.restrictedOk)return {status:403,error:ctx.restricted==='password'?'Change your temporary password to continue.':'Set up multi-factor authentication to continue (required for your role).',restricted:ctx.restricted};
 if(!can(u.role,rule.perm))return {status:403,error:'Your role ('+u.role+') does not allow this action ('+rule.perm+').'};
 if(rule.projectId){
  // v0.222: every project-scoped action checks organisation and membership, whatever the permission.
  const r=projectRole(u,rule.projectId);
  if(!r||(rule.projectRole==='engineer'&&r!=='engineer'))return {status:403,error:r?'You have read-only access to this project.':'You do not have access to this project.'};
 }
 if(rule.stepUp&&ctx.mfaEnabled&&!ctx.fresh)return {status:401,error:'Confirm with your authenticator code to continue.',stepUp:true,minutes:policies.stepUpMinutes};
 return null;
}
