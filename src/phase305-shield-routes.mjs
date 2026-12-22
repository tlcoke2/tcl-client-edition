/** TCL v0.306.0 — Phase 305: Shield HTTP routes (Administration → Shield).
 *  GET  /api/admin/shield                 status, alerts, incidents, blocks, lab, PC check, scenarios
 *  GET  /api/admin/shield/report          downloadable JSON threat report
 *  POST /api/admin/shield/lockdown/on     {reason}           (no step-up: emergencies must be quick)
 *  POST /api/admin/shield/lockdown/off    {confirmation}     (step-up; typed LOCKDOWN OFF)
 *  POST /api/admin/shield/settings        {mode, autoLockdown} (step-up)
 *  POST /api/admin/shield/unblock         {key}
 *  POST /api/admin/shield/drills          {only?}            runs Attack Lab drills
 *  POST /api/admin/shield/pc-check                           runs the PC security check
 */
import fs from 'node:fs';
import path from 'node:path';
import {checkPosture} from './phase299-posture.mjs';
import {playScenarios} from './phase302-scenarios.mjs';
import {writeFileAtomic} from './phase208-reliability.mjs';
export const LOCKDOWN_OFF_PHRASE='LOCKDOWN OFF';
const hold=(m,statusCode=409)=>Object.assign(new Error(m),{statusCode});

export function createShieldRoutes({privateDir,shield,lab,exec,facts=async()=>({}),audit=()=>{},host='127.0.0.1',version='',targets=null,rollout=null}){
 const postureFile=path.join(privateDir,'shield','pc-check-last.json');
 let posture=(()=>{try{return JSON.parse(fs.readFileSync(postureFile,'utf8'))}catch{return null}})();let checking=null;
 let scCache=null;const SC_TTL=5000;const now=()=>Date.now();
 async function runPosture(){if(checking)return checking;
  checking=checkPosture({exec,host}).then(r=>{posture=r;scCache=null;try{writeFileAtomic(postureFile,JSON.stringify(r,null,2))}catch{}try{audit('shield.pc_checked',{toFix:r.summary.toFix,grade:r.summary.grade})}catch{}return r}).finally(()=>{checking=null});return checking}
 async function scenarios(){if(scCache&&now()-scCache.at<SC_TTL)return scCache.v;const f=await facts().catch(()=>({}));const v=playScenarios({...f,posture,lab:lab.last(),shield:shield.status()});scCache={at:now(),v};return v}
 async function view(){const st=shield.status();const sc=await scenarios();
  return {...st,lab:{last:lab.last(),running:lab.running(),drills:lab.drills()},pcCheck:posture,scenarios:sc,
   readiness:(()=>{const k=sc.filter(s=>s.score!=null);return k.length?Math.round(k.reduce((n,s)=>n+s.score,0)/k.length):null})(),
   targets:targets?targets.list():[],rollout:rollout?rollout.state():null}}
 return async function shieldRoutes(req,res,pathname,ctx,{reply,bodyJson}){
  if(!pathname.startsWith('/api/admin/shield'))return false;
  const post=req.method==='POST';const by=ctx?.user?.username||'owner';
  if(post)scCache=null;
  try{
   if(pathname==='/api/admin/shield'&&!post){reply(res,200,await view());return true}
   if(pathname==='/api/admin/shield/targets'&&!post&&targets){reply(res,200,{targets:targets.list(),phrase:targets.AUTHORIZATION_PHRASE});return true}
   if(pathname==='/api/admin/shield/rollout'&&!post&&rollout){reply(res,200,rollout.state());return true}
   if(pathname==='/api/admin/shield/rollout/export'&&!post&&rollout){const r=rollout.exportRecord(null);res.writeHead(200,{'Content-Type':'application/json; charset=utf-8','Content-Disposition':'attachment; filename="TCL-Shield-Rollout-Authorization.json"','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(r,null,2));return true}
   if(pathname==='/api/admin/shield/report'&&!post){const v=await view();const body=JSON.stringify({kind:'TCL_SHIELD_THREAT_REPORT',version,generatedAt:new Date().toISOString(),generatedBy:by,...v,rules:undefined},null,2);
    res.writeHead(200,{'Content-Type':'application/json; charset=utf-8','Content-Disposition':'attachment; filename="TCL-Shield-Report-'+new Date().toISOString().slice(0,10)+'.json"','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(body);return true}
   if(!post)return false;
   if(pathname==='/api/admin/shield/lockdown/on'){const b=await bodyJson(req,2000);const r=shield.setLockdown(true,{reason:String(b.reason||'Turned on by '+by).slice(0,160),by});audit('shield.lockdown_on',{signedOut:r.signedOut,by});reply(res,200,{lockdown:r});return true}
   if(pathname==='/api/admin/shield/lockdown/off'){const b=await bodyJson(req,2000);if(String(b.confirmation||'').trim().toUpperCase()!==LOCKDOWN_OFF_PHRASE)throw hold('Type '+LOCKDOWN_OFF_PHRASE+' to end the lockdown.',400);
    if(ctx.user.role!=='owner')throw hold('Only the owner can end a lockdown.',403);const r=shield.setLockdown(false,{by});audit('shield.lockdown_off',{});reply(res,200,{lockdown:r});return true}
   if(pathname==='/api/admin/shield/settings'){const b=await bodyJson(req,2000);const r=shield.setSettings({mode:b.mode,autoLockdown:b.autoLockdown});audit('shield.settings_changed',r);reply(res,200,{settings:r});return true}
   if(pathname==='/api/admin/shield/unblock'){const b=await bodyJson(req,1000);const r=shield.unblock(String(b.key||'').slice(0,20));audit('shield.unblocked',{key:String(b.key||'').slice(0,20)});reply(res,200,r);return true}
   if(pathname==='/api/admin/shield/drills'){const b=await bodyJson(req,2000);const only=Array.isArray(b.only)?b.only.map(String).slice(0,20):null;
    const r=await lab.run({only,by,user:ctx.setup?{...ctx.user,setup:true}:ctx.user});reply(res,200,r);return true}
   if(pathname==='/api/admin/shield/pc-check'){reply(res,200,await runPosture());return true}
   // ---- Authorized Target Registry (owner-verified external targets; read-only assessment) ----
   if(targets){
    const m=pathname.match(/^\/api\/admin\/shield\/targets(?:\/(tgt-[a-f0-9]{12})\/(verify|assess|paths|remove))?$/);
    if(m){
     if(!m[1]){if(post){const b=await bodyJson(req,4000);reply(res,201,targets.add({url:b.url,label:b.label,scope:b.scope,method:b.method,authorization:b.authorization,by}));return true}reply(res,200,{targets:targets.list(),phrase:targets.AUTHORIZATION_PHRASE});return true}
     if(!post)return false;const id=m[1];const b=await bodyJson(req,4000);
     if(m[2]==='verify'){reply(res,200,await targets.verify(id,{by}));return true}
     if(m[2]==='assess'){reply(res,200,await targets.assess(id,{by}));return true}
     if(m[2]==='paths'){reply(res,200,targets.setPaths(id,b.paths));return true}
     if(m[2]==='remove'){reply(res,200,targets.remove(id));return true}
    }
   }
   // ---- Organisation rollout evaluation gate ----
   if(rollout){
    if(pathname==='/api/admin/shield/rollout'){if(post){const b=await bodyJson(req,8000);reply(res,200,rollout.evaluate({answers:b.answers,by}));return true}reply(res,200,rollout.state());return true}
    if(pathname==='/api/admin/shield/rollout/export'&&!post){const r=rollout.exportRecord(null);
     res.writeHead(200,{'Content-Type':'application/json; charset=utf-8','Content-Disposition':'attachment; filename="TCL-Shield-Rollout-Authorization.json"','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(r,null,2));return true}
   }
   return false;
  }catch(e){if(e.statusCode){reply(res,e.statusCode,{error:String(e.message).slice(0,300)});return true}throw e}
 };
}
