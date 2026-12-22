/** TCL v0.462.0 — Phases 451–454: continuous security monitoring.
 *
 * Turns the platform's point-in-time security views into an always-on watch. On a schedule it takes a
 * compact snapshot of every app's security posture (grade, health band, vulnerable-dependency counts),
 * keeps a trimmed history so you can see the trend, and raises an alert the moment something regresses —
 * an app goes down, a grade drops, or a new critical/high vulnerability appears — so problems surface
 * before they are exploited rather than at the next manual check.
 *
 * Pure core (snapshotFrom / detectRegressions / rollHistory) is fully tested; the factory adds scheduling
 * and JSON persistence of non-secret posture data (grades and counts only) under the private directory.
 */
import fs from 'node:fs';import path from 'node:path';
const GRADE_RANK={A:0,B:1,C:2,D:3,F:4};
const clip=(s,n)=>String(s??'').slice(0,n);

/** Compact security snapshot from the platform-health view. Pure. */
export function snapshotFrom(healthView,{at=Date.now()}={}){
 const h=healthView||{};const rows=Array.isArray(h.apps)?h.apps:[];
 const apps=rows.map(a=>({id:a.id,title:clip(a.title,60),grade:a.grade||null,band:a.health?.band||null,
  critical:a.dependencies?.counts?.critical||0,high:a.dependencies?.counts?.high||0}));
 const t=h.totals||{};
 return {at:new Date(at).toISOString(),grade:h.grade||null,worstSeverity:h.worstSeverity||null,
  totals:{apps:t.apps??apps.length,down:t.down||0,criticalVulns:t.criticalVulns||0,highVulns:t.highVulns||0},apps};
}

/** Regressions between two snapshots → alert list (worst first). Pure. Nothing invented: only real drops. */
export function detectRegressions(prev,curr){
 if(!prev||!curr)return [];
 const alerts=[];const at=curr.at;
 if(prev.grade&&curr.grade&&GRADE_RANK[curr.grade]>GRADE_RANK[prev.grade])
  alerts.push({severity:'high',kind:'platform-grade',at,text:`Platform security grade dropped ${prev.grade} → ${curr.grade}.`});
 const pc=prev.totals?.criticalVulns||0,cc=curr.totals?.criticalVulns||0;
 if(cc>pc)alerts.push({severity:'critical',kind:'new-critical-vuln',at,text:`${cc-pc} new critical dependency vulnerabilit${cc-pc===1?'y':'ies'} across your apps (${pc} → ${cc}).`});
 const ph=prev.totals?.highVulns||0,ch=curr.totals?.highVulns||0;
 if(ch>ph)alerts.push({severity:'high',kind:'new-high-vuln',at,text:`${ch-ph} new high dependency vulnerabilit${ch-ph===1?'y':'ies'} (${ph} → ${ch}).`});
 const prevById=new Map((prev.apps||[]).map(a=>[a.id,a]));
 for(const a of curr.apps||[]){
  const p=prevById.get(a.id);if(!p)continue;
  if(a.band==='down'&&p.band&&p.band!=='down')alerts.push({severity:'critical',kind:'app-down',at,app:a.title,text:`"${a.title}" went DOWN.`});
  if(p.grade&&a.grade&&GRADE_RANK[a.grade]>GRADE_RANK[p.grade])alerts.push({severity:'high',kind:'app-grade',at,app:a.title,text:`"${a.title}" security grade dropped ${p.grade} → ${a.grade}.`});
  if((a.critical||0)>(p.critical||0))alerts.push({severity:'critical',kind:'app-critical-vuln',at,app:a.title,text:`"${a.title}" gained ${a.critical-p.critical} new critical vulnerabilit${a.critical-p.critical===1?'y':'ies'}.`});
 }
 const RANK={critical:3,high:2,medium:1,low:0};
 alerts.sort((x,y)=>RANK[y.severity]-RANK[x.severity]);
 return alerts;
}

/** Append a snapshot; keep the recent ones in full and roll older ones into one-per-day. Pure. */
export function rollHistory(history=[],snap,{keepRecent=48,now=Date.now()}={}){
 const h=[...(history||[]),snap];
 if(h.length<=keepRecent)return h;
 const recent=h.slice(-keepRecent);
 const older=h.slice(0,-keepRecent);
 const byDay=new Map();
 for(const s of older){const day=String(s.at).slice(0,10);byDay.set(day,s);} // last snapshot of each day
 return [...byDay.values(),...recent];
}

/** Factory: scheduling + persistence. health() returns the platform-health view. */
export function openSecurityMonitor({privateDir,health,audit=()=>{},now=()=>Date.now(),defaultIntervalMs=6*3600_000}={}){
 const file=path.join(privateDir,'security-monitor.json');
 let state={settings:{enabled:true,intervalMs:defaultIntervalMs},history:[],lastSnap:null,alerts:[],lastRun:null};
 try{if(fs.existsSync(file))state={...state,...JSON.parse(fs.readFileSync(file,'utf8'))}}catch{}
 let timer=null;
 const save=()=>{try{fs.mkdirSync(privateDir,{recursive:true});fs.writeFileSync(file,JSON.stringify(state))}catch{}};
 async function tick({by='schedule'}={}){
  if(typeof health!=='function')return {skipped:true};
  let view=null;try{view=await health()}catch{return {skipped:true}}
  const snap=snapshotFrom(view,{at:now()});
  const newAlerts=detectRegressions(state.lastSnap,snap);
  state.history=rollHistory(state.history,snap,{now:now()});
  if(newAlerts.length){state.alerts=[...newAlerts,...state.alerts].slice(0,100);try{audit('security.monitor_regression',{count:newAlerts.length,by})}catch{}}
  state.lastSnap=snap;state.lastRun=snap.at;save();
  return {snap,newAlerts};
 }
 function status(){
  return {settings:{...state.settings},lastRun:state.lastRun,
   points:(state.history||[]).map(s=>({at:s.at,grade:s.grade,criticalVulns:s.totals?.criticalVulns||0,highVulns:s.totals?.highVulns||0,down:s.totals?.down||0})),
   current:state.lastSnap,alerts:state.alerts||[]};
 }
 function setSettings(p={}){
  if(typeof p.enabled==='boolean')state.settings.enabled=p.enabled;
  if(Number.isFinite(p.intervalMs)&&p.intervalMs>=300_000)state.settings.intervalMs=Math.min(p.intervalMs,7*24*3600_000);
  save();if(state.settings.enabled)schedule();else stop();return {...state.settings};
 }
 function ackAlerts(){state.alerts=[];save();return {ok:true};}
 function schedule(){if(timer)clearInterval(timer);if(!state.settings.enabled)return null;timer=setInterval(()=>{tick().catch(()=>{})},state.settings.intervalMs);timer.unref?.();return timer;}
 function stop(){if(timer)clearInterval(timer);timer=null;}
 return {tick,status,setSettings,ackAlerts,schedule,stop,settings:()=>({...state.settings})};
}
