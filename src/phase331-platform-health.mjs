/** TCL v0.342.0 — Phases 331–334: Platform Health.
 *
 * One owner view that answers "are the apps I shipped for my clients healthy, secure and up to
 * date?" It consolidates, per deployed app and for the platform overall, three things the Workbench
 * already produces but never showed together:
 *   - HEALTH: up/down, uptime, incidents and automatic restarts (from the app monitor).
 *   - SECURITY: open security findings and when the app was last scanned (from the live revision).
 *   - DEPENDENCIES: known-vulnerability counts by severity, from the pinned dependency audit.
 * It tracks vulnerability counts over time so a NEWLY disclosed/elevated problem stands out, grades
 * each app and the platform, and lists exactly what needs attention with the safe next step. It
 * never changes an app by itself — remediation goes through Build & Ship's existing rebuild gate
 * (install → audit → security scan → tests → publish only if all pass, with rollback).
 *
 * Everything here is pure over injected inputs, so it is fully tested without a live pipeline.
 */
import {classifyAdvisories,summarizeAdvisories} from './phase355-depsec.mjs';
const RANK={critical:4,high:3,medium:2,moderate:2,low:1,info:0,none:0};
const GRADE_OF=sev=>sev==='critical'?'F':sev==='high'?'D':sev==='medium'||sev==='moderate'?'C':sev==='low'?'B':'A';
const clip=(s,n)=>String(s??'').slice(0,n);

/** Health band for one app from its monitor sample. */
export function healthBand(app){
 const s=String(app?.state||'UNKNOWN').toUpperCase();
 if(s==='DOWN')return {band:'down',severity:'critical'};
 if(s==='MANUAL')return {band:'needs-you',severity:'high'};
 if(s==='UNKNOWN')return {band:'unknown',severity:'low'};
 const up=app.uptimePct;
 if(up!=null&&up<95)return {band:'flaky',severity:'medium'};
 return {band:'healthy',severity:'none'};
}

/** Worst dependency severity present, and whether anything is actionable (high/critical). */
export function vulnSummary(counts){
 const c={critical:0,high:0,moderate:0,low:0,...(counts||{})};
 c.moderate=c.moderate||c.medium||0;
 const worst=c.critical?'critical':c.high?'high':c.moderate?'medium':c.low?'low':'none';
 const total=(c.critical||0)+(c.high||0)+(c.moderate||0)+(c.low||0);
 return {counts:{critical:c.critical||0,high:c.high||0,moderate:c.moderate||0,low:c.low||0},worst,total,actionable:(c.critical||0)+(c.high||0)};
}

/**
 * assessApp(app, posture, prev, now) → one consolidated row.
 *  app:     {id,title,url,state,uptimePct,incidents24h,restarts24h,lastCheckAt,revision}
 *  posture: {securityOpenFindings,securityScannedAt,auditStatus,vuln:{critical,high,moderate,low},packages,lastRevision}
 *  prev:    previously stored {critical,high,moderate,low} for this app (or null)
 */
export function assessApp(app,posture={},prev=null,now=Date.now()){
 const health=healthBand(app);
 const vuln=vulnSummary(posture.vuln);
 const advisories=classifyAdvisories(posture.advisories||[]);const advSummary=summarizeAdvisories(posture.advisories||[]);
 const openFindings=Number(posture.securityOpenFindings||0);
 const neverScanned=!posture.securityScannedAt&&!posture.auditStatus;
 const staleMs=posture.securityScannedAt?now-Date.parse(posture.securityScannedAt):null;
 const stale=staleMs!=null&&staleMs>30*86400_000;
 // New or worsened vulnerabilities since last check.
 const newVuln={};let hasNew=false;
 if(prev){for(const k of ['critical','high','moderate','low']){const d=(vuln.counts[k]||0)-(prev[k]||0);if(d>0){newVuln[k]=d;hasNew=true}}}
 // Severity of each dimension → overall app grade is the worst.
 const secSeverity=openFindings>0?'high':'none';
 const sevRank=Math.max(RANK[health.severity],RANK[vuln.worst==='none'?'none':vuln.worst],RANK[secSeverity],neverScanned?RANK.low:0,stale?RANK.low:0);
 const worstSev=Object.keys(RANK).find(k=>RANK[k]===sevRank&&['critical','high','medium','low','none'].includes(k))||'none';
 const grade=GRADE_OF(worstSev==='moderate'?'medium':worstSev);
 const attention=[];
 if(health.band==='down')attention.push({severity:'critical',area:'health',text:'"'+clip(app.title,40)+'" is DOWN.',fix:'The Workbench auto-restarts it; if it stays down, open Repair Center, or redeploy from Build & Ship.'});
 if(health.band==='needs-you')attention.push({severity:'high',area:'health',text:'"'+clip(app.title,40)+'" needs you (Docker stopped or container missing).',fix:'Start Docker Desktop, or redeploy the app from Build & Ship.'});
 if(health.band==='flaky')attention.push({severity:'medium',area:'health',text:'"'+clip(app.title,40)+'" has been up only '+app.uptimePct+'% recently.',fix:'Check Repair Center and the app logs for repeated restarts.'});
 if(vuln.counts.critical||vuln.counts.high){const named=advisories.filter(a=>['critical','high'].includes(a.severity)).slice(0,4).map(a=>a.name+(a.fix&&!a.fix.major?' → '+(a.fix.version||'fix'):a.fix&&a.fix.major?' (major update)':' (no fix yet)')).join(', ');
  attention.push({severity:vuln.counts.critical?'critical':'high',area:'dependencies',text:'"'+clip(app.title,40)+'" has '+(vuln.counts.critical?vuln.counts.critical+' critical':'')+(vuln.counts.critical&&vuln.counts.high?' and ':'')+(vuln.counts.high?vuln.counts.high+' high':'')+' vulnerable '+((vuln.counts.critical+vuln.counts.high)===1?'dependency':'dependencies')+(named?': '+named:'')+'.',
   fix:advSummary.fixableSafe?'Rebuild it in Build & Ship to pull in the safe fixes — the rebuild re-runs the security scan and tests and only publishes if they pass.':'Review these in Build & Ship; a fix may need a major version change or may not be published yet.'});}
 if(openFindings>0)attention.push({severity:'high',area:'security',text:'"'+clip(app.title,40)+'" has '+openFindings+' open security finding(s) from its last scan.',fix:'Open the app in Build & Ship to review and address the findings, then redeploy.'});
 if(neverScanned)attention.push({severity:'low',area:'security',text:'"'+clip(app.title,40)+'" has no recorded security scan.',fix:'Rebuild it so the security scan and dependency audit run.'});
 else if(stale)attention.push({severity:'low',area:'security',text:'"'+clip(app.title,40)+'" was last scanned over 30 days ago.',fix:'Rebuild it to re-scan against current advisories.'});
 return {id:app.id,title:app.title,url:app.url||null,revision:app.revision??posture.lastRevision??null,
  health:{...health,state:app.state||'UNKNOWN',uptimePct:app.uptimePct??null,incidents24h:app.incidents24h||0,restarts24h:app.restarts24h||0,lastCheckAt:app.lastCheckAt||null},
  security:{openFindings,scannedAt:posture.securityScannedAt||null,stale,neverScanned},
  dependencies:{...vuln,auditStatus:posture.auditStatus||null,packages:posture.packages??null,newVuln,hasNew,advisories,advisorySummary:{fixableSafe:advSummary.fixableSafe,needsMajor:advSummary.needsMajor,noFix:advSummary.noFix}},
  grade,worstSeverity:worstSev==='moderate'?'medium':worstSev,attention};
}

/** assessPlatform: all live apps + optional previous snapshot → rows, overall grade, attention feed. */
export function assessPlatform({apps=[],posture={},prev={},now=Date.now(),monitorEnabled=true,dockerUp=true}={}){
 const rows=apps.map(a=>assessApp(a,posture[a.id]||{},prev[a.id]||null,now));
 const worst=rows.reduce((m,r)=>Math.max(m,RANK[r.worstSeverity]),0);
 const worstSev=['none','low','medium','high','critical'][worst]||'none';
 const grade=GRADE_OF(worstSev);
 const attention=rows.flatMap(r=>r.attention.map(a=>({...a,app:r.title,id:r.id}))).sort((a,b)=>RANK[b.severity]-RANK[a.severity]);
 const newVulnApps=rows.filter(r=>r.dependencies.hasNew);
 const snapshot=Object.fromEntries(rows.map(r=>[r.id,r.dependencies.counts]));
 return {generatedAt:new Date(now).toISOString(),grade,worstSeverity:worstSev,monitorEnabled,dockerUp,
  apps:rows.sort((a,b)=>RANK[b.worstSeverity]-RANK[a.worstSeverity]||String(a.title).localeCompare(b.title)),
  totals:{apps:rows.length,healthy:rows.filter(r=>r.health.band==='healthy').length,down:rows.filter(r=>r.health.band==='down').length,
   needAttention:rows.filter(r=>r.attention.length).length,vulnerable:rows.filter(r=>r.dependencies.actionable>0).length,
   criticalVulns:rows.reduce((n,r)=>n+r.dependencies.counts.critical,0),highVulns:rows.reduce((n,r)=>n+r.dependencies.counts.high,0)},
  attention,newVulnApps:newVulnApps.map(r=>({id:r.id,title:r.title,newVuln:r.dependencies.newVuln})),snapshot};
}
