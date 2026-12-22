/** TCL v0.498.0 — Phases 487–490: consolidated security score.
 *
 * One grade for the whole platform, fused from the dimensions the security centre already measures:
 *  - Platform & app health (app uptime AND dependency vulnerabilities — from the platform-health view)
 *  - Bot resistance (from the most recent bot-resistance scan, if one has been run)
 *  - Continuous monitoring (on/off and any active regression alerts)
 *
 * Pure: it reads already-computed views and returns a grade + per-dimension breakdown + a worst-first
 * remediation plan. It never double-counts (dependency vulnerabilities live inside the health grade) and
 * never masks a critical weakness (the overall is capped near the worst dimension). Unknown dimensions
 * lower confidence rather than being silently treated as perfect.
 */
const GRADE_RANK={A:0,B:1,C:2,D:3,F:4};
const RANK_GRADE=['A','B','C','D','F'];
const SCORE_OF={A:95,B:84,C:70,D:55,F:30};
const worseOf=(a,b)=>!a?b:!b?a:(GRADE_RANK[a]>=GRADE_RANK[b]?a:b);
const stepBetter=g=>RANK_GRADE[Math.max(0,GRADE_RANK[g]-1)];
const sevGrade=s=>s==='critical'?'F':s==='high'?'D':s==='medium'||s==='moderate'?'C':'B';

function healthNote(h){
 const t=h.totals||{};const bits=[];
 if(t.criticalVulns)bits.push(t.criticalVulns+' critical');
 if(t.highVulns)bits.push(t.highVulns+' high');
 const vuln=bits.length?'dependency vulnerabilities ('+bits.join(', ')+')':'no high/critical dependency vulnerabilities';
 const down=t.down?t.down+' app'+(t.down===1?'':'s')+' down':null;
 return [down,vuln].filter(Boolean).join('; ')+'.';
}
function monitorDim(monitor){
 if(!monitor||!monitor.settings||monitor.settings.enabled===false)
  return {grade:'C',note:'Continuous monitoring is off — security regressions would go unnoticed.',action:'Turn on continuous security monitoring.'};
 const alerts=monitor.alerts||[];
 if(!alerts.length)return {grade:'A',note:'Monitoring is on with no active regression alerts.'};
 const worst=alerts.reduce((m,a)=>worseOf(m,a.severity==='critical'?'F':a.severity==='high'?'D':'C'),null)||'C';
 return {grade:worst,note:alerts.length+' active regression alert'+(alerts.length===1?'':'s')+' (worst: '+(alerts[0].text||alerts[0].kind||'—')+').',
  action:'Review and clear the regression alerts in continuous monitoring.'};
}

export function fuseScore({health,botResistance,monitor}={}){
 const components=[];
 if(health&&health.grade)
  components.push({key:'health',name:'Platform & app health',grade:health.grade,weight:0.45,note:healthNote(health)});
 else
  components.push({key:'health',name:'Platform & app health',grade:null,weight:0,unassessed:true,note:'No apps are being monitored yet.',action:'Publish and monitor at least one app.'});

 if(botResistance&&botResistance.grade){
  const issues=botResistance.summary&&botResistance.summary.issues||0;
  components.push({key:'bots',name:'Bot resistance',grade:botResistance.grade,weight:0.30,
   note:issues?issues+' bot-resistance finding'+(issues===1?'':'s')+' (worst: '+((botResistance.summary&&botResistance.summary.worst)||'—')+').':'No bot-resistance weaknesses found.'});
 }else
  components.push({key:'bots',name:'Bot resistance',grade:null,weight:0,unassessed:true,
   note:'Not assessed yet — run a bot-resistance scan against a published app.',action:'Run a bot-resistance scan (Security Centre → Bot resistance).'});

 const md=monitorDim(monitor);
 components.push({key:'monitor',name:'Continuous monitoring',grade:md.grade,weight:0.25,note:md.note,action:md.action});

 // Weighted blend of the graded dimensions.
 const graded=components.filter(c=>c.grade&&c.weight>0);
 const totalW=graded.reduce((s,c)=>s+c.weight,0)||1;
 const blended=graded.length?graded.reduce((s,c)=>s+SCORE_OF[c.grade]*c.weight,0)/totalW:null;
 let overall=blended==null?null:RANK_GRADE[blended>=90?0:blended>=80?1:blended>=66?2:blended>=50?3:4];
 // Never let one strong area hide a critical weakness: cap near the worst graded dimension.
 const worstGraded=graded.reduce((w,c)=>worseOf(w,c.grade),null);
 if(overall&&worstGraded)overall=worseOf(overall,stepBetter(worstGraded));
 // An unknown dimension lowers confidence: you cannot claim an A with something unmeasured.
 const unassessed=components.filter(c=>c.unassessed).map(c=>c.name);
 if(overall==='A'&&unassessed.length)overall='B';
 if(overall==null)overall='C'; // nothing graded yet → neutral, with remediation to assess

 // Worst-first remediation.
 const remediation=[];
 for(const c of components){
  if(c.unassessed){remediation.push({priority:2,component:c.name,action:c.action,why:c.note});continue;}
  if(c.grade&&GRADE_RANK[c.grade]>=GRADE_RANK.C){
   let action=c.action;
   if(c.key==='health'){const t=(health&&health.totals)||{};const parts=[];
    if(t.criticalVulns||t.highVulns)parts.push('rebuild affected apps to pick up patched dependencies ('+(t.criticalVulns||0)+' critical, '+(t.highVulns||0)+' high)');
    if(t.down)parts.push('bring '+t.down+' app'+(t.down===1?'':'s')+' back up');
    action=parts.length?parts.join('; '):'investigate the platform-health findings';}
   else if(c.key==='bots')action='apply the bot-guard fixes (Security Centre → Bot resistance → How to fix)';
   remediation.push({priority:GRADE_RANK[c.grade],component:c.name,grade:c.grade,action,why:c.note});
  }
 }
 remediation.sort((a,b)=>b.priority-a.priority);

 return {
  generatedAt:new Date().toISOString(),
  grade:overall,
  score:blended==null?null:Math.round(blended),
  headline:headlineFor(overall,remediation,unassessed),
  components:components.map(c=>({key:c.key,name:c.name,grade:c.grade,weightPct:Math.round(c.weight*100),note:c.note,unassessed:!!c.unassessed})),
  remediation,
  capped:!!(overall&&worstGraded&&GRADE_RANK[overall]>=GRADE_RANK[stepBetter(worstGraded)]&&GRADE_RANK[worstGraded]>GRADE_RANK[overall]),
 };
}
function headlineFor(grade,remediation,unassessed){
 if(grade==='A')return 'Strong security posture across all measured dimensions.';
 const top=remediation[0];
 const lead={B:'Good posture with room to tighten',C:'Fair posture — address the items below',D:'Weak posture — act soon',F:'Critical weakness — act now'}[grade]||'Security posture';
 return lead+(top?': '+(top.action||top.component)+'.':'.')+(unassessed.length?' ('+unassessed.join(' and ')+' not yet assessed.)':'');
}
