/** TCL v0.366.0 — Phases 355–358: dependency security detail & guided remediation.
 *
 * The build already runs `npm audit` (and OSV for Python) and blocks a deploy on any high/critical
 * finding. Until now it only kept the COUNTS. This turns the raw audit into precise, structured
 * advisories — which package, how severe, whether a fix is published and to which version — and
 * classifies each one so the owner knows the safe next step:
 *   - fixable-safe : a non-breaking fix exists → rebuilding the app pulls it in.
 *   - needs-major  : a fix exists but is a major version bump → review for breaking changes first.
 *   - no-fix       : no fix published yet → watch for an update.
 *
 * All pure. The install-stage capture (which runs inside the sandbox) mirrors `fromNpmAudit`; this
 * module is the single tested source of truth for the shape and the classification.
 */
const SEV_RANK={critical:4,high:3,moderate:2,medium:2,low:1,info:0,none:0};
const clip=(s,n)=>String(s??'').replace(/[\u0000-\u001f\u007f]/g,' ').slice(0,n);

/** Structured advisories from a parsed `npm audit --json` object. Kept in step with the sandbox capture. */
export function fromNpmAudit(json){
 const vulns=json&&json.vulnerabilities&&typeof json.vulnerabilities==='object'?json.vulnerabilities:{};
 return Object.values(vulns).filter(v=>v&&v.name).map(v=>{
  const fa=v.fixAvailable;
  const fix=fa===true?{version:null,major:false}:(fa&&typeof fa==='object'?{version:fa.version||null,major:!!fa.isSemVerMajor}:null);
  const title=(Array.isArray(v.via)?v.via:[]).map(y=>typeof y==='string'?y:y&&y.title).filter(Boolean)[0]||null;
  return {name:clip(v.name,80),severity:String(v.severity||'low').toLowerCase(),range:clip(v.range,60),direct:!!v.isDirect,
   ecosystem:'npm',fix,title:clip(title,160)};
 });
}
/** Structured advisories from OSV hits (Python). OSV does not grade severity, so each hit is treated as high. */
export function fromOsv(hits){
 return (Array.isArray(hits)?hits:[]).map(h=>({name:clip(h.package||h.name,80),severity:(h.severity||'high').toLowerCase(),
  range:clip(h.version||h.affected||'',60),direct:h.direct!==false,ecosystem:'pip',
  fix:h.fixed?{version:clip(h.fixed,40),major:false}:null,title:clip(h.id||h.summary||'Known vulnerability',160)}));
}

/** Accepts the stored audit object in either the new structured form or the older string form. */
export function normalizeAdvisories(audit){
 const list=audit&&Array.isArray(audit.advisories)?audit.advisories:[];
 return list.map(a=>{
  if(a&&typeof a==='object'&&a.name)return {name:clip(a.name,80),severity:String(a.severity||'low').toLowerCase(),range:clip(a.range,60),
   direct:!!a.direct,ecosystem:a.ecosystem||'npm',fix:a.fix&&typeof a.fix==='object'?{version:a.fix.version||null,major:!!a.fix.major}:(a.fix===true?{version:null,major:false}:null),title:clip(a.title,160)};
  // Legacy string form: "name (severity): title"
  const s=String(a||'');const m=s.match(/^(.+?)\s*\((critical|high|moderate|medium|low)\):\s*(.*)$/i);
  return m?{name:clip(m[1],80),severity:m[2].toLowerCase(),range:'',direct:false,ecosystem:'npm',fix:null,title:clip(m[3],160)}
   :{name:clip(s.split(' ')[0]||'dependency',80),severity:'high',range:'',direct:false,ecosystem:'npm',fix:null,title:clip(s,160)};
 });
}

function remediationFor(a){
 if(a.fix&&!a.fix.major)return {action:'fixable-safe',text:'A non-breaking fix'+(a.fix.version?' ('+a.fix.version+')':'')+' is available. Rebuild the app to pull it in — the rebuild re-runs the security scan and tests before publishing.'};
 if(a.fix&&a.fix.major)return {action:'needs-major',text:'A fix exists'+(a.fix.version?' ('+a.fix.version+')':'')+' but it is a major version change. Review it for breaking changes in Build & Ship, then rebuild.'};
 return {action:'no-fix',text:'No fix is published yet. The build already blocks deploying a high/critical vulnerability, so watch for an update and rebuild when one lands.'};
}

/** Classify a list, attach remediation, and sort worst-first. */
export function classifyAdvisories(advisories){
 const list=(advisories||[]).map(a=>({...a,...remediationFor(a)}));
 list.sort((x,y)=>(SEV_RANK[y.severity]||0)-(SEV_RANK[x.severity]||0)||x.name.localeCompare(y.name));
 return list;
}

/** One-line summary + buckets for a list of (classified or raw) advisories. */
export function summarizeAdvisories(advisories){
 const list=classifyAdvisories(advisories);
 const sev=list.reduce((m,a)=>Math.max(m,SEV_RANK[a.severity]||0),0);
 const worst=['none','low','moderate','high','critical'][sev]||'none';
 return {count:list.length,worst,
  fixableSafe:list.filter(a=>a.action==='fixable-safe').length,
  needsMajor:list.filter(a=>a.action==='needs-major').length,
  noFix:list.filter(a=>a.action==='no-fix').length,
  advisories:list};
}

/** Owner-facing headline for an app, given its advisories. */
export function appAdvisoryHeadline(title,advisories){
 const s=summarizeAdvisories(advisories);
 if(!s.count)return {severity:'none',text:'No known dependency vulnerabilities.'};
 const names=s.advisories.slice(0,3).map(a=>a.name+(a.fix&&!a.fix.major?' → '+(a.fix.version||'fix'):'')).join(', ');
 const parts=[];if(s.fixableSafe)parts.push(s.fixableSafe+' with a safe fix');if(s.needsMajor)parts.push(s.needsMajor+' needing a major update');if(s.noFix)parts.push(s.noFix+' with no fix yet');
 return {severity:s.worst,text:'"'+clip(title,40)+'": '+s.count+' vulnerable '+(s.count===1?'dependency':'dependencies')+' ('+parts.join(', ')+'). '+names+'.',
  fix:s.fixableSafe?'Rebuild the app to pull in the safe fixes; the rebuild re-runs the security scan and tests before publishing.':'Review in Build & Ship.'};
}
