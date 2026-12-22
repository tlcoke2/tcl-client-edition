/** TCL v0.186.0 — Phase 175: security findings register and release policy.
 *
 * Every security tool (static analysis, access-control analysis, configuration, supply chain,
 * attack simulation, detection coverage) reports the same Finding shape. Findings are identified
 * by a stable fingerprint, so a triage decision (false positive / accepted risk) follows the issue
 * across revisions and repairs, and a fixed issue disappears by itself.
 *
 * Policy (deliberately strict, owner-overridable only with a recorded, expiring decision):
 *  - critical / high, open  → the build FAILS (and goes to test-locked repair) for static findings,
 *                             and deployment is BLOCKED for any source.
 *  - medium, open           → deployment is BLOCKED until fixed, marked false positive, or accepted.
 *  - low / info             → reported only.
 * Accepting a critical or high finding requires the typed phrase ACCEPT RISK. Acceptances expire
 * (max 90 days) and re-block when they do. Nothing here is a certification.
 */
import {createHash} from 'node:crypto';
export const SEVERITIES=Object.freeze(['critical','high','medium','low','info']);
export const RANK=Object.freeze({critical:4,high:3,medium:2,low:1,info:0});
export const SOURCES=Object.freeze(['sast','access','config','supply','simulation','detection']);
export const ACCEPT_RISK_PHRASE='ACCEPT RISK';
export const MAX_ACCEPT_DAYS=90;
const sha=t=>createHash('sha256').update(String(t)).digest('hex');
const clip=(s,n)=>String(s??'').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g,' ').slice(0,n);

/** Normalises a finding and gives it a stable fingerprint (source|rule|file|normalised evidence). */
export function finding({source,rule,title,severity,cwe=null,owasp=null,asvs=null,file=null,line=null,evidence='',fix='',key=null}){
 if(!SOURCES.includes(source))throw new Error('Unknown finding source '+source);
 if(!SEVERITIES.includes(severity))throw new Error('Unknown severity '+severity);
 const norm=String(key??evidence).replace(/\s+/g,' ').replace(/\d{3,}/g,'#').trim().slice(0,240);
 return {fingerprint:sha([source,rule,file||'',norm].join('|')).slice(0,20),source,rule:clip(rule,40),title:clip(title,160),severity,
  cwe:cwe?clip(cwe,12):null,owasp:owasp?clip(owasp,40):null,asvs:asvs?clip(asvs,60):null,file:file?clip(file,160):null,line:Number.isInteger(line)?line:null,
  evidence:redactEvidence(clip(evidence,300)),fix:clip(fix,240)};
}
/** Evidence never carries secrets: passwords, tokens, cookies and connection strings are masked. */
export function redactEvidence(s){
 return String(s).replace(/(postgres(?:ql)?:\/\/)[^@\s'"]+@/gi,'$1[REDACTED]@').replace(/(tcl_session=)[\w-]+/g,'$1[REDACTED]')
  .replace(/("?(?:password|passwd|secret|token|api[_-]?key|authorization)"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}]+)/gi,'$1[REDACTED]')
  .replace(/\b(sk-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]+/g,'$1…').replace(/\bAKIA[0-9A-Z]{16}\b/g,'AKIA[REDACTED]');
}
/** Merges findings by fingerprint (keeps the most severe copy). */
export function dedupe(list){const m=new Map();for(const f of list||[]){const c=m.get(f.fingerprint);if(!c||RANK[f.severity]>RANK[c.severity])m.set(f.fingerprint,f)}
 return [...m.values()].sort((a,b)=>RANK[b.severity]-RANK[a.severity]||String(a.file).localeCompare(String(b.file))||(a.line??0)-(b.line??0))}

// ------------------------------- Triage register --------------------------------------
/** register: {[fingerprint]: {decision:'false_positive'|'accepted', justification, by, at, expiresAt, severity, rule, title}} */
export function triage(register,f,{decision,justification,confirmation='',expiresInDays=30,by='owner',now=Date.now()}={}){
 if(!f)throw Object.assign(new Error('Unknown finding'),{statusCode:404});
 if(!['false_positive','accepted','reopen'].includes(decision))throw Object.assign(new Error('Decision must be false_positive, accepted or reopen'),{statusCode:400});
 const next={...(register||{})};
 if(decision==='reopen'){delete next[f.fingerprint];return next}
 const why=String(justification||'').trim();
 if(why.length<20)throw Object.assign(new Error('Write a justification of at least 20 characters (who reviewed it and why it is safe).'),{statusCode:400});
 if(decision==='accepted'&&RANK[f.severity]>=RANK.high&&confirmation!==ACCEPT_RISK_PHRASE)
  throw Object.assign(new Error('Accepting a '+f.severity+' finding requires typing '+ACCEPT_RISK_PHRASE+'.'),{statusCode:403});
 const days=Math.max(1,Math.min(MAX_ACCEPT_DAYS,Math.floor(Number(expiresInDays)||30)));
 next[f.fingerprint]={decision,justification:clip(why,600),by:clip(by,60),at:new Date(now).toISOString(),
  expiresAt:decision==='accepted'?new Date(now+days*86400e3).toISOString():null,severity:f.severity,rule:f.rule,title:f.title};
 return next;
}
/** Status of each finding against the register: open | false_positive | accepted | expired. */
export function withStatus(findings,register={},now=Date.now()){
 return (findings||[]).map(f=>{const t=register[f.fingerprint];
  if(!t)return {...f,status:'open'};
  if(t.decision==='accepted'&&t.expiresAt&&Date.parse(t.expiresAt)<=now)return {...f,status:'expired',triage:t};
  return {...f,status:t.decision,triage:t}});
}
const blocking=f=>f.status==='open'||f.status==='expired';
/** Build gate for static sources: FAIL on open critical/high, WARN on open medium. */
export function gateFor(name,findings,register={},now=Date.now()){
 const s=withStatus(findings,register,now);const open=s.filter(blocking);
 const status=open.some(f=>RANK[f.severity]>=RANK.high)?'FAIL':open.some(f=>f.severity==='medium')?'WARN':'PASS';
 const fmt=f=>(f.file?f.file+(f.line?':'+f.line:'')+' ':'')+(f.cwe?f.cwe+' ':'')+'['+f.severity+'] '+f.title+(f.fix?' — fix: '+f.fix:'');
 const details=open.length?open.slice(0,25).map(fmt):[s.length?s.length+' finding(s), all triaged':'No findings'];
 const triaged=s.filter(f=>!blocking(f));if(open.length&&triaged.length)details.push(triaged.length+' further finding(s) triaged (false positive / accepted)');
 return {gate:name,status,details,counts:countBy(open)};
}
export function countBy(list){const c={critical:0,high:0,medium:0,low:0,info:0};for(const f of list||[])c[f.severity]++;return c}
/** Release policy used by the deployment plan. */
export function releaseDecision(findings,register={},now=Date.now()){
 const s=withStatus(dedupe(findings),register,now);
 const blockers=s.filter(f=>blocking(f)&&RANK[f.severity]>=RANK.medium);
 return {allowed:blockers.length===0,blockers,counts:{open:countBy(s.filter(blocking)),triaged:s.filter(f=>!blocking(f)).length,total:s.length},findings:s};
}
