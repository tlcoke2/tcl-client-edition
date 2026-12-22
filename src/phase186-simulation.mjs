/** TCL v0.186.0 — Phases 180–182: controlled threat simulation.
 *
 * AUTHORISED-ONLY BY CONSTRUCTION: the attack runner is started by the Workbench inside the same
 * isolated, internet-less Docker network as the browser tests, against the disposable test copy of
 * an app the Workbench built (host "tclapp"). It cannot be pointed at a URL, a deployed app or any
 * other system, and the runner itself refuses any other target. Results are nonce-signed.
 *
 * Suite: authentication abuse (unauthenticated access, forged sessions, fixation, logout, cookie
 * flags, enumeration, password policy, privilege escalation, CSRF, brute force), injection (SQL in
 * query/path/body — boolean, error and time based; path traversal; reflected and stored XSS checked
 * in a real browser; prototype pollution), API abuse (mass assignment, malformed/oversized input,
 * identifiers, methods, CORS) and common web checks (headers, information disclosure, open redirect,
 * availability after the suite).
 */
import fs from 'node:fs';
import {finding,dedupe} from './phase186-findings.mjs';
import {parseEvents,detect,correlate,coverage} from './phase186-detect.mjs';
export const ATTACK_RUNNER=fs.readFileSync(new URL('./phase186-attack-runner.mjs',import.meta.url),'utf8');
const plural=n=>/s$/.test(n)?n:/y$/.test(n)?n.slice(0,-1)+'ies':n+'s';
/** Builds the simulation target description from the approved architecture and spec. */
export function simulationConfig(spec,arch){
 const api=(arch?.api||[]).filter(a=>a&&/^(GET|POST|PUT|PATCH|DELETE)$/.test(a.method)&&String(a.path).startsWith('/api/')).map(a=>({method:a.method,path:String(a.path)}));
 const resources=[];
 for(const e of spec?.entities||[]){const path='/api/'+plural(String(e.name).toLowerCase().replace(/[^a-z0-9]+/g,'_'));
  if(!api.some(a=>a.path===path))continue;
  resources.push({path,fields:(e.fields||[]).map(f=>({name:f.name,type:f.type||'text',options:f.options||undefined}))})}
 return {api,resources};
}
/** Converts runner results into findings. */
export function simulationFindings(results){
 const out=[];
 for(const r of results||[]){if(r.status!=='FAIL'&&r.status!=='ERROR')continue;
  const sev=r.status==='ERROR'?'low':(['critical','high','medium','low','info'].includes(r.severity)?r.severity:'medium');
  out.push(finding({source:'simulation',rule:r.id,title:(r.status==='ERROR'?'Simulation step could not complete: ':'Failed: ')+r.title,
   severity:sev,cwe:r.cwe,owasp:owaspFor(r.cwe),asvs:r.asvs,evidence:(r.evidence||[]).join(' | '),key:r.id,fix:fixFor(r.id)}));
 }
 return dedupe(out);
}
function owaspFor(cwe){return {'CWE-89':'A03:2021 Injection','CWE-79':'A03:2021 Injection','CWE-22':'A01:2021 Broken Access Control','CWE-269':'A01:2021 Broken Access Control','CWE-306':'A07:2021 Identification and Authentication Failures',
 'CWE-384':'A07:2021 Identification and Authentication Failures','CWE-307':'A07:2021 Identification and Authentication Failures','CWE-613':'A07:2021 Identification and Authentication Failures','CWE-352':'A01:2021 Broken Access Control',
 'CWE-942':'A05:2021 Security Misconfiguration','CWE-693':'A05:2021 Security Misconfiguration','CWE-209':'A05:2021 Security Misconfiguration','CWE-915':'A08:2021 Software and Data Integrity Failures','CWE-1321':'A08:2021 Software and Data Integrity Failures',
 'CWE-601':'A01:2021 Broken Access Control','CWE-20':'A03:2021 Injection','CWE-400':'A04:2021 Insecure Design','CWE-204':'A07:2021 Identification and Authentication Failures','CWE-521':'A07:2021 Identification and Authentication Failures','CWE-1004':'A05:2021 Security Misconfiguration'}[cwe]||null}
function fixFor(id){return {'INJ-SQL-QUERY':'Pass search/filter values as query parameters ($1…), never inside the SQL text.','INJ-SQL-PATH':'Parse identifiers as integers before use and use parameters.',
 'INJ-SQL-BODY':'Use parameterised INSERT/UPDATE statements.','INJ-XSS-STORED':'Render user text as text (JSX / textContent); never as HTML.','INJ-XSS-REFLECTED':'Never echo request text into HTML.',
 'AUTH-PRIVILEGE-ESCALATION':'Reject writes with 403 unless canWrite(user); keep user management on the platform endpoints.','AUTH-UNAUTHENTICATED':'Call requireUser(req) before every /api route.',
 'API-MASS-ASSIGNMENT':'Copy only validated, expected fields into the record.','API-MALFORMED-INPUT':'Validate type and size of every field and throw HttpError(400).','API-IDENTIFIERS':'Validate identifiers and return 404 for unknown ones.',
 'WEB-SECURITY-HEADERS':'Respond through tcl-http send()/sendJson().','WEB-INFO-DISCLOSURE':'Throw HttpError with safe messages; never return error.stack.','INJ-PATH-TRAVERSAL':'Serve files only through serveStatic().'}[id]||''}
/** Gate from simulation results: FAIL on failed critical/high checks, WARN on failed medium. */
export function simulationGate(sim){
 if(!sim)return {gate:'SECURITY_SIMULATION',status:'NOT_RUN',details:['Simulation did not run']};
 if(sim.error)return {gate:'SECURITY_SIMULATION',status:'FAIL',details:[sim.error]};
 const r=sim.results||[];const failed=r.filter(x=>x.status==='FAIL');
 const rank={critical:4,high:3,medium:2,low:1,info:0};
 const status=failed.some(x=>rank[x.severity]>=3)?'FAIL':failed.some(x=>x.severity==='medium')?'WARN':'PASS';
 const passed=r.filter(x=>x.status==='PASS').length,skipped=r.filter(x=>x.status==='SKIP').length;
 return {gate:'SECURITY_SIMULATION',status,details:[passed+' of '+r.length+' attack checks passed'+(skipped?', '+skipped+' skipped':'')+' ('+(sim.requests||0)+' requests)',
  ...failed.map(x=>'['+x.severity+'] '+x.id+': '+x.title+' — '+(x.evidence||[]).slice(0,3).join(' | '))]};
}
/** Detection evaluation on the app's own security events captured during the simulation. */
export function detectionFromLogs(logText,results){
 const events=parseEvents(logText);const alerts=detect(events);const incidents=correlate(alerts);const cov=coverage(results,alerts);
 const gate={gate:'DETECTION_COVERAGE',status:!events.length?'WARN':cov.missed.length?'WARN':'PASS',
  details:!events.length?['No security events were captured from the app (detection is only available for the Node.js platform profiles)']
   :[Math.round(cov.ratio*100)+'% of simulated attack types were detected ('+cov.detected.join(', ')+')',...(cov.missed.length?['Not detected: '+cov.missed.join(', ')]:[]),events.length+' events → '+alerts.length+' alerts → '+incidents.length+' incident(s)']};
 const findings=cov.missed.map(m=>finding({source:'detection',rule:'DET-MISSED-'+m,severity:'low',title:'Simulated attack type not detected: '+m,evidence:'expected rule '+m,key:m,fix:'Make sure the app responds through the platform layer so security events are written.'}));
 return {events:events.length,alerts,incidents,coverage:cov,gate,findings};
}
