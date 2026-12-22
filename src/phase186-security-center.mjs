/** TCL v0.186.0 — Phases 175–186: Security Center service for Build & Ship projects.
 *
 * Owns, per project: the findings triage register, the tamper-evident security log (findings
 * decisions, collected app events, incident changes, response actions), incidents, verified
 * backups, isolation posture and the signed evidence added to release candidates.
 */
import fs from 'node:fs';import path from 'node:path';import {createHash} from 'node:crypto';
import {withStatus,triage,releaseDecision,dedupe,countBy,ACCEPT_RISK_PHRASE} from './phase186-findings.mjs';
import {parseEvents,detect,correlate,openChainedLog,loadOrCreateKey,RULES} from './phase186-detect.mjs';
import * as REC from './phase186-recovery.mjs';
import * as EV from './phase186-evidence.mjs';
import {sbomSha256} from './phase186-supply.mjs';
import * as RT from './phase162-runtime.mjs';
const sha=t=>createHash('sha256').update(String(t)).digest('hex');
const hold=(m,statusCode=409)=>Object.assign(new Error(m),{statusCode});
const clip=(s,n)=>String(s??'').slice(0,n);
export const INCIDENT_STATES=Object.freeze(['open','investigating','contained','resolved']);
export const VERIFIER_SOURCE=()=>fs.readFileSync(new URL('../Verify-TCL-Release.mjs',import.meta.url),'utf8');

export function createSecurityCenter({root,find,rev,save,audit,exec,iso,readinessFor,isBusy,setBusy,now=()=>Date.now(),spawnFn=undefined}){
 const secDir=path.join(root,'security');fs.mkdirSync(secDir,{recursive:true,mode:0o700});
 const chainKey=loadOrCreateKey(path.join(secDir,'chain.key'));
 const signer=EV.openSigningKey(path.join(secDir,'signing'));
 const logs=new Map();const log=id=>{if(!logs.has(id))logs.set(id,openChainedLog(path.join(secDir,'projects',id+'.chain.jsonl'),chainKey));return logs.get(id)};
 const backupDir=id=>path.join(secDir,'backups',id);
 const S=p=>(p.security??={register:{},incidents:{},monitor:{since:null,lastRun:null,lastError:null},posture:null});
 const isPg=p=>RT.isFullStack(p.spec.profile)&&RT.PROFILES[p.spec.profile].services.includes('postgres');
 const record=(id,kind,data)=>{try{return log(id).append(kind,data)}catch(e){audit('ship.security_log_hold',{id,reason:clip(e.message,160)});throw e}};

 // ------------------------------- Findings & decision ------------------------------------
 function findingsFor(p,r){return dedupe([...(r.security?.findings||[]),...postureFindings(p)])}
 function postureFindings(p){const ps=S(p).posture;if(!ps||ps.status!=='FAIL'||!p.live)return [];
  return ps.rows.filter(x=>x.status==='FAIL').map(x=>({fingerprint:sha('posture|'+x.check+'|'+x.container).slice(0,20),source:'config',rule:'POSTURE',title:'Running container is missing a hardening control: '+x.check,
   severity:'high',cwe:'CWE-250',owasp:'A05:2021 Security Misconfiguration',asvs:'V13 Configuration',file:null,line:null,evidence:x.container+' — '+x.detail,fix:'Redeploy; the platform starts containers with the full hardening baseline.'}))}
 function decision(p,r){return releaseDecision(findingsFor(p,r),S(p).register,now())}
 function overview(id,n){
  const p=find(id);const r=rev(p,n);const s=S(p);const d=decision(p,r);
  const sim=r.security?.simulation||null;const v=log(id).verify();
  return {revision:r.n,verified:r.verification?.status==='PASS',scannedAt:r.security?.scannedAt||null,scanned:!!r.security,decision:{allowed:d.allowed,blockers:d.blockers.map(f=>f.fingerprint),counts:d.counts},
   findings:d.findings,register:s.register,acceptRiskPhrase:ACCEPT_RISK_PHRASE,
   simulation:sim?{results:sim.results,requests:sim.requests,durationMs:sim.durationMs,error:sim.error,detection:sim.detection?{events:sim.detection.events,coverage:sim.detection.coverage,alerts:sim.detection.alerts?.length||0,incidents:sim.detection.incidents?.length||0}:null}:null,
   sbom:r.security?.sbom?{components:r.security.sbom.components.length,sha256:sbomSha256(r.security.sbom),specVersion:r.security.sbom.specVersion}:null,
   monitor:{live:!!p.live,...s.monitor},incidents:incidentList(p),posture:s.posture,backups:isPg(p)?REC.listBackups(backupDir(id)).slice(0,10):[],
   log:{ok:v.ok,records:v.count,head:v.head.slice(0,16),reason:v.reason||null},signing:{fingerprint:signer.fingerprint,keyid:signer.keyid},
   alignment:alignment(p,r).map(x=>({framework:x.framework,control:x.control,title:x.title,status:x.status}))};
 }
 function triageFinding(id,fingerprint,input,by='owner'){
  const p=find(id);const r=rev(p,input?.revision);const f=findingsFor(p,r).find(x=>x.fingerprint===fingerprint);if(!f)throw hold('Finding not found in r'+r.n+'.',404);
  const s=S(p);s.register=triage(s.register,f,{decision:input?.decision,justification:input?.justification,confirmation:input?.confirmation||'',expiresInDays:input?.expiresInDays,by,now:now()});save();
  const t=s.register[fingerprint]||{decision:'reopen'};
  record(id,'finding.triaged',{fingerprint,rule:f.rule,severity:f.severity,decision:t.decision,justification:t.justification||'',expiresAt:t.expiresAt||null,revision:r.n});
  audit('ship.finding_triaged',{id,fingerprint,rule:f.rule,severity:f.severity,decision:t.decision});
  return overview(id,r.n);
 }
 // ------------------------------- Detection & incidents ----------------------------------
 function storedEvents(id,sinceMs){return log(id).read().filter(x=>x.kind==='event'&&Date.parse(x.data?.ts)>=sinceMs).map(x=>x.data)}
 function incidentList(p){return Object.values(S(p).incidents||{}).sort((a,b)=>(a.status==='resolved')-(b.status==='resolved')||b.last.localeCompare(a.last)).slice(0,50)}
 async function collect(id){
  const p=find(id);if(!p.live)throw hold('Nothing is deployed for this project.');
  const n=RT.names(id,p.live.revision,'ship');const s=S(p);
  const args=['logs',...(s.monitor.since?['--since',s.monitor.since]:[]),n.app];
  const r=await exec(args,{timeoutMs:30000,maxOut:8_000_000});
  if(r.code!==0){s.monitor.lastError=clip(r.stderr,200);save();throw hold('Could not read the application logs: '+clip(r.stderr,200))}
  const known=new Set(storedEvents(id,now()-36*3600e3).map(e=>e.ts+'|'+e.type+'|'+e.path+'|'+e.ip));
  const fresh=parseEvents(r.stdout).filter(e=>!known.has(e.ts+'|'+e.type+'|'+e.path+'|'+e.ip));
  if(fresh.length)log(id).appendMany('event',fresh);
  const window=storedEvents(id,now()-24*3600e3);const alerts=detect(window);const incs=correlate(alerts);
  const cur=s.incidents||{};let opened=0;
  for(const i of incs){const prev=cur[i.id];
   if(!prev){cur[i.id]={...i,status:'open',notes:[],actions:[],openedAt:iso()};opened++;record(id,'incident.opened',{incident:i.id,severity:i.severity,title:i.title,rules:i.rules})}
   else cur[i.id]={...prev,...i,status:prev.status,notes:prev.notes,actions:prev.actions,openedAt:prev.openedAt}}
  s.incidents=Object.fromEntries(Object.entries(cur).sort((a,b)=>b[1].last.localeCompare(a[1].last)).slice(0,200));
  s.monitor={since:iso(),lastRun:iso(),lastError:null};save();
  if(opened)audit('ship.incident_opened',{id,count:opened});
  return {collected:fresh.length,events24h:window.length,alerts:alerts.map(a=>({...a,samples:a.samples.slice(0,3)})),incidents:incidentList(p),opened};
 }
 function updateIncident(id,incId,{status,note}={}){
  const p=find(id);const inc=S(p).incidents?.[incId];if(!inc)throw hold('Incident not found.',404);
  if(status!=null){if(!INCIDENT_STATES.includes(status))throw hold('Status must be one of '+INCIDENT_STATES.join(', ')+'.',400);inc.status=status}
  if(note!=null){const t=clip(String(note).trim(),1000);if(t.length<3)throw hold('Write a note of at least 3 characters.',400);inc.notes=[...(inc.notes||[]),{at:iso(),text:t}].slice(-50)}
  save();record(id,'incident.updated',{incident:incId,status:inc.status,note:note?clip(note,300):null});audit('ship.incident_updated',{id,incident:incId,status:inc.status});
  return inc;
 }
 async function respond(id,{action,confirmation,incident=null}){
  const p=find(id);if(isBusy())throw hold('Another job is running.');if(!p.live)throw hold('Nothing is deployed for this project.');
  let result;
  if(action==='revoke_sessions'){
   if(!p.spec.auth?.enabled)throw hold('This app has no sign-in, so there are no sessions to revoke.',400);
   if(confirmation!==REC.REVOKE_CONFIRMATION)throw hold('Type '+REC.REVOKE_CONFIRMATION+' to sign every user out.',403);
   result=await REC.revokeAllSessions({projectId:id,revision:p.live.revision,exec});
  }else throw hold('Unknown response action.',400);
  const entry={at:iso(),action,result};if(incident&&S(p).incidents?.[incident]){const inc=S(p).incidents[incident];inc.actions=[...(inc.actions||[]),entry].slice(-50);if(inc.status==='open'||inc.status==='investigating')inc.status='contained'}
  save();record(id,'response.'+action,{incident,result});audit('ship.response_action',{id,action,incident:incident||''});
  return {action,result,incidents:incidentList(p)};
 }
 function incidentReport(id,incId){
  const p=find(id);const inc=S(p).incidents?.[incId];if(!inc)throw hold('Incident not found.',404);
  const events=storedEvents(id,Date.parse(inc.first)-60e3).filter(e=>Date.parse(e.ts)<=Date.parse(inc.last)+60e3).slice(0,2000);
  const body={schema:'TCL_INCIDENT_REPORT_V1',generatedAt:iso(),project:{id,title:p.spec.title},incident:inc,rules:RULES.filter(r=>inc.rules.includes(r.id)),events,log:log(id).verify()};
  const files={'incident.json':JSON.stringify(body,null,2)};
  const env=signer.signEnvelope(EV.statement({files,predicate:{kind:'incident-report',project:{id,title:p.spec.title},incident:incId,builtAt:iso(),builder:'TCL Engineering Platform v0.186.0'}}));
  audit('ship.incident_exported',{id,incident:incId});
  return {report:body,envelope:env,publicKeyPem:signer.publicKeyPem,fingerprint:signer.fingerprint};
 }
 // ------------------------------- Backups & posture --------------------------------------
 async function exclusive(fn){if(isBusy())throw hold('Another job is running.');setBusy('security');try{return await fn()}finally{setBusy(null)}}
 async function backup(id,{reason='manual',verify=true}={}){
  const p=find(id);if(!isPg(p))throw hold('Backups apply to apps with a PostgreSQL database.',400);if(!p.live)throw hold('Nothing is deployed for this project.');
  const meta=await REC.backupDatabase({projectId:id,revision:p.live.revision,dir:backupDir(id),exec,reason,spawnFn});
  record(id,'backup.created',{backup:meta.id,sha256:meta.sha256,rows:meta.rows,reason});
  let out=meta;if(verify){const ready=await readinessFor(p.spec.profile);out=await REC.verifyBackup({dir:backupDir(id),id:meta.id,ready,exec,spawnFn});record(id,'backup.verified',{backup:meta.id,status:out.verification.status})}
  REC.pruneBackups(backupDir(id),10);audit('ship.backup',{id,backup:meta.id,status:out.verification.status});return out;
 }
 async function verifyBackup(id,backupId){const p=find(id);const ready=await readinessFor(p.spec.profile);
  const m=await REC.verifyBackup({dir:backupDir(id),id:backupId,ready,exec,spawnFn});record(id,'backup.verified',{backup:backupId,status:m.verification.status});return m}
 async function restore(id,backupId,confirmation){
  const p=find(id);if(confirmation!==REC.RESTORE_CONFIRMATION)throw hold('Type '+REC.RESTORE_CONFIRMATION+' to replace the live data.',403);if(!p.live)throw hold('Nothing is deployed for this project.');
  const n=RT.names(id,p.live.revision,'ship');
  const safety=await REC.backupDatabase({projectId:id,revision:p.live.revision,dir:backupDir(id),exec,reason:'safety copy before restore of '+backupId,spawnFn});
  record(id,'backup.created',{backup:safety.id,sha256:safety.sha256,rows:safety.rows,reason:'pre-restore safety copy'});
  await exec(['stop','-t','10',n.app],{timeoutMs:30000});
  let res;try{res=await REC.restoreDatabase({dir:backupDir(id),id:backupId,projectId:id,revision:p.live.revision,exec,spawnFn})}
  finally{await exec(['start',n.app],{timeoutMs:30000})}
  record(id,'backup.restored',{backup:backupId,status:res.status,safetyCopy:safety.id});audit('ship.backup_restored',{id,backup:backupId,status:res.status});
  return {...res,safetyCopy:safety.id};
 }
 async function posture(id){const p=find(id);if(!p.live)throw hold('Nothing is deployed for this project.');
  const ps=RT.isFullStack(p.spec.profile)?await REC.postureCheck({projectId:id,revision:p.live.revision,exec,profileId:p.spec.profile})
   :await REC.postureCheck({projectId:id,revision:p.live.revision,kind:'ship',exec,profileId:'static'});
  S(p).posture=ps;save();record(id,'posture.checked',{status:ps.status,failed:ps.rows.filter(x=>x.status==='FAIL').map(x=>x.check)});return ps}
 // ------------------------------- Evidence ----------------------------------------------
 function alignment(p,r){
  const gates=[...(r.gates||[]),...(r.verification?.gates||[])].map(g=>({gate:g.gate,status:g.status}));
  const sim=(r.security?.simulation?.results||[]).map(x=>({id:x.id,status:x.status}));const s=S(p);
  const flags=new Set(['digest','audit','gate','findings','playbooks','isolated']);
  if(r.security?.sbom)flags.add('sbom');flags.add('signature');if(s.posture?.status==='PASS')flags.add('posture');
  if(isPg(p)&&REC.listBackups(backupDir(p.id)).some(b=>b.verification?.status==='VERIFIED'))flags.add('backup');
  if(r.security?.simulation?.detection?.events>0)flags.add('events');
  return EV.frameworkAlignment({gates,sim,flags,auth:!!p.spec.auth?.enabled});
 }
 /** Adds security artefacts to a release-candidate file map and signs the whole release. */
 function signRelease(p,r,files,packet){
  const d=decision(p,r);const sim=r.security?.simulation||null;const backups=isPg(p)?REC.listBackups(backupDir(p.id)):[];const rows=alignment(p,r);
  const out={...files};
  if(r.security?.sbom)out['sbom.cdx.json']=JSON.stringify(r.security.sbom,null,2);
  out['TCL-SECURITY-REPORT.md']=EV.securityReportMarkdown({project:p.spec.title,revision:r.n,decision:d,simulation:sim,posture:S(p).posture,backups});
  out['TCL-SECURITY-FINDINGS.json']=JSON.stringify({revision:r.n,decision:{allowed:d.allowed,counts:d.counts},findings:d.findings,simulation:sim},null,2);
  out['TCL-FRAMEWORK-ALIGNMENT.md']=EV.alignmentMarkdown(rows,{project:p.spec.title,revision:r.n});
  out['TCL-FRAMEWORK-ALIGNMENT.json']=JSON.stringify(rows,null,2);
  out['INCIDENT-RESPONSE.md']=EV.INCIDENT_RUNBOOK;
  out['Verify-TCL-Release.mjs']=VERIFIER_SOURCE();out['TCL-RELEASE-PUBKEY.pem']=signer.publicKeyPem;
  const v=log(p.id).verify();
  const predicate={builder:'TCL Engineering Platform v0.186.0',builtAt:iso(),project:{id:p.id,title:p.spec.title,profile:p.spec.profile},
   revision:{n:r.n,digest:r.digest,specSha256:r.specSha256,architectureSha256:r.architectureSha256||null},verification:{status:r.verification?.status,gates:[...(r.gates||[]),...(r.verification?.gates||[])].map(g=>({gate:g.gate,status:g.status}))},
   dependencies:r.deps?{lockSha256:r.deps.lockSha256,sbomSha256:r.security?.sbom?sbomSha256(r.security.sbom):null}:null,
   security:{decision:{allowed:d.allowed,counts:d.counts},triaged:d.findings.filter(f=>f.status!=='open').map(f=>({fingerprint:f.fingerprint,rule:f.rule,severity:f.severity,status:f.status,justification:f.triage?.justification||null,expiresAt:f.triage?.expiresAt||null})),
    simulation:sim?{checks:sim.results.length,failed:sim.results.filter(x=>x.status==='FAIL').map(x=>x.id),coverage:sim.detection?.coverage?.ratio??null}:null},
   auditLog:{ok:v.ok,records:v.count,head:v.head},evidencePacketSha256:sha(JSON.stringify(packet||{})),
   notice:'Automated evidence only. Framework alignment is not a certification.'};
  out['TCL-RELEASE-EVIDENCE.dsse.json']=JSON.stringify(signer.signEnvelope(EV.statement({files:out,predicate})),null,2);
  record(p.id,'release.signed',{revision:r.n,keyid:signer.keyid.slice(0,16),files:Object.keys(out).length,allowed:d.allowed});
  return out;
 }
 /** v0.198: signed record of a cloud deployment; subjects are the deployed files' SHA-256 digests. */
 function signDeployment(p,digests,predicate){
  const subject=Object.entries(digests).sort(([a],[b])=>a.localeCompare(b)).map(([name,h])=>({name,digest:{sha256:h}}));
  const st={_type:'https://in-toto.io/Statement/v1',subject,predicateType:EV.DEPLOYMENT_PREDICATE_TYPE,predicate:{builder:'TCL Engineering Platform v0.198.0',signedAt:iso(),...predicate,notice:'Automated evidence only.'}};
  const env=signer.signEnvelope(st);record(p.id,'deployment.signed',{type:predicate.type,commit:predicate.repository?.commit||null,keyid:signer.keyid.slice(0,16)});return env;
 }
 return {signDeployment,overview,triageFinding,decision,findingsFor,collect,updateIncident,respond,incidentReport,
  backup:(id,o)=>exclusive(()=>backup(id,o)),backupNow:backup,verifyBackup:(id,b)=>exclusive(()=>verifyBackup(id,b)),restore:(id,b,c)=>exclusive(()=>restore(id,b,c)),
  posture,signRelease,alignment,signing:()=>({fingerprint:signer.fingerprint,keyid:signer.keyid,publicKeyPem:signer.publicKeyPem}),log,record,isPg};
}
