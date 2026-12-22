/** TCL v0.186.0 — Phase 185: signed release evidence and framework alignment.
 *
 * Signing: an Ed25519 key pair is created once per Workbench installation under .private/ship
 * (private key file mode 0600; never sent to the browser, never placed in a release). Evidence is
 * an in-toto Statement v1 wrapped in a DSSE envelope (PAE-encoded, Ed25519). Every file of the
 * release candidate is a subject with its SHA-256, so the signature covers the whole release.
 * Anyone can verify offline with Verify-TCL-Release.mjs and the published public key fingerprint.
 *
 * Framework alignment maps automated evidence to OWASP ASVS 5.0.0 chapters, NIST SP 800-218 SSDF
 * v1.1 practices and ISO/IEC 27001:2022 Annex A controls. It is ALIGNMENT EVIDENCE for an assessor,
 * not a certification or attestation of compliance.
 */
import fs from 'node:fs';import path from 'node:path';
import {generateKeyPairSync,createPrivateKey,createPublicKey,sign,verify,createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex');
export const PAYLOAD_TYPE='application/vnd.in-toto+json';
export const PREDICATE_TYPE='https://tcl.local/release-evidence/v1';
export function pae(type,body){const t=Buffer.from(type),b=Buffer.isBuffer(body)?body:Buffer.from(body);return Buffer.concat([Buffer.from('DSSEv1 '+t.length+' '),t,Buffer.from(' '+b.length+' '),b])}
// ------------------------------- Key management -------------------------------------------
export function openSigningKey(dir){
 fs.mkdirSync(dir,{recursive:true,mode:0o700});const privFile=path.join(dir,'release-signing-ed25519.pem'),pubFile=path.join(dir,'release-signing-ed25519.pub.pem');
 if(!fs.existsSync(privFile)){const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  fs.writeFileSync(privFile,privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600,flag:'wx'});fs.writeFileSync(pubFile,publicKey.export({type:'spki',format:'pem'}),{mode:0o644})}
 const priv=createPrivateKey(fs.readFileSync(privFile));const pub=createPublicKey(priv);
 const pubPem=pub.export({type:'spki',format:'pem'});if(!fs.existsSync(pubFile))fs.writeFileSync(pubFile,pubPem,{mode:0o644});
 const keyid=sha(pub.export({type:'spki',format:'der'}));
 return {keyid,fingerprint:'SHA256:'+keyid.match(/.{2}/g).slice(0,16).join(':').toUpperCase(),publicKeyPem:pubPem,
  signEnvelope(statement){const body=Buffer.from(JSON.stringify(statement));return {payloadType:PAYLOAD_TYPE,payload:body.toString('base64'),signatures:[{keyid,sig:sign(null,pae(PAYLOAD_TYPE,body),priv).toString('base64')}]}}};
}
/** Verifies a DSSE envelope against a PEM public key. Returns the statement on success. */
export const DEPLOYMENT_PREDICATE_TYPE='https://tcl.local/deployment/v1';
export function verifyEnvelope(env,publicKeyPem,{predicateTypes=[PREDICATE_TYPE]}={}){
 if(!env||env.payloadType!==PAYLOAD_TYPE||typeof env.payload!=='string'||!Array.isArray(env.signatures))return {ok:false,reason:'Not a TCL DSSE envelope'};
 const pub=createPublicKey(publicKeyPem);const keyid=sha(pub.export({type:'spki',format:'der'}));const body=Buffer.from(env.payload,'base64');
 const s=env.signatures.find(x=>x.keyid===keyid);if(!s)return {ok:false,reason:'No signature from this key ('+keyid.slice(0,16)+'…)'};
 if(!verify(null,pae(env.payloadType,body),pub,Buffer.from(s.sig,'base64')))return {ok:false,reason:'Signature does not verify'};
 let st;try{st=JSON.parse(body.toString('utf8'))}catch{return {ok:false,reason:'Payload is not JSON'}}
 if(st._type!=='https://in-toto.io/Statement/v1'||!predicateTypes.includes(st.predicateType))return {ok:false,reason:'Unexpected statement type'};
 return {ok:true,keyid,statement:st};
}
export function statement({files,predicate}){
 return {_type:'https://in-toto.io/Statement/v1',subject:Object.entries(files).sort(([a],[b])=>a.localeCompare(b)).map(([name,content])=>({name,digest:{sha256:sha(Buffer.isBuffer(content)?content:Buffer.from(String(content)))}})),
  predicateType:PREDICATE_TYPE,predicate};
}
// ------------------------------- Framework alignment --------------------------------------
const G=(...g)=>({gates:g});const S=(...s)=>({sim:s});const F=(...f)=>({flags:f});
const both=(...parts)=>Object.assign({gates:[],sim:[],flags:[]},...parts.map(p=>({...p})),{gates:parts.flatMap(p=>p.gates||[]),sim:parts.flatMap(p=>p.sim||[]),flags:parts.flatMap(p=>p.flags||[])});
export const CONTROLS=Object.freeze([
 // OWASP ASVS 5.0.0 — chapter level
 {fw:'OWASP ASVS 5.0.0',id:'V1',title:'Encoding and Sanitization',ev:both(G('SAST'),S('INJ-SQL-QUERY','INJ-SQL-PATH','INJ-SQL-BODY','INJ-XSS-REFLECTED'))},
 {fw:'OWASP ASVS 5.0.0',id:'V2',title:'Validation and Business Logic',ev:both(G('UNIT_TESTS','E2E_FLOWS'),S('API-MALFORMED-INPUT','API-IDENTIFIERS'))},
 {fw:'OWASP ASVS 5.0.0',id:'V3',title:'Web Frontend Security',ev:both(G('SECURITY_HEADERS'),S('WEB-SECURITY-HEADERS','INJ-XSS-STORED','AUTH-CSRF','API-CORS'))},
 {fw:'OWASP ASVS 5.0.0',id:'V4',title:'API and Web Service',ev:both(G('API_COVERAGE'),S('API-METHODS','API-CORS'))},
 {fw:'OWASP ASVS 5.0.0',id:'V5',title:'File Handling',ev:both(S('INJ-PATH-TRAVERSAL')),partial:'Uploads are not generated by the platform yet; only path traversal is tested.'},
 {fw:'OWASP ASVS 5.0.0',id:'V6',title:'Authentication',ev:both(G('AUTH_WIRING','AUTH_ENFORCED'),S('AUTH-BRUTE-FORCE','AUTH-ENUMERATION','AUTH-PASSWORD-POLICY')),auth:true},
 {fw:'OWASP ASVS 5.0.0',id:'V7',title:'Session Management',ev:both(S('AUTH-SESSION-FORGERY','AUTH-SESSION-FIXATION','AUTH-LOGOUT','AUTH-COOKIE-FLAGS')),auth:true},
 {fw:'OWASP ASVS 5.0.0',id:'V8',title:'Authorization',ev:both(G('ACCESS_CONTROL'),S('AUTH-UNAUTHENTICATED','AUTH-PRIVILEGE-ESCALATION')),auth:true},
 {fw:'OWASP ASVS 5.0.0',id:'V9',title:'Self-contained Tokens',na:'The platform uses server-side sessions, not self-contained tokens.'},
 {fw:'OWASP ASVS 5.0.0',id:'V10',title:'OAuth and OIDC',na:'No OAuth/OIDC in generated apps (enterprise SSO is planned for Release 5).'},
 {fw:'OWASP ASVS 5.0.0',id:'V11',title:'Cryptography',ev:both(G('SAST')),partial:'Static checks for weak hashes and randomness; password hashing is platform scrypt.'},
 {fw:'OWASP ASVS 5.0.0',id:'V12',title:'Secure Communication',gap:'Local deployments serve HTTP on 127.0.0.1. TLS termination arrives with Cloudflare/Railway in Release 4.'},
 {fw:'OWASP ASVS 5.0.0',id:'V13',title:'Configuration',ev:both(G('SECURE_CONFIG'),F('posture'))},
 {fw:'OWASP ASVS 5.0.0',id:'V14',title:'Data Protection',ev:both(G('SECRET_SCAN','SAST'),S('WEB-INFO-DISCLOSURE')),partial:'No data-classification or encryption-at-rest checks yet.'},
 {fw:'OWASP ASVS 5.0.0',id:'V15',title:'Secure Coding and Architecture',ev:both(G('SUPPLY_CHAIN','VULNERABILITY_AUDIT','DEPENDENCIES'),S('API-MASS-ASSIGNMENT','INJ-PROTOTYPE'),F('sbom'))},
 {fw:'OWASP ASVS 5.0.0',id:'V16',title:'Security Logging and Error Handling',ev:both(G('DETECTION_COVERAGE'),S('WEB-INFO-DISCLOSURE'),F('audit'))},
 {fw:'OWASP ASVS 5.0.0',id:'V17',title:'WebRTC',na:'Generated apps do not use WebRTC.'},
 // NIST SP 800-218 SSDF v1.1
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PO.3',title:'Implement supporting toolchains',ev:both(G('DEPENDENCIES','FRONTEND_BUILD'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PO.5',title:'Implement and maintain secure environments for software development',ev:both(G('E2E_PAGES'),F('isolated'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PS.1',title:'Protect all forms of code from unauthorized access and tampering',ev:both(F('audit','digest'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PS.2',title:'Provide a mechanism for verifying software release integrity',ev:both(F('signature'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PS.3',title:'Archive and protect each software release',ev:both(F('sbom','signature'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PW.4',title:'Reuse existing, well-secured software when feasible',ev:both(G('DEPENDENCY_POLICY','VULNERABILITY_AUDIT','SUPPLY_CHAIN'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PW.6',title:'Configure the compilation, interpreter, and build processes to improve executable security',ev:both(G('FRONTEND_BUILD'),F('isolated'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PW.7',title:'Review and/or analyze human-readable code to identify vulnerabilities',ev:both(G('SAST','ACCESS_CONTROL','SECURE_CONFIG','SECRET_SCAN'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PW.8',title:'Test executable code to identify vulnerabilities',ev:both(G('UNIT_TESTS','SECURITY_SIMULATION'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'PW.9',title:'Configure software to have secure settings by default',ev:both(G('SECURITY_HEADERS'),S('WEB-SECURITY-HEADERS'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'RV.1',title:'Identify and confirm vulnerabilities on an ongoing basis',ev:both(G('VULNERABILITY_AUDIT'),F('findings'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'RV.2',title:'Assess, prioritize, and remediate vulnerabilities',ev:both(F('findings','gate'))},
 {fw:'NIST SP 800-218 SSDF v1.1',id:'RV.3',title:'Analyze vulnerabilities to identify their root causes',ev:both(F('findings')),partial:'Diagnosis maps failures to files and lines; no formal root-cause analysis process.'},
 // ISO/IEC 27001:2022 Annex A
 {fw:'ISO/IEC 27001:2022 Annex A',id:'5.21',title:'Managing information security in the ICT supply chain',ev:both(G('SUPPLY_CHAIN'),F('sbom'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'5.24',title:'Information security incident management planning and preparation',ev:both(F('playbooks'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'5.25',title:'Assessment and decision on information security events',ev:both(G('DETECTION_COVERAGE'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'5.26',title:'Response to information security incidents',ev:both(F('playbooks'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'5.28',title:'Collection of evidence',ev:both(F('signature','audit'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.5',title:'Secure authentication',ev:both(G('AUTH_ENFORCED'),S('AUTH-BRUTE-FORCE','AUTH-SESSION-FORGERY')),auth:true},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.8',title:'Management of technical vulnerabilities',ev:both(G('VULNERABILITY_AUDIT','SAST','SECURITY_SIMULATION'),F('findings'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.9',title:'Configuration management',ev:both(G('SECURE_CONFIG'),F('posture'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.13',title:'Information backup',ev:both(F('backup'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.15',title:'Logging',ev:both(F('audit','events'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.16',title:'Monitoring activities',ev:both(G('DETECTION_COVERAGE'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.25',title:'Secure development life cycle',ev:both(F('gate','digest'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.26',title:'Application security requirements',ev:both(G('AUTH_WIRING','SECURITY_HEADERS'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.28',title:'Secure coding',ev:both(G('SAST','ACCESS_CONTROL'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.29',title:'Security testing in development and acceptance',ev:both(G('SECURITY_SIMULATION','E2E_FLOWS','UNIT_TESTS'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.31',title:'Separation of development, test and production environments',ev:both(F('isolated'))},
 {fw:'ISO/IEC 27001:2022 Annex A',id:'8.32',title:'Change management',ev:both(F('digest','gate'))},
]);
/** Builds the alignment table for one revision. ctx: {gates:[{gate,status}], sim:[{id,status}], flags:Set, auth:boolean} */
export function frameworkAlignment({gates=[],sim=[],flags=new Set(),auth=false}){
 const g=new Map(gates.map(x=>[x.gate,x.status]));const s=new Map(sim.map(x=>[x.id,x.status]));
 return CONTROLS.map(c=>{
  if(c.na)return {framework:c.fw,control:c.id,title:c.title,status:'NOT_APPLICABLE',evidence:[],note:c.na};
  if(c.gap)return {framework:c.fw,control:c.id,title:c.title,status:'GAP',evidence:[],note:c.gap};
  if(c.auth&&!auth)return {framework:c.fw,control:c.id,title:c.title,status:'NOT_APPLICABLE',evidence:[],note:'The app has no sign-in.'};
  const ev=[...c.ev.gates.filter(x=>g.has(x)).map(x=>'gate '+x+': '+g.get(x)),...c.ev.sim.filter(x=>s.has(x)).map(x=>'attack '+x+': '+s.get(x)),...c.ev.flags.filter(f=>flags.has(f)).map(f=>'evidence: '+f)];
  const bad=[...c.ev.gates.filter(x=>g.get(x)==='FAIL'),...c.ev.sim.filter(x=>s.get(x)==='FAIL')];
  const status=!ev.length?'NO_EVIDENCE':bad.length?'FAILING':c.partial?'PARTIAL':'EVIDENCE';
  return {framework:c.fw,control:c.id,title:c.title,status,evidence:ev,note:c.partial||null}});
}
export function alignmentMarkdown(rows,{project,revision}){
 const lines=['# Security framework alignment — '+project+' r'+revision,'',
  '> **This is alignment evidence, not a certification.** It shows which automated checks in this release produce evidence relevant to each control. An accredited assessor must evaluate scope, process and organisational controls before any compliance claim is made.','',
  'Statuses: EVIDENCE (checks ran and passed) · PARTIAL (passed, but coverage is limited — see note) · FAILING · NO_EVIDENCE · GAP (known gap) · NOT_APPLICABLE.',''];
 for(const fw of [...new Set(rows.map(r=>r.framework))]){lines.push('## '+fw,'','| Control | Title | Status | Evidence / note |','|---|---|---|---|');
  for(const r of rows.filter(x=>x.framework===fw))lines.push('| '+r.control+' | '+r.title+' | '+r.status+' | '+[...r.evidence,r.note].filter(Boolean).join('; ').replace(/\|/g,'/')+' |');lines.push('')}
 return lines.join('\n');
}
export function securityReportMarkdown({project,revision,decision,simulation,posture,backups}){
 const L=['# Security report — '+project+' r'+revision,'','Generated by the TCL Engineering Platform security subsystem (v0.186.0).','',
  '## Release decision','',decision.allowed?'**Release allowed** — no open findings of medium severity or above.':'**Release blocked** — '+decision.blockers.length+' open finding(s) of medium severity or above.','',
  'Open findings: '+JSON.stringify(decision.counts.open)+' · triaged: '+decision.counts.triaged,'','## Findings','','| Severity | Status | Source | Rule | Location | Title |','|---|---|---|---|---|---|'];
 for(const f of decision.findings)L.push(`| ${f.severity} | ${f.status} | ${f.source} | ${f.rule} | ${f.file?f.file+(f.line?':'+f.line:''):'—'} | ${f.title.replace(/\|/g,'/')} |`);
 if(simulation?.results?.length){L.push('','## Attack simulation','','| Check | Result | Severity | Evidence |','|---|---|---|---|');
  for(const r of simulation.results)L.push(`| ${r.id} — ${r.title.replace(/\|/g,'/')} | ${r.status} | ${r.severity} | ${(r.evidence||[]).slice(0,2).join('; ').replace(/\|/g,'/')} |`);
  const d=simulation.detection;if(d)L.push('','Detection coverage: '+Math.round((d.coverage?.ratio??0)*100)+'% ('+(d.coverage?.detected||[]).join(', ')+(d.coverage?.missed?.length?'; missed '+d.coverage.missed.join(', '):'')+'), '+d.events+' events, '+(d.alerts||[]).length+' alerts, '+(d.incidents||[]).length+' incidents.')}
 if(posture?.rows?.length){L.push('','## Runtime isolation posture ('+posture.status+')','');for(const r of posture.rows)L.push('- '+r.status+' — '+r.container+': '+r.check+' ('+r.detail+')')}
 if(backups?.length){L.push('','## Database backups','');for(const b of backups.slice(0,5))L.push('- '+b.at+' r'+b.revision+' — '+b.verification?.status+' ('+b.rows+' rows, sha256 '+b.sha256.slice(0,16)+'…)')}
 L.push('','> Automated security testing reduces risk; it does not prove the absence of vulnerabilities. A professional review or penetration test is recommended before handling sensitive or regulated data.');
 return L.join('\n');
}
export const INCIDENT_RUNBOOK=`# Incident response runbook (generated by TCL)

1. **Detect** — Security Center → Detection shows alerts and incidents from the app's security events (sign-in attacks, injection probes, privilege abuse, scanning, error spikes). Use "Collect now" to pull the latest events.
2. **Assess** — open the incident, read its timeline and alerts, and set it to *Investigating*. Record what you know in the notes (every change is written to the tamper-evident log).
3. **Contain** — choose the smallest action that stops the harm:
   - *Revoke all sessions* (type REVOKE SESSIONS) — signs every user out; attackers lose stolen sessions.
   - *Stop the application* — takes it offline (data is kept).
   - *Roll back* to the previous revision if a release introduced the problem.
4. **Recover** — if data was damaged, restore a VERIFIED backup (type RESTORE DATABASE). A safety backup is taken first; schema migrations newer than the backup block the restore.
5. **Close** — set the incident to *Resolved* with a summary; export the signed incident report for your records.
6. **Learn** — add a test or a finding note so the same weakness is caught by the build gates next time.

All actions are local to this computer and are recorded in the Workbench audit log.
`;
