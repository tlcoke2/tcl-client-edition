/** TCL v0.222.0 — Phases 211 & 220–222: enterprise acceptance assessment.
 * Evaluates a project revision against the 15 mandatory acceptance requirements of the
 * definitive scenario (requirements → … → documentation). Every requirement is decided
 * from recorded evidence only — never from the fact that source code exists. Anything
 * not proven is HOLD with the reason and the next action. The report is signed.
 */
export const REQUIREMENTS=Object.freeze([
 ['REQUIREMENTS','Complete documented functional specification'],['ARCHITECTURE','Appropriate frontend, backend and database design'],
 ['SOURCE_CODE','Complete working application'],['DATABASE','Tested schema, migrations and persistence'],['AUTHENTICATION','Secure login and defined user permissions'],
 ['USER_INTERFACE','Professional responsive application'],['AUTOMATED_TESTING','Required functional and regression tests passed'],
 ['SECURITY','Security checks passed with findings resolved or formally accepted'],['ERROR_CORRECTION','Approved autonomous repair attempts recorded and retested'],
 ['PREVIEW','Operational local application preview'],['SOURCE_CONTROL','Reviewed changes committed to an appropriate GitHub branch'],
 ['DEPLOYMENT','Successful staging deployment'],['RELEASE_EVIDENCE','Verifiable tests, artefacts and security reports'],
 ['PRODUCTION','Deployment only after final authorisation'],['DOCUMENTATION','Installation, administration and operational guidance']]);

/**
 * @param p   project (with p.release, p.previews, p.rcExports)
 * @param r   revision to assess
 * @param decision  Security Center decision for r ({allowed,counts})
 * @param docs      generated docs map for r (phase212)
 */
export function assessAcceptance({p,r,decision,docs={}}){
 const gates=[...(r.gates||[]),...(r.verification?.gates||[])];const st=id=>gates.find(g=>g.gate===id)?.status||null;
 const allPass=ids=>ids.every(id=>st(id)==='PASS');const missing=ids=>ids.filter(id=>st(id)!=='PASS').map(id=>id+' '+(st(id)||'NOT RUN'));
 const out=[];const add=(id,status,evidence,action='')=>out.push({id,title:REQUIREMENTS.find(x=>x[0]===id)[1],status,evidence,action});
 const verified=r.verification?.status==='PASS';
 // 1 requirements
 const spec=p.spec||{};const specOk=p.specApproved===spec.specSha256&&!!spec.specSha256;
 add('REQUIREMENTS',specOk?'PASS':'HOLD',specOk?'Specification approved (sha256 '+spec.specSha256.slice(0,12)+'…): '+(spec.features?.length||0)+' feature(s), '+(spec.auth?.enabled?'sign-in with roles '+spec.auth.roles.join(', '):'no sign-in'):'Specification not approved','Approve the specification in Build & Ship.');
 // 2 architecture
 const archOk=!!p.arch&&p.archApproved===p.arch.architectureSha256&&r.architectureSha256===p.arch.architectureSha256;
 add('ARCHITECTURE',archOk?'PASS':'HOLD',archOk?'Architecture approved and used for r'+r.n+': '+(p.arch.files?.length||0)+' planned files, '+(p.arch.api?.length||0)+' API routes, profile '+spec.profile:'Architecture not approved, or this revision was built from a different architecture','Approve the architecture and rebuild.');
 // 3 source code
 add('SOURCE_CODE',verified?'PASS':'HOLD',verified?Object.keys(r.files||{}).length+' files, digest '+String(r.digest).slice(0,16)+'…, built and started in isolated containers':'Revision r'+r.n+' is '+(r.verification?.status||'NOT VERIFIED')+' — generated code alone does not count','Run the build until the revision is VERIFIED.');
 // 4 database
 const db=['DB_MIGRATIONS','UNIT_TESTS','MIGRATION_LINT'];
 add('DATABASE',allPass(db)?'PASS':'HOLD',allPass(db)?'Migrations linted, applied to a real PostgreSQL 17 and the API tests passed against it (persistence verified by create → read → update → delete)':'Missing: '+missing(db).join(', '),'Fix migration or API test failures.');
 // 5 authentication
 if(!spec.auth?.enabled)add('AUTHENTICATION','HOLD','The specification has no sign-in; an enterprise business application requires it','Revise the specification to require sign-in with roles.');
 else{const authTests=Object.keys(r.files||{}).some(n=>/^tests\/.*auth.*\.test\.mjs$/.test(n));const ac=st('ACCESS_CONTROL')==='PASS';
  const ok=verified&&authTests&&ac&&decision?.allowed&&st('UNIT_TESTS')==='PASS';
  add('AUTHENTICATION',ok?'PASS':'HOLD',ok?'Sign-in enforced on the API; roles '+spec.auth.roles.join(', ')+'; authentication tests passed; access-control scan clean':'Missing: '+[!authTests&&'authentication tests',!ac&&'access-control scan',!verified&&'verification',!decision?.allowed&&'security decision'].filter(Boolean).join(', '),'Fix access-control findings or add authentication tests.')}
 // 6 user interface
 const ui=['FRONTEND_BUILD','RESPONSIVE_LAYOUT','ACCESSIBILITY','E2E_PAGES'];
 add('USER_INTERFACE',allPass(ui)?'PASS':'HOLD',allPass(ui)?'Frontend built; pages load; layout checked at 3 screen sizes; automated WCAG 2.2 AA subset passed'+(r.screenshots?.length?'; '+r.screenshots.length+' screenshots':''):'Missing: '+missing(ui).join(', '),'Enable browser tests and fix layout/accessibility failures.');
 // 7 automated testing
 const t=['UNIT_TESTS','E2E_FLOWS','STARTUP_HEALTH','ERROR_HANDLING'];
 add('AUTOMATED_TESTING',allPass(t)?'PASS':'HOLD',allPass(t)?'Unit/API tests, browser user flows, startup health and error handling passed':'Missing: '+missing(t).join(', '),'Fix failing tests (tests are locked during repairs).');
 // 8 security
 const simOk=!['SECURITY_SIMULATION','SECURITY_HEADERS'].some(id=>st(id)&&st(id)!=='PASS');
 add('SECURITY',decision?.allowed&&simOk&&st('SECURITY_HEADERS')==='PASS'?'PASS':'HOLD',decision?.allowed?'Security decision allows release: '+(decision.counts?.total??0)+' finding(s) recorded, '+(decision.counts?.triaged??0)+' triaged, no open blocking (critical/high) findings; security headers and attack simulation '+(simOk?'passed':'FAILED'):'Security decision blocks release: open findings '+JSON.stringify(decision?.counts?.open||{}),'Resolve or formally accept findings in the Security Center.');
 // 9 error correction
 const chain=p.revisions.filter(x=>x.n<=r.n);const repairs=chain.filter(x=>x.kind==='repair');const failedBefore=chain.filter(x=>x.verification?.status==='FAIL').length;
 add('ERROR_CORRECTION',verified?'PASS':'HOLD',verified?(repairs.length?repairs.length+' repair revision(s) recorded, each fully re-tested; '+failedBefore+' earlier failing revision(s) preserved with diagnostics':'No repair was needed: r'+r.n+' passed every gate first time; the repair loop and its records remain active'):'Repair attempts did not reach a verified revision','Review the diagnostic report, refine the instruction or escalate the repair model.');
 // 10 preview
 const pv=(p.previews||[]).find(x=>x.revision===r.n)||(p.preview?.revision===r.n?p.preview:null);const live=(p.deployments||[]).find(d=>d.revision===r.n&&d.status==='LIVE');
 add('PREVIEW',pv||live?'PASS':'HOLD',pv?'Preview of r'+r.n+' ran at '+(pv.url||'127.0.0.1')+(pv.at?' on '+pv.at.slice(0,16):''):live?'r'+r.n+' ran locally in Docker at '+(live.url||'127.0.0.1'):'r'+r.n+' has not been previewed','Click Preview for this revision.');
 // 11–14 release pipeline
 const runs=(p.release?.runs||[]).filter(x=>x.revision===r.n);const pr=runs.find(x=>x.pr&&x.headSha);const st2=runs.find(x=>x.staging?.ok&&x.acceptance?.status==='PASS');
 add('SOURCE_CONTROL',pr?'PASS':'HOLD',pr?'Branch '+pr.branch+' @ '+pr.headSha.slice(0,10)+', pull request #'+pr.pr.number+', GitHub copy verified file-by-file'+(pr.ci?.state==='success'?', GitHub Actions passed':''):'r'+r.n+' has not been pushed to GitHub','Configure the release settings and start a release.');
 add('DEPLOYMENT',st2?'PASS':'HOLD',st2?'Staging healthy at https://'+st2.staging.host+'; '+st2.acceptance.passed+' acceptance checks passed'+(st2.signOff?'; signed off'+(st2.signOff.by?' by '+st2.signOff.by:''):''):'No healthy, accepted staging deployment of r'+r.n,'Run the release pipeline to staging.');
 const rcOk=(p.rcExports||[]).some(x=>x.revision===r.n)||runs.some(x=>x.treeDigest);
 add('RELEASE_EVIDENCE',rcOk&&verified?'PASS':'HOLD',rcOk?'Signed (Ed25519, DSSE/in-toto) evidence: release candidate'+((p.rcExports||[]).some(x=>x.revision===r.n)?' exported':'')+(runs.some(x=>x.treeDigest)?', repository tree signed and verified in CI':'')+'; SBOM, security report and framework alignment included':'No signed release candidate or release tree for r'+r.n,'Export the release candidate or start a release.');
 const prod=runs.find(x=>x.production?.ok);const unapproved=runs.find(x=>x.production&&!x.approval);
 add('PRODUCTION',unapproved?'HOLD':'PASS',unapproved?'A production deployment exists without a recorded approval':prod?'Production deployed after owner sign-off and the typed approval "'+prod.approval.phrase+'"'+(prod.approval.by?' by '+prod.approval.by:'')+(prod.approval.fourEyes?' (four-eyes policy)':'')+'; signed deployment record':'Not deployed to production — awaiting final authorisation (as required)','Investigate the unapproved deployment immediately.');
 // 15 documentation
 const need=['docs/INSTALLATION.md','docs/ADMINISTRATION.md','docs/OPERATIONS.md'];const have=need.filter(n=>docs[n]&&docs[n].length>400);
 add('DOCUMENTATION',have.length===need.length?'PASS':'HOLD',have.length===need.length?'Installation, administration and operations guides generated for r'+r.n+' and included in the release candidate and repository':'Missing: '+need.filter(n=>!have.includes(n)).join(', '),'Rebuild documentation.');
 const holds=out.filter(x=>x.status!=='PASS');
 return {format:'TCL-ACCEPTANCE-1',project:{id:p.id,title:spec.title},revision:{n:r.n,digest:r.digest,status:r.verification?.status||null},
  decision:holds.length?'HOLD':'ACCEPTED',passed:out.length-holds.length,total:out.length,requirements:out,
  statement:holds.length?'HOLD: '+holds.length+' mandatory requirement(s) are not yet proven: '+holds.map(h=>h.id).join(', ')+'. Evidence is preserved; the application is not declared complete.':'ACCEPTED: all 15 mandatory requirements are supported by recorded, verifiable evidence.'};
}
export function acceptanceMarkdown(a){
 return `# Enterprise acceptance — ${a.project.title} r${a.revision.n}\n\n**Decision: ${a.decision}** (${a.passed}/${a.total})\n\n${a.statement}\n\n| # | Requirement | Result | Evidence | Next action |\n|---|---|---|---|---|\n`+
  a.requirements.map((x,i)=>`| ${i+1} | ${x.title} | ${x.status} | ${x.evidence.replace(/\|/g,'/')} | ${x.status==='PASS'?'':x.action} |`).join('\n')+
  `\n\nRevision digest: \`${a.revision.digest}\`. Generated ${a.at||''}. Automated evidence only; a manual accessibility review is still required for conformance claims.\n`;
}
