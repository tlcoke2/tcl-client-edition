/** TCL v0.234.0 — Phases 229–230: support bundle and "Ask Claude to diagnose".
 * The support bundle is a redacted Markdown report (no keys, tokens, passwords, user paths or source
 * code) that can be saved, sent with a report, or — after the owner confirms — sent to Claude, which
 * answers with a structured repair plan: likely cause, steps, and the exact commands to run.
 */
import os from 'node:os';
import {redactText} from './phase208-reliability.mjs';
import {ISSUES,classify} from './phase223-issues.mjs';
const hold=(m,c=409)=>Object.assign(new Error(m),{statusCode:c});

export function buildSupportBundle({version,scan,projects=[],errors=[],history=[],ledger=[],platform=process.platform}){
 const L=[];const r=s=>redactText(String(s??''));
 L.push('# TCL Workbench support bundle','',`- Version: v${version}`,`- Created: ${new Date().toISOString()}`,`- System: ${platform} ${os.release()} · Node ${process.versions.node} · ${os.cpus().length} CPU · ${(os.totalmem()/1e9).toFixed(1)} GB RAM`,
  '- Privacy: keys, tokens, passwords, user names in paths and application source code are NOT included.','');
 if(scan){L.push('## Health checks','');for(const c of scan.checks)L.push(`- ${c.status} · ${c.title}: ${r(c.detail)}`);L.push('');
  L.push('## Recognised issues','');if(!scan.issues.length)L.push('- None');for(const i of scan.issues)L.push(`- ${i.code} (${i.severity}) ${i.title}${i.projectTitle?' — project "'+r(i.projectTitle)+'"':''}: ${r(i.evidence).replace(/\n/g,' ').slice(0,300)}`);L.push('')}
 L.push('## Builds','');
 for(const p of projects.slice(0,12)){const last=p.revisions?.at?.(-1);
  L.push(`### ${r(p.title)} (${p.profile})`,`- Job: ${p.job?.kind||'-'} · ${p.job?.status||'-'} · stage ${r(p.job?.stage||'-')}`,`- Revisions: ${p.revisions?.length||0}${last?` · latest r${last.n} ${last.kind} ${last.provider||''}/${last.model||''} → ${last.verification?.status||'-'}`:''}`);
  const failing=(last?.verification?.gates||[]).filter(g=>g.status==='FAIL').map(g=>`  - ${g.gate}: ${r((g.details||[]).join('; ')).slice(0,300)}`);if(failing.length)L.push('- Failing checks:',...failing);
  if(p.checkpoint)L.push(`- Saved progress: ${p.checkpoint.stage}${p.checkpoint.revision?' r'+p.checkpoint.revision:''} (${p.checkpoint.filesDone} files)`);
  const log=(p.job?.log||[]).slice(-15);if(log.length){L.push('- Last log lines:','```');for(const l of log)L.push(`${l.at?.slice(11,19)||''} ${r(l.msg).slice(0,400)}`);L.push('```')}
  L.push('')}
 L.push('## Recent unexpected errors','');if(!errors.length)L.push('- None');for(const e of errors.slice(0,20))L.push(`- ${e.id} ${e.at} ${e.method||''} ${r(e.route||'')}: ${r(e.message).slice(0,300)}`);L.push('');
 L.push('## AI calls with errors (last 15)','');const le=ledger.filter(x=>!x.ok).slice(-15);if(!le.length)L.push('- None');for(const x of le)L.push(`- ${x.at} ${x.task} ${x.provider}/${x.model}: ${r(x.error).slice(0,200)}`);L.push('');
 L.push('## Repair history (last 15)','');if(!history.length)L.push('- None');for(const h of history.slice(0,15))L.push(`- ${h.at} ${h.auto?'auto ':''}${h.fix||''} ${h.code||''} → ${h.status||''} ${r(h.detail||'').slice(0,200)}`);
 return L.join('\n')+'\n';
}

const SYSTEM=`You are the repair assistant built into the TCL Local DevOps Workbench, a Windows 11 + Node.js platform that builds web apps with local Ollama models or Claude, verifies them in Docker Desktop (PostgreSQL, browser tests) and deploys them.
You receive a redacted support bundle. Diagnose the most likely cause of the problems and give the owner a precise repair plan.
Known issue codes you may reference: ${Object.entries(ISSUES).map(([c,i])=>c+' '+i.title).join('; ')}.
The Workbench UI has ONLY these controls — never mention a button, screen or setting that is not in this list:
- Build & Ship → project → "Stop build" (while running); "Resume build" and "Resume with Claude (cloud)" (yellow box, when progress is saved); checkbox "Allow this repair to change tests" (yellow box, repair stage only; owner/admin/approver, typed confirmation ALLOW TEST CHANGES); "Continue the stopped build" / "Review revision plan" with the change-request box; "Approve & resume"; provider/model selectors, "Always use this engine", "Cloud AI keys" (Save/Test/Remove key); repair rounds selector; "What went wrong" box; Diagnostic report on each revision.
- Administration → Repair Center: "Check everything now", "Fix automatically" per issue, "Download repair script (.ps1)", "Download support bundle", "Ask Claude to diagnose", Automatic repair settings, Fix packs ("Load a fix pack", "Check the fix feed", "Apply now"), Repair history.
- Administration → Platform health, Organisations/licence/usage, Support, Extensions, Monitoring & updates, Users and roles.
Facts about repairs: tests produced in the first verified-or-failed revision are LOCKED; repairs that edit them have those edits discarded and are told so; after two test-only attempts the build stops (TCL-E401). Changing a test is only possible with "Allow this repair to change tests" or through a change request.
Rules: prefer fixes inside the Workbench UI (name the exact screen and button from the list above) and PowerShell commands for Windows 11. Never ask for or include secrets. Mark any command that deletes data or changes system settings as risk "caution". If the bundle shows a defect in the Workbench itself, say so and recommend sending the bundle to the publisher for a fix pack.
Answer ONLY with JSON: {"summary":string,"likelyCause":string,"confidence":"low"|"medium"|"high","codes":[string],"steps":[{"title":string,"detail":string,"command":string|null,"risk":"safe"|"caution"}],"needsPublisherFix":boolean}`;

export async function askClaude({gateway,bundle,engine={provider:'anthropic',model:'claude-sonnet-5-5'}}){
 if(!gateway)throw hold('AI gateway unavailable.');
 const user='SUPPORT BUNDLE (redacted):\n\n'+bundle.slice(0,60_000)+'\n\nReturn the JSON repair plan.';
 const out=await gateway.generateJson({provider:engine.provider,model:engine.model,system:SYSTEM,user,task:'repair'});
 const j=out.json||{};const steps=(Array.isArray(j.steps)?j.steps:[]).slice(0,12).map(s=>({title:String(s.title||'').slice(0,160),detail:String(s.detail||'').slice(0,800),
  command:s.command?String(s.command).slice(0,600):null,risk:s.risk==='caution'?'caution':'safe'}));
 return {summary:String(j.summary||'').slice(0,800),likelyCause:String(j.likelyCause||'').slice(0,800),confidence:['low','medium','high'].includes(j.confidence)?j.confidence:'low',
  codes:(Array.isArray(j.codes)?j.codes:[]).filter(c=>ISSUES[c]).slice(0,6),steps,needsPublisherFix:!!j.needsPublisherFix,engine:{provider:out.engine?.provider||engine.provider,model:out.engine?.model||engine.model},usage:out.usage||null};
}
export {classify};
