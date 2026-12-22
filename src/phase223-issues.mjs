/** TCL v0.234.0 — Phase 223: known-issue catalogue and error classifier.
 * Every problem the platform can recognise has a stable code (TCL-Exxx), a plain-English cause,
 * an optional safe automatic fix, and guided steps with the exact commands or files to use.
 * classify() maps any error text, build log or diagnostic to these codes.
 */
export const ISSUES={
 'TCL-E101':{title:'Docker is not running',area:'environment',severity:'high',
  cause:'Builds, verification and previews run inside Docker Desktop, and the Docker engine is not reachable.',
  match:[/docker.*(?:not running|cannot connect|is the docker daemon running|pipe[\\/]+docker_engine|error during connect)/i,/Docker (?:is )?unavailable/i,/error during connect.*docker|[\\/]pipe[\\/]+docker_engine|docker daemon is not running/i],
  autoFix:'start-docker',
  steps:[{text:'Start Docker Desktop (or let the Workbench start it with "Fix automatically").',command:'Start-Process "$Env:ProgramFiles\\Docker\\Docker\\Docker Desktop.exe"'},
   {text:'Wait until Docker reports a server version (about 30–90 seconds).',command:'docker version --format "{{.Server.Version}}"'},
   {text:'If Docker Desktop will not start, restart the WSL engine, then start Docker Desktop again.',command:'wsl --shutdown'}]},
 'TCL-E102':{title:'Ollama is not running',area:'ai',severity:'medium',
  cause:'Local AI models are served by Ollama on http://127.0.0.1:11434 and it is not answering.',
  match:[/ollama.*(?:not running|unreachable|ECONNREFUSED)|127\.0\.0\.1:11434.*(?:refused|ECONNREFUSED)/i],
  autoFix:'start-ollama',
  steps:[{text:'Start Ollama (or use "Fix automatically").',command:'Start-Process "$Env:LOCALAPPDATA\\Programs\\Ollama\\ollama app.exe"'},
   {text:'Check that it answers.',command:'Invoke-RestMethod http://127.0.0.1:11434/api/tags | Select-Object -ExpandProperty models | Select-Object name'},
   {text:'Not installed? Install it.',command:'winget install --id Ollama.Ollama -e'}]},
 'TCL-E103':{title:'A local model is missing',area:'ai',severity:'medium',
  cause:'The build plan uses an Ollama model that is not downloaded on this computer.',
  match:[/model ['"]?([\w.:/-]+)['"]? (?:not found|is not installed)|pull the model|not installed in Ollama/i],
  autoFix:'pull-model',
  steps:[{text:'Download the model (or use "Fix automatically", which downloads it through Ollama).',command:'ollama pull {model}'},{text:'Confirm it is listed.',command:'ollama list'}]},
 'TCL-E104':{title:'The local model stopped responding',area:'ai',severity:'high',
  cause:'Ollama sent nothing for a long time. The model is usually too large for this computer\'s memory or GPU, or another heavy app is using them.',
  match:[/Local Ollama sent nothing for \d+ minutes/i,/(?:local )?model (?:stalled|stopped responding)/i],
  autoFix:'resume-cloud',
  steps:[{text:'Resume the build on Claude: Build & Ship → your project → "Resume with Claude (cloud)" (or enable automatic repair with cloud pre-approval in Repair Center).'},
   {text:'Or stay local with a smaller model (about 2 GB, much faster on most PCs), then choose it in the plan and click "Resume build".',command:'ollama pull qwen2.5-coder:3b'},
   {text:'Close other heavy applications (browsers with many tabs, games, video editors) before building locally.'}]},
 'TCL-E105':{title:'The local model is too slow',area:'ai',severity:'medium',
  cause:'Generation runs below 3 tokens per second, so a build would take hours.',
  match:[/\(\s*[0-2](?:\.\d)? tok\/s\)/],
  autoFix:null,
  steps:[{text:'Use Claude Sonnet 5.5 for building: Build & Ship → Build with AI → choose anthropic / claude-sonnet-5-5 → "Always use this engine".'},
   {text:'Or try a smaller local model.',command:'ollama pull qwen2.5-coder:3b'}]},
 'TCL-E201':{title:'The cloud AI key is missing or rejected',area:'ai',severity:'high',
  cause:'Anthropic or OpenAI refused the stored key (HTTP 401/403), or no key is stored.',
  match:[/authentication failed; check the stored key|rejected the key|HTTP 40[13]\b.*(?:anthropic|openai)|No .*API key is configured|has no stored key/i],
  autoFix:null,
  steps:[{text:'Create a new key at platform.claude.com → Settings → API keys → Create key (the key starts with sk-ant- and is shown once).'},
   {text:'Paste it in Build & Ship → Build with AI → Cloud AI keys → Save key. The Workbench tests it immediately.'}]},
 'TCL-E202':{title:'Cloud usage limit or billing problem',area:'ai',severity:'medium',
  cause:'The provider returned HTTP 429: a rate limit, spending limit or missing credit.',
  match:[/rate or billing limit|HTTP 429|credit balance/i],autoFix:'resume-later',
  steps:[{text:'Check credits and limits in the Claude Console (platform.claude.com → Settings → Billing / Limits).'},{text:'Resume the build after a few minutes, or let automatic repair resume it.'}]},
 'TCL-E203':{title:'The cloud model is temporarily overloaded',area:'ai',severity:'low',
  cause:'The provider is busy (HTTP 529/503) or the stream was interrupted.',
  match:[/temporarily overloaded|HTTP 5(?:29|03)|stream was interrupted|ETIMEDOUT|ECONNRESET|socket hang up|fetch failed/i],autoFix:'resume-later',
  steps:[{text:'Nothing is wrong on your PC. Resume in a few minutes — automatic repair does this for you when enabled.'}]},
 'TCL-E204':{title:'The cloud API rejected the request',area:'ai',severity:'high',
  cause:'The provider refused the request format (HTTP 400). This normally needs a Workbench fix.',
  match:[/API returned HTTP 400/i],autoFix:'check-fixes',
  steps:[{text:'Open Repair Center → "Check for fixes" or apply the fix pack you received.'},{text:'Create a support bundle (Repair Center → Support bundle) and send it with your report — it contains the provider\'s exact reason, with secrets removed.'}]},
 'TCL-E205':{title:'The AI answer was too long',area:'ai',severity:'medium',
  cause:'The model reached its output limit before finishing all files.',
  match:[/output (?:was truncated|reached its length limit)|kept reaching its length limit|used its whole output allowance/i],autoFix:'resume-cloud',
  steps:[{text:'Resume the build — complete files are kept and only the rest is requested.'},{text:'If it repeats, split the change request into smaller steps (one feature per request) and use Claude Sonnet 5.5.'}]},
 'TCL-E206':{title:'A credential was found in what would be sent',area:'security',severity:'medium',
  cause:'The outbound secret screen found something that looks like a password or key in the brief, specification or change request, so nothing was sent.',
  match:[/Outbound secret screen HOLD/i],autoFix:null,
  steps:[{text:'Look at the masked value in the message (for example "found password = Ad…23") and remove it from the brief, specification or change request.'},{text:'Store real secrets in Settings → Deploy keys or as environment variables — never in the brief.'}]},
 'TCL-E207':{title:'A build is waiting for an approval or a change request',area:'build',severity:'low',
  cause:'The build plan needs an approval, a change description, or the plan expired.',
  match:[/Describe the change you want|plan (?:has )?expired|Approve the (?:specification|architecture) before/i],autoFix:null,
  steps:[{text:'Type the change in the change-request box, or leave it empty and click "Continue the stopped build" to resume.'},{text:'Plans expire after 15 minutes — click the plan button again to refresh it.'}]},
 'TCL-E208':{title:'Your cloud spending limit was reached',area:'ai',severity:'low',
  cause:'A daily, monthly or per-project cloud limit you set in AI routing settings was reached, so the Workbench did not send the request. Nothing was charged for it.',
  match:[/Cloud spending limit reached/i],autoFix:'resume-local',
  steps:[{text:'Resume the build with a local model (free): Repair Center → Fix, or "Continue the stopped build" and choose an Ollama model. Automatic repair does this for you when it is on.'},
   {text:'Or raise the limit: Build & Ship → AI routing → Spending limits. The spend meter there shows today, this month and each project.'}]},
 'TCL-E301':{title:'Workbench program files were changed or are missing',area:'program',severity:'high',
  cause:'Installed program files no longer match the signed program manifest (edited, partly copied, or removed).',
  match:[/Program integrity:? (?:CHANGED|FAIL)|does not match accepted v/i],autoFix:'restore-program',
  steps:[{text:'Use "Fix automatically": the Workbench restores each file from a verified backup copy whose SHA-256 matches the manifest.'},
   {text:'If no verified copy exists, re-run the installer of your current version from its extracted folder.',command:'cd "<extracted folder>"; .\\Install-v{version}-Upgrade.cmd'}]},
 'TCL-E302':{title:'A job was left running or interrupted',area:'build',severity:'medium',
  cause:'The Workbench was closed or restarted while a build was running.',
  match:[/Workbench restarted during this job/i],autoFix:'resume-later',
  steps:[{text:'Open the project and click "Continue the stopped build" — saved progress is kept.'}]},
 'TCL-E303':{title:'Leftover verification containers',area:'environment',severity:'low',
  cause:'Stopped TCL build/verification containers or networks were left behind and use disk space.',
  match:[/Conflict\. The container name "\/?tcl-|network with name tcl-.* already exists/i],autoFix:'clean-containers',
  steps:[{text:'Use "Fix automatically" (removes only stopped tcl-build/tcl-vdb/tcl-install containers and unused tcl-vnet networks).'},
   {text:'Manual equivalent:',command:'docker ps -a --filter "name=tcl-" --filter "status=exited" -q | ForEach-Object { docker rm $_ }'}]},
 'TCL-E304':{title:'A port is already in use',area:'environment',severity:'medium',
  cause:'Another program is using a port the Workbench or a preview needs.',
  match:[/EADDRINUSE|address already in use|port is already allocated/i],autoFix:null,
  steps:[{text:'Find the program using the port (replace 5100 with the port in the message).',command:'Get-NetTCPConnection -LocalPort 5100 -State Listen | Select-Object OwningProcess | ForEach-Object { Get-Process -Id $_.OwningProcess }'},
   {text:'Stop it if it is safe to do so (replace 1234 with the process ID shown).',command:'Stop-Process -Id 1234'}]},
 'TCL-E305':{title:'Disk space is low',area:'environment',severity:'high',
  cause:'Less than 5 GB is free on the Workbench drive; Docker images and builds need space.',
  match:[/ENOSPC|no space left on device|Free disk.*LOW/i],autoFix:'clean-containers',
  steps:[{text:'Remove leftover TCL containers ("Fix automatically").'},{text:'Remove unused Docker build cache (safe; it is rebuilt when needed).',command:'docker builder prune -f'},{text:'Empty the Recycle Bin and remove large unused files.'}]},
 'TCL-E306':{title:'Node.js is too old',area:'environment',severity:'high',
  cause:'The Workbench needs Node.js 22 or newer.',match:[/Node(?:\.js)? (?:2[01]|1\d)\.\d|requires Node(?:\.js)? 22/i],autoFix:null,
  steps:[{text:'Install the current Node.js LTS, then reopen PowerShell.',command:'winget install --id OpenJS.NodeJS.LTS -e'},{text:'Check the version.',command:'node --version'}]},
 'TCL-E307':{title:'The package registry cannot be reached',area:'environment',severity:'medium',
  cause:'npm (or pip) could not download packages for the generated app.',
  match:[/ENOTFOUND registry|npm ERR! network|EAI_AGAIN|registry\.npmjs\.org.*(?:timed out|refused)/i],autoFix:'resume-later',
  steps:[{text:'Check the connection to the registry.',command:'npm ping'},{text:'If you use a proxy, configure npm for it.',command:'npm config set proxy http://proxy.example:8080'}]},
 'TCL-E401':{title:'A repair tried to change the tests',area:'build',severity:'medium',
  cause:'Repairs must fix the code, not weaken its tests; the model\'s attempt was refused.',
  match:[/Test-lock HOLD|keeps trying to change the tests|Discarded proposed edits to locked tests/i],autoFix:'resume-cloud',
  steps:[{text:'Open the latest revision\'s Diagnostic report and read what the failing test expects (fields, route, message). Since v0.234.1 the repair model sees the locked test and is told when its test edits are discarded.'},
   {text:'Resume the repair with a stronger model: Build & Ship → your project → "Resume with Claude (cloud)" → "Approve & resume".'},
   {text:'Only if the test contradicts your requirements: tick "Allow this repair to change tests" in the yellow box (owner/admin/approver, type ALLOW TEST CHANGES), or describe the corrected behaviour in a change request.'}]},
 'TCL-E402':{title:'Generated app has dependency or import problems',area:'build',severity:'medium',
  cause:'The app imports a package that is not declared, or declares one that is not allowed.',
  match:[/DECLARED_IMPORTS|DEPENDENCY_POLICY/],autoFix:'resume-cloud',
  steps:[{text:'Resume the build: the platform auto-fix declares approved packages and the repair round fixes the rest.'},{text:'To allow an extra package, add it in Settings → Package policy.'}]},
 'TCL-E403':{title:'Generated app failed its checks',area:'build',severity:'medium',
  cause:'One or more verification gates failed and the repair budget was used up.',
  match:[/Unresolved failures after \d+ attempt/i,/(?:UNIT_TESTS|E2E_FLOWS|STARTUP_HEALTH|FRONTEND_BUILD|DB_MIGRATIONS)\b.*FAIL/],autoFix:'resume-cloud',
  steps:[{text:'Resume: the repair continues from the last revision (Claude is recommended for difficult failures).'},{text:'Open the Diagnostic report on the project for the exact failing check.'}]},
 'TCL-E501':{title:'An encrypted key cannot be opened',area:'security',severity:'high',
  cause:'A Windows-encrypted (DPAPI) key can only be opened by the same Windows user on the same PC.',
  match:[/DPAPI|could not (?:decrypt|unprotect)|Key not valid for use in specified state/i],autoFix:null,
  steps:[{text:'Run the Workbench as the same Windows user that set it up.'},{text:'Moved to a new PC or user? Restore with your recovery kit.',command:'node Restore-TCL-Workbench.mjs --help'}]},
 'TCL-E502':{title:'The audit trail failed its integrity check',area:'security',severity:'high',
  cause:'The tamper-evident audit chain does not verify; a record was changed or removed.',
  match:[/audit chain (?:broken|invalid)|AUDIT_CHAIN.*FAIL/i],autoFix:null,
  steps:[{text:'Do not edit .private files. Create a support bundle and keep a copy of .private\\audit for investigation.'},{text:'Restore the last good Workbench backup if the change was not yours.',command:'node Restore-TCL-Workbench.mjs --help'}]},
 'TCL-E900':{title:'Unrecognised error',area:'other',severity:'medium',
  cause:'The platform does not recognise this error yet.',match:[],autoFix:'ask-claude',
  steps:[{text:'Use "Ask Claude to diagnose" in Repair Center (sends the redacted support bundle, after you confirm) for a step-by-step fix with commands.'},{text:'Or create a support bundle and send it with your report.'}]}
};
export const AUTO_FIX_SAFE=new Set(['clean-containers','restore-program','pull-model','start-docker','start-ollama']);

/** Returns the issue codes matching a piece of text (most specific first). */
export function classify(text){
 const t=String(text||'');const out=[];
 for(const [code,i] of Object.entries(ISSUES))if(i.match.some(re=>re.test(t)))out.push(code);
 return out;
}
/** Classifies a failed build: its last log lines and the latest diagnostic. */
export function classifyBuild(p){
 if(!p?.job||!['FAILED','INTERRUPTED','HOLD'].includes(p.job.status))return null;
 const tail=(p.job.log||[]).slice(-12).map(l=>l.msg).join('\n');
 const last=p.revisions?.at?.(-1);const diag=last&&last.verification?.status!=='PASS'?JSON.stringify((last.verification?.gates||[]).filter(g=>g.status==='FAIL').map(g=>g.gate+' FAIL '+(g.details||[]).join(' '))):'';
 const codes=classify(tail);const codes2=classify(diag+' '+(last?.diagnostic?JSON.stringify(last.diagnostic):''));
 const all=[...new Set([...codes,...codes2])];
 if(p.job.status==='INTERRUPTED'&&!all.includes('TCL-E302'))all.unshift('TCL-E302');
 return {codes:all.length?all:['TCL-E900'],evidence:tail.slice(-1200)};
}
export function modelFrom(text){const m=String(text||'').match(/model ['"]?([\w.:/-]+)['"]? (?:not found|is not installed)|running ([\w.:/-]+)\./i);return m?(m[1]||m[2]):null}

/** Plain-text instructions for an issue, with commands filled in. */
export function instructions(code,ctx={}){
 const i=ISSUES[code]||ISSUES['TCL-E900'];
 const fill=s=>String(s||'').replace(/\{model\}/g,ctx.model||'qwen2.5-coder:7b').replace(/\{version\}/g,ctx.version||'');
 return {code,title:i.title,cause:i.cause,severity:i.severity,area:i.area,autoFix:i.autoFix,
  steps:i.steps.map((s,n)=>({n:n+1,text:fill(s.text),command:s.command?fill(s.command):null}))};
}
/** A PowerShell script that walks through the guided commands (each step confirmed by the user). */
export function repairScript(code,ctx={}){
 const ins=instructions(code,ctx);const q=s=>"'"+String(s).replace(/'/g,"''")+"'";
 const lines=['# TCL Workbench repair script — '+code+': '+ins.title,'# Generated '+new Date().toISOString().slice(0,10)+'. Review each command; you are asked before each one runs.',
  '$ErrorActionPreference = "Continue"','Write-Host '+q(ins.title)+' -ForegroundColor Cyan','Write-Host '+q('Cause: '+ins.cause),''];
 for(const s of ins.steps){lines.push('Write-Host '+q('Step '+s.n+': '+s.text)+' -ForegroundColor Yellow');
  if(s.command&&!/[<>]/.test(s.command.replace(/\{\{[^}]*\}\}/g,''))){lines.push('$answer = Read-Host '+q('Run: '+s.command+'   [y/N]'),"if ($answer -eq 'y') { "+s.command+' }')}
  else if(s.command)lines.push('Write-Host '+q('Edit and run yourself: '+s.command));
  lines.push('')}
 lines.push("Write-Host 'Done. Open Repair Center and click Re-check.' -ForegroundColor Green");
 return lines.join('\r\n')+'\r\n';
}
