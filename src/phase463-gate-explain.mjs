/** TCL v0.474.0 — Phases 463–466: build-gate explainer.
 *
 * Every verification gate can now explain itself. Given a gate id and its status, this returns in plain
 * English what the gate checks, what that status means, and the one concrete next step — so a build that
 * stops at (say) BROWSER_TESTS HOLD says WHY it held and what to do, instead of leaving you to ask.
 *
 * Pure and fully tested. The catalog is static text; explainGate/explainVerify derive the per-status
 * guidance from it. The raw gate `details` (specific failing files/endpoints) are shown alongside by the
 * UI — this layer adds the human context, not a replacement for the specifics.
 */
const GATE_CATALOG={
 DEPENDENCIES:{title:'Dependencies install',checks:'that every package the app declares installs cleanly and its lockfile is consistent.',
  fail:'A package failed to install or the lockfile is out of sync. Rebuild after correcting the dependency list — the build advisor can regenerate a clean lockfile.'},
 VULNERABILITY_AUDIT:{title:'Dependency vulnerability audit',checks:'the installed packages against known-vulnerability advisories.',
  fail:'One or more dependencies have known vulnerabilities. Rebuild to pull in safe fixes, or open the dependency findings to see which package and the upgrade that resolves it.'},
 SUPPLY_CHAIN:{title:'Supply-chain safety',checks:'that packages come from trusted sources and run no unexpected install scripts.',
  fail:'A package tried to run an install script or came from an untrusted source. Remove or replace that dependency and rebuild.'},
 FRONTEND_BUILD:{title:'Frontend build',checks:'that the site\'s front-end compiles and bundles without errors.',
  fail:'The front-end failed to build — usually a syntax or import error (the detail shows where). The repair step or a stronger engine normally clears this on rebuild.'},
 DB_MIGRATIONS:{title:'Database migrations',checks:'that the schema and migrations apply cleanly to a fresh database.',
  fail:'A migration failed to apply (the detail shows which). Fix the schema or migration and rebuild.'},
 CONTAINER_SYNTAX:{title:'Container definition',checks:'that the app\'s container definition is valid and builds.',
  fail:'The container definition is invalid. The platform generates this, so this is rare — rebuild, and if it persists, let a stronger engine regenerate it.'},
 UNIT_TESTS:{title:'Unit tests',checks:'that the app\'s own unit tests pass.',
  fail:'A unit test failed (the detail shows which). The repair step or a stronger engine usually fixes it on rebuild.'},
 STARTUP_HEALTH:{title:'Startup health',checks:'that the app boots and its /health endpoint returns 200.',
  fail:'The app did not start cleanly. The detail shows the tail of the startup log — most often a missing environment variable or a crash on boot.'},
 PAGES_LOAD:{title:'Pages load',checks:'that every page and asset loads over HTTP without errors.',
  fail:'A page or asset failed to load (the detail lists which) — often a broken link or a missing file. Rebuild after fixing the reference.'},
 SECURITY_HEADERS:{title:'Security headers',checks:'that responses carry the expected security headers (Content-Security-Policy, nosniff, frame options).',
  fail:'Required security headers are missing (the detail lists which). The generated server normally sets these — rebuild, or add them if you edited the server.'},
 ERROR_HANDLING:{title:'Error handling',checks:'that the app returns clean error responses instead of crashing or leaking internal details.',
  fail:'An error path crashed or leaked internals (e.g. a stack trace). Fix the handler so it returns a clean error, and rebuild.'},
 API_COVERAGE:{title:'API coverage',checks:'that every endpoint the plan promised actually responds.',
  fail:'A planned endpoint is missing or broken (the detail names it). Rebuild so the engine implements it, or adjust the plan if it is no longer needed.'},
 AUTH_ENFORCED:{title:'Authentication enforced',checks:'that protected endpoints reject requests with no session and reject bad credentials.',
  fail:'An endpoint that should require sign-in answered without one (the detail names it). The auth check needs to cover that route — rebuild so it is enforced.'},
 BROWSER_TESTS:{title:'Browser tests',checks:'that the site works in a real headless browser — pages render and key interactions succeed with no console errors.',
  hold:'The browser checks could not complete. The usual cause is that the browser-test image is not installed on this PC. Open Build & Ship → settings and use "Install browser test image" (the platform downloads it for you), then re-verify. If you do not need browser tests, switch "Browser testing" off there instead and this becomes a non-blocking warning. If the browser did run but a page errored, the detail shows what failed.',
  fail:'A page failed in the browser — the detail shows the console error or the interaction that did not work. Fix it (or let the repair step try) and rebuild.',
  warn:'Browser testing is switched off in AI settings, so this was skipped and recorded in the evidence. Turn it on for full end-to-end coverage.'},
 SECURITY_SIMULATION:{title:'Security simulation',checks:'a sandboxed attack simulation against the running app.',
  warn:'The attack simulation is switched off in AI settings, so this was skipped and recorded in the evidence. Turn it on for attack-level coverage.',
  hold:'The simulation could not run because its sandbox/browser was unavailable. Enable the browser sandbox and re-verify.'},
};
const GENERIC={title:null,checks:'part of the build verification.',fail:'This check did not pass. Review the detail shown and rebuild.',hold:'This check is waiting — review the detail shown.'};

/** Explain one gate result. Pure. */
export function explainGate({gate,status,details}={}){
 const info=GATE_CATALOG[gate]||GENERIC;
 const s=String(status||'').toUpperCase();
 let meaning;
 if(s==='PASS')meaning='Passed.';
 else if(s==='HOLD')meaning=info.hold||info.fail||GENERIC.hold;
 else if(s==='FAIL')meaning=info.fail||info.hold||GENERIC.fail;
 else if(s==='WARN')meaning=info.warn||info.hold||GENERIC.fail;
 else meaning=info.fail||GENERIC.fail;
 return {gate,status:s,title:info.title||String(gate||'').replaceAll('_',' ').toLowerCase(),
  whatItChecks:info.checks||GENERIC.checks,meaning,
  detail:Array.isArray(details)?details.slice(0,8):(details?[String(details)]:[])};
}

/** The whole catalog, for a UI that renders per-gate and wants the text locally. */
export function gateGuide(){return GATE_CATALOG;}

/** Explain a full set of gate results → counts, what's blocking, warnings, and the top next step. Pure. */
export function explainVerify(gates=[]){
 const list=Array.isArray(gates)?gates:[];
 const counts={pass:0,hold:0,fail:0,warn:0};
 for(const g of list){const s=String(g.status||'').toLowerCase();if(counts[s]!=null)counts[s]++;}
 const blocking=list.filter(g=>['HOLD','FAIL'].includes(String(g.status||'').toUpperCase())).map(explainGate);
 const warnings=list.filter(g=>String(g.status||'').toUpperCase()==='WARN').map(explainGate);
 let headline;
 if(!list.length)headline='No verification results yet.';
 else if(!blocking.length&&!warnings.length)headline='All '+counts.pass+' checks passed.';
 else if(blocking.length)headline=counts.pass+' of '+list.length+' checks passed; '+blocking.length+' need'+(blocking.length===1?'s':'')+' attention ('+blocking.map(b=>b.title).join(', ')+').';
 else headline=counts.pass+' of '+list.length+' checks passed; '+warnings.length+' skipped.';
 return {counts,blocking,warnings,headline,topAction:(blocking[0]||warnings[0])?.meaning||null};
}
