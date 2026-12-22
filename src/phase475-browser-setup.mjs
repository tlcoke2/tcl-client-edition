/** TCL v0.486.0 — Phases 475–478: browser-test setup.
 *
 * When a build stops at BROWSER_TESTS HOLD the usual cause is that the Playwright browser-test image is
 * not installed on this machine — but until now there was no way to see that or to fix it from the app.
 * This exposes the browser-test readiness and a one-click install (the platform pulls the image itself),
 * and makes clear the alternative: switch browser testing off to verify with a warning instead of a hold.
 *
 * phase174-e2e (and its Docker/runtime chain) is loaded lazily inside the functions, so importing this
 * module adds nothing to server boot — the heavy e2e stack still loads only when a ship action needs it.
 * Pure over an injected `exec` (the Docker runner); the live `docker pull` runs only where Docker exists.
 */
const clip=(s,n)=>String(s??'').slice(0,n);
async function e2e(){return import('./phase174-e2e.mjs');}
/** The pinned browser-test image tag, resolved lazily from phase174-e2e (single source of truth). */
export async function playwrightImage(){return (await e2e()).PLAYWRIGHT_IMAGE;}

/** UI-friendly reading of browserReadiness output. Pure; `image` is the pinned tag. */
export function interpretReadiness(r,image){
 const ready=!!r&&r.status==='READY';
 return {
  ready,image:image||'(playwright browser-test image)',status:(r&&r.status)||'UNKNOWN',reasonCode:(r&&r.reasonCode)||null,
  reason:ready?'The browser-test image is installed — browser tests can run.':((r&&r.reason)||'The browser-test environment is not ready.'),
  canInstall:!ready&&(!r||r.reasonCode==='BROWSER_IMAGE_MISSING'),
  alternative:'If you do not need full browser tests, switch "Browser testing" off in these settings — builds will then verify with BROWSER_TESTS recorded as a warning instead of a hold.',
 };
}

/** Check readiness through the injected exec, tolerant of Docker being absent. */
export async function checkBrowser({exec}={}){
 let image,browserReadiness;
 try{({PLAYWRIGHT_IMAGE:image,browserReadiness}=await e2e())}catch(e){return interpretReadiness({status:'HOLD',reasonCode:'DOCKER_UNAVAILABLE',reason:'Could not load the browser-test checker ('+clip(e&&e.message||e,160)+')'},null)}
 try{return interpretReadiness(await browserReadiness({exec}),image)}
 catch(e){return interpretReadiness({status:'HOLD',reasonCode:'DOCKER_UNAVAILABLE',reason:'Could not check the browser-test image — is Docker running? ('+clip(e&&e.message||e,160)+')'},image)}
}

/** Pull the pinned Playwright image. Pure over exec; long-running (the image is large). */
export async function installBrowserImage({exec}={}){
 let image;try{image=(await e2e()).PLAYWRIGHT_IMAGE}catch(e){return {ok:false,error:'Could not resolve the browser-test image ('+clip(e&&e.message||e,160)+')'}}
 if(typeof exec!=='function')return {ok:false,image,error:'No Docker runner available.'};
 const started=Date.now();let r;
 try{r=await exec(['pull',image],{timeoutMs:30*60_000})}
 catch(e){return {ok:false,image,error:clip(e&&e.message||e,300),durationMs:Date.now()-started}}
 const ok=!!r&&r.code===0;
 return {ok,image,code:(r&&r.code)??null,
  log:clip(((r&&r.stdout)||'')+((r&&r.stderr)||''),2000),
  message:ok?'Browser-test image installed. Re-verify the build — BROWSER_TESTS can now run.':'The image did not finish installing. Check that Docker is running and has internet access, then try again.',
  durationMs:Date.now()-started};
}
