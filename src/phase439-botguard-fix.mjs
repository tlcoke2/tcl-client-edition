/** TCL v0.450.0 — Phases 439–442: bot-guard fixes made actionable + the standalone Bot-Guard app.
 *
 * Two things the owner asked for:
 *  1. fixSteps(findingId, profile): precise, stack-aware, step-by-step instructions for applying each
 *     bot-resistance fix from inside the platform — so a finding is not just "add rate limiting" but the
 *     exact steps for this kind of app.
 *  2. standaloneCliSource(): a self-contained command-line app (one Node file, no dependencies) the owner
 *     downloads and runs on their own machine to scan ANY site and apply the guard to a local project,
 *     without going through the published platform each time.
 *
 * Pure and fully tested. The CLI inlines the same analyzer and guard logic so it is truly standalone.
 */
import {SCANNER_UA,TRAVERSAL} from './phase295-shield.mjs';
import {botGuardModuleSource,assessBotResistance,interpretProbes,botProbePlan} from './phase427-bot-resistance.mjs';

const PROFILE_LABEL={node:'Node / Express',python:'Python (FastAPI/Flask)','react-node-postgres':'Node / Express','static-site':'Static site',generic:'your app'};

/** Step-by-step fix for one finding, tailored to the app's build profile. Returns ordered plain steps. */
export function fixSteps(findingId,profile='generic'){
 const p=['node','react-node-postgres'].includes(profile)?'node':profile==='python'?'python':profile==='static-site'?'static':'generic';
 const nodeGuard=[
  'In the Security Centre, click "Download bot-guard" to get tcl-bot-guard.js.',
  "Put tcl-bot-guard.js in your app's folder, next to the file that starts your server.",
  "At the top of that server file add:  const botGuard = require('./tcl-bot-guard');",
  'Right after you create the app (e.g. const app = express();) add:  app.use(botGuard());',
  'Redeploy the app in Build & Ship so the change takes effect.',
 ];
 const map={
  'rate-limit':{
   node:nodeGuard,
   python:[
    'Install a limiter:  pip install slowapi  (FastAPI) or flask-limiter (Flask).',
    'Create the limiter keyed by client IP and attach it to your app.',
    'Decorate your routes (or set a global default) with a sensible limit, e.g. 120 requests/minute.',
    'Return HTTP 429 when the limit is exceeded.',
    'Redeploy the app in Build & Ship.',
   ],
   static:[
    'A static site has no server code to rate-limit, so put it behind something that can: a reverse proxy (nginx limit_req) or a CDN/WAF with rate limiting.',
    'Alternatively serve it through a small Node wrapper and add the downloaded bot-guard there.',
    'Set a per-IP limit (e.g. 120 requests/minute) and return 429 when exceeded.',
   ],
   generic:nodeGuard,
  },
  'scanner-ua':{
   node:['The downloaded bot-guard already blocks known scanner user-agents and path traversal — applying it (see the rate-limiting steps) also fixes this.'],
   python:['Add a middleware that inspects the User-Agent header and returns 403 for known scanner tools (sqlmap, nikto, nmap, masscan, etc.).','Also reject requests whose path contains traversal sequences (../).','Redeploy the app.'],
   static:['Put the site behind a proxy/WAF that blocks known scanner user-agents, or serve via a Node wrapper using the downloaded bot-guard.'],
   generic:['Apply the downloaded bot-guard (see the rate-limiting steps) — it blocks scanner user-agents and path traversal.'],
  },
  'secret-probe':{
   node:["Make sure .env and other secret files are NOT inside any folder you serve as static (e.g. not under /public).","Keep secrets in environment variables, not served files.","Confirm a request to /.env returns 404 — the bot-guard's traversal block plus correct static roots handle this.","Redeploy the app."],
   python:['Ensure secret files are outside your static/templates directories.','Load secrets from environment variables.','Confirm /.env returns 404.','Redeploy the app.'],
   static:['Remove any .env, config, or key files from the published folder — a static host serves every file in it.','Keep only the built site assets in the deploy folder.'],
   generic:['Ensure secret files (.env, keys, config) are never inside a served directory, and that requests for them return 404.'],
  },
  'headers':{
   node:["Set security headers on every response. Simplest: app.use(helmet()) after installing helmet, or set Content-Security-Policy, X-Content-Type-Options: nosniff, and X-Frame-Options yourself.",'Check the Security Centre header assessment for the exact headers still missing.','Redeploy the app.'],
   python:['Add a middleware that sets Content-Security-Policy, X-Content-Type-Options: nosniff, and X-Frame-Options on every response (e.g. secure.py, or FastAPI middleware).','Check the header assessment for the exact missing headers.','Redeploy the app.'],
   static:['Set security headers at your static host / proxy / CDN (a _headers file on some hosts, or the proxy config).','Add at least Content-Security-Policy, X-Content-Type-Options: nosniff, and X-Frame-Options.'],
   generic:['Add the missing security headers (Content-Security-Policy, X-Content-Type-Options, X-Frame-Options) to every response. See the header assessment for specifics.'],
  },
  'banner':{
   node:["Hide the framework banner:  app.disable('x-powered-by');  and set a neutral or no Server header at your proxy.",'Redeploy the app.'],
   python:['Remove or overwrite the Server header (e.g. in a middleware or at your proxy) so exact versions are not disclosed.','Redeploy the app.'],
   static:['At your static host / proxy, strip or neutralise the Server header so software versions are not exposed.'],
   generic:['Remove or shorten the Server and X-Powered-By headers so exact software versions are not disclosed.'],
  },
 };
 const entry=map[findingId];
 if(!entry)return ['Review the finding and apply the recommended fix, then re-scan.'];
 return entry[p]||entry.generic||entry.node;
}

/** The standalone Bot-Guard app: one self-contained Node file. Scans any URL and applies the guard to a
 *  local project — no platform, no dependencies. */
export function standaloneCliSource(){
 return `#!/usr/bin/env node
/* TCL Bot-Guard — standalone app (no dependencies; needs Node 18+).
 * Scan any site for how easily bots can break in, and apply a protective guard to a local project.
 *
 *   node tcl-bot-guard.mjs scan <url>            Non-destructive bot-resistance scan, prints a grade + fixes.
 *   node tcl-bot-guard.mjs guard [outfile]       Write the drop-in guard (default: ./tcl-bot-guard.js).
 *   node tcl-bot-guard.mjs apply <project-dir>   Write the guard into a project and print how to wire it in.
 *   node tcl-bot-guard.mjs help
 *
 * This is the same engine as the platform's Bot-Resistance Center, packaged to run on its own.
 */
'use strict';
import fs from 'node:fs'; import path from 'node:path';
const SCANNER_UA=${SCANNER_UA.toString()};
const TRAVERSAL=${TRAVERSAL.toString()};
const RANK={critical:4,high:3,medium:2,low:1,info:0};
${interpretProbes.toString()}
${assessBotResistance.toString()}
${botProbePlan.toString()}
const GUARD_SRC=${JSON.stringify(botGuardModuleSource())};

async function probe(origin){
 const plan=botProbePlan(origin); const results=[]; let homeHeaders={};
 const once=(p,opts)=>fetch(origin+p,{...opts,redirect:'manual',signal:AbortSignal.timeout(6000)}).then(r=>r).catch(()=>null);
 for(const step of plan){
  const headers=step.userAgent?{'User-Agent':step.userAgent}:{};
  if(step.repeat){const statuses=[];for(let i=0;i<step.repeat;i++){const r=await once(step.path,{method:step.method,headers});statuses.push(r?r.status:0);}results.push({id:step.id,statuses});}
  else{const r=await once(step.path,{method:step.method,headers});const hdr=r?Object.fromEntries(r.headers):{};results.push({id:step.id,status:r?r.status:0,headers:hdr});if(step.id==='home'&&r)homeHeaders=hdr;}
 }
 const banner=[homeHeaders['server'],homeHeaders['x-powered-by']].filter(Boolean).join(' ');
 return interpretProbes(results,{headerGrade:null,bannerExposed:/\\d+\\.\\d+/.test(banner)});
}
async function main(){
 const [cmd,arg]=process.argv.slice(2);
 if(cmd==='scan'){
  if(!arg){console.error('Usage: scan <url>');process.exit(1);}
  const origin=arg.replace(/\\/+$/,'');
  console.error('Scanning '+origin+' (non-destructive)…');
  const r=assessBotResistance(await probe(origin));
  console.log('\\nBot-resistance grade: '+r.grade+'  —  '+r.headline+'\\n');
  if(!r.findings.length)console.log('No issues found in what could be tested.');
  for(const f of r.findings){console.log('['+f.severity.toUpperCase()+'] '+f.title);console.log('    '+f.detail);console.log('    Fix: '+f.fix+'\\n');}
  if(r.findings.some(f=>f.id==='rate-limit'||f.id==='scanner-ua'))console.log('Run  "apply <your-project-dir>"  to add the guard.');
 }else if(cmd==='guard'){
  const out=arg||'tcl-bot-guard.js'; fs.writeFileSync(out,GUARD_SRC); console.log('Wrote '+out);
 }else if(cmd==='apply'){
  if(!arg){console.error('Usage: apply <project-dir>');process.exit(1);}
  const dir=path.resolve(arg); if(!fs.existsSync(dir)){console.error('No such folder: '+dir);process.exit(1);}
  const dest=path.join(dir,'tcl-bot-guard.js'); fs.writeFileSync(dest,GUARD_SRC);
  console.log('Wrote '+dest+'\\n\\nNow wire it into your server (Express/Connect):');
  console.log("  const botGuard = require('./tcl-bot-guard');");
  console.log('  app.use(botGuard());\\n');
  console.log('Then redeploy. For other stacks run "scan <url>" for stack-specific steps.');
 }else{
  console.log('TCL Bot-Guard — standalone app\\n');
  console.log('  node tcl-bot-guard.mjs scan <url>           Scan a site for bot-resistance.');
  console.log('  node tcl-bot-guard.mjs guard [outfile]      Write the drop-in guard file.');
  console.log('  node tcl-bot-guard.mjs apply <project-dir>  Add the guard to a project.');
 }
}
main().then(()=>process.exit(0)).catch(e=>{console.error(String((e&&e.message)||e));process.exit(1);});
`;
}
