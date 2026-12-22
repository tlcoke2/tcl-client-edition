/** TCL v0.174.0 — Phases 165–171: browser end-to-end sandbox, responsive checks,
 * accessibility audit, performance budgets and the quality scorecard.
 *
 * The app under test runs in an offline container next to a disposable database on
 * an --internal network. A pinned Playwright image (Chromium) drives it as a real
 * user would. The runner is PLATFORM-OWNED; generated flows (e2e/*.e2e.mjs) are
 * import-free functions that receive {page, expect, baseURL}. Results are HMAC-signed;
 * screenshots are hash-verified on the host. Everything is read-only, non-root,
 * capability-free and has no internet access.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {dockerExec} from './phase150-ship-runtime.mjs';
import * as RT from './phase162-runtime.mjs';
import * as SIM from './phase186-simulation.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
export const PLAYWRIGHT_VERSION='1.63.0';
export const PLAYWRIGHT_IMAGE=`mcr.microsoft.com/playwright:v${PLAYWRIGHT_VERSION}-noble`;
export const VIEWPORTS=Object.freeze([{name:'mobile',width:390,height:844},{name:'tablet',width:820,height:1180},{name:'desktop',width:1440,height:900}]);
export const BUDGETS=Object.freeze({loadMs:{pass:3000,warn:8000},jsBytes:{pass:700_000,warn:1_500_000},apiP95Ms:{pass:500,warn:2000}});
export const TOOLS_MANIFEST=JSON.stringify({name:'tcl-e2e-tools',private:true,version:'1.0.0',dependencies:{'playwright-core':PLAYWRIGHT_VERSION}},null,2)+'\n';

// In-page WCAG-aligned automated subset. Returns [{rule,impact,target,message}].
export const A11Y_IN_PAGE=`()=>{
 const v=[];const sel=(el,d=0)=>{if(!el||el.nodeType!==1)return 'document';if(el.id)return '#'+el.id;let s=el.tagName.toLowerCase();
  if(el.classList&&el.classList.length)s+='.'+[...el.classList].slice(0,2).join('.');const p=el.parentElement;
  if(p){const sib=[...p.children].filter(c=>c.tagName===el.tagName);if(sib.length>1)s+=':nth-of-type('+(sib.indexOf(el)+1)+')'}
  return p&&p!==document.body&&d<3?sel(p,d+1)+' > '+s:s};
 const add=(rule,impact,el,message)=>{if(v.length<200)v.push({rule,impact,target:sel(el),message})};
 const visible=el=>{const s=getComputedStyle(el);if(s.display==='none'||s.visibility==='hidden'||+s.opacity===0)return false;const r=el.getBoundingClientRect();return r.width>0&&r.height>0};
 const accName=el=>{const l=el.getAttribute('aria-label');if(l&&l.trim())return l.trim();const lb=el.getAttribute('aria-labelledby');
  if(lb){const t=lb.split(/\\s+/).map(id=>(document.getElementById(id)||{}).textContent||'').join(' ').trim();if(t)return t}
  if(el.labels&&el.labels.length){const t=[...el.labels].map(x=>x.textContent).join(' ').trim();if(t)return t}
  const t=el.getAttribute('title');if(t&&t.trim())return t.trim();
  return (el.innerText||el.textContent||'').trim()||[...el.querySelectorAll('img[alt]')].map(i=>i.alt).join(' ').trim()};
 if(!document.documentElement.getAttribute('lang'))add('html-lang','serious',document.documentElement,'<html> has no lang attribute');
 if(!document.title.trim())add('document-title','moderate',null,'Page has no <title>');
 if(!document.querySelector('main,[role=main]'))add('landmark-main','moderate',document.body,'No <main> landmark');
 if(!document.querySelector('h1'))add('page-has-h1','moderate',document.body,'No <h1> heading');
 for(const img of document.querySelectorAll('img'))if(!img.hasAttribute('alt')&&img.getAttribute('role')!=='presentation')add('image-alt','serious',img,'Image has no alt text');
 for(const el of document.querySelectorAll('input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]):not([type=image]),select,textarea'))
  if(visible(el)){const n=el.getAttribute('aria-label')||el.getAttribute('aria-labelledby')||(el.labels&&el.labels.length&&[...el.labels].map(x=>x.textContent).join('').trim())||el.getAttribute('title');
   if(!n)add('form-label',el.getAttribute('placeholder')?'moderate':'serious',el,'Form control has no label'+(el.getAttribute('placeholder')?' (a placeholder is not a label)':''))}
 for(const el of document.querySelectorAll('button,[role=button],a[href]'))if(visible(el)&&!accName(el))add(el.tagName==='A'?'link-name':'button-name','serious',el,'Interactive element has no accessible name');
 const ids={};for(const el of document.querySelectorAll('[id]'))ids[el.id]=(ids[el.id]||0)+1;
 for(const [id,n] of Object.entries(ids))if(n>1)add('duplicate-id','moderate',document.getElementById(id),'id "'+id+'" is used '+n+' times');
 for(const el of document.querySelectorAll('[tabindex]'))if(+el.getAttribute('tabindex')>0)add('tabindex','moderate',el,'Positive tabindex disrupts keyboard order');
 for(const el of document.querySelectorAll('[aria-hidden=true]'))if(el.querySelector('a[href],button,input,select,textarea,[tabindex]:not([tabindex="-1"])'))add('aria-hidden-focus','serious',el,'aria-hidden region contains focusable elements');
 let last=0;for(const h of document.querySelectorAll('h1,h2,h3,h4,h5,h6')){const lvl=+h.tagName[1];if(last&&lvl>last+1)add('heading-order','minor',h,'Heading level jumps from h'+last+' to h'+lvl);last=lvl}
 const parse=c=>{const m=String(c).match(/rgba?\\(([^)]+)\\)/);if(!m)return null;const p=m[1].split(/[\\s,\\/]+/).filter(Boolean).map(Number);return {r:p[0],g:p[1],b:p[2],a:p.length>3?p[3]:1}};
 const lum=({r,g,b})=>{const f=x=>{x/=255;return x<=0.03928?x/12.92:((x+0.055)/1.055)**2.4};return 0.2126*f(r)+0.7152*f(g)+0.0722*f(b)};
 const bgOf=el=>{for(let e=el;e;e=e.parentElement){const s=getComputedStyle(e);if(s.backgroundImage&&s.backgroundImage!=='none')return null;const c=parse(s.backgroundColor);if(c&&c.a>0.95)return c}return {r:255,g:255,b:255,a:1}};
 const blend=(fg,bg)=>fg.a>=1?fg:{r:fg.r*fg.a+bg.r*(1-fg.a),g:fg.g*fg.a+bg.g*(1-fg.a),b:fg.b*fg.a+bg.b*(1-fg.a),a:1};
 const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);const seen=new Set();let checked=0;
 while(walker.nextNode()&&checked<400){const t=walker.currentNode;if(!t.textContent.trim())continue;const el=t.parentElement;
  if(!el||seen.has(el)||!visible(el)||el.closest(':disabled,[aria-disabled=true]'))continue;seen.add(el);checked++;
  const s=getComputedStyle(el);const bg=bgOf(el),fg0=parse(s.color);if(!fg0||!bg)continue;const fg=blend(fg0,bg);
  const L1=lum(fg),L2=lum(bg),ratio=(Math.max(L1,L2)+0.05)/(Math.min(L1,L2)+0.05);const size=parseFloat(s.fontSize),bold=(+s.fontWeight||400)>=700,large=size>=24||(bold&&size>=18.66);
  if(ratio<(large?3:4.5))add('color-contrast','serious',el,'Contrast '+ratio.toFixed(2)+':1 is below '+(large?'3':'4.5')+':1 for "'+t.textContent.trim().slice(0,30)+'"')}
 return v}`;

export const E2E_RUNNER=`// TCL platform browser runner — runs only inside the isolated Playwright container.
import fs from 'node:fs';import path from 'node:path';import {createHmac,createHash} from 'node:crypto';import {pathToFileURL} from 'node:url';
const cfg=JSON.parse(fs.readFileSync(0,'utf8'));const out='/out',base=cfg.baseURL,origin=new URL(base).origin;const results=[],shots=[];
const add=(gate,status,details=[])=>results.push({gate,status,details:details.slice(0,25).map(x=>String(x).slice(0,400))});
const emit=()=>{const body=JSON.stringify({gates:results,screenshots:shots,metrics});console.log('TCL_VERIFY_RESULT '+Buffer.from(body).toString('base64')+' '+createHmac('sha256',cfg.nonce).update(body).digest('hex'));process.exit(0)};
const metrics={};const A11Y=${A11Y_IN_PAGE};
let pw;try{pw=await import('/tools/node_modules/playwright-core/index.mjs')}catch(e){add('BROWSER_RUNTIME','FAIL',['playwright-core unavailable: '+e.message]);emit()}
let up=false;for(let i=0;i<90&&!up;i++){try{up=(await fetch(base+'/health')).status===200}catch{}if(!up)await new Promise(r=>setTimeout(r,500))}
if(!up){add('E2E_STARTUP','FAIL',['The application did not become healthy inside the browser sandbox network']);emit()}
let browser;try{browser=await pw.chromium.launch({executablePath:process.env.TCL_CHROMIUM||undefined,args:['--no-sandbox','--disable-dev-shm-usage','--disable-gpu','--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2ForTypicallySecureUsers','--unsafely-treat-insecure-origin-as-secure='+origin]})}
catch(e){add('BROWSER_RUNTIME','FAIL',[String(e.message).split('\\n')[0]]);emit()}
async function context(viewport){const ctx=await browser.newContext({viewport,baseURL:base,serviceWorkers:'block'});ctx.setDefaultTimeout(10000);
 if(cfg.auth){const r=await ctx.request.post(base+'/api/auth/login',{data:{email:cfg.auth.email,password:cfg.auth.password},headers:{origin}});if(r.status()!==200)throw new Error('Sign-in with the test administrator failed (HTTP '+r.status()+')')}
 return ctx}
function watch(page,bag){
 page.on('console',m=>{if(m.type()==='error'&&!/status of 401/.test(m.text())&&!/Cross-Origin-Opener-Policy header has been ignored/.test(m.text()))bag.push('console error: '+m.text())});
 page.on('pageerror',e=>bag.push('uncaught exception: '+e.message));
 page.on('response',r=>{const u=new URL(r.url());if(u.origin!==origin)return;if(r.status()>=500)bag.push('HTTP '+r.status()+' '+r.request().method()+' '+u.pathname);
  else if(r.status()===404&&!u.pathname.startsWith('/api/'))bag.push('missing asset (404) '+u.pathname)});
 page.on('requestfailed',r=>{const u=new URL(r.url());if(u.origin===origin)bag.push('request failed '+u.pathname+' '+(r.failure()?.errorText||''))});
}
async function shot(page,name){const buf=await page.screenshot({type:'jpeg',quality:55});const file=name.replace(/[^a-z0-9-]/gi,'_')+'.jpg';fs.writeFileSync(path.join(out,file),buf);shots.push({name,file,sha256:createHash('sha256').update(buf).digest('hex'),bytes:buf.length})}
const errors=[],a11y=[],views=[];
// 1) Desktop crawl: home, listed pages and in-app navigation
try{
 const ctx=await context({width:1440,height:900});const page=await ctx.newPage();watch(page,errors);
 const resp=await page.goto(base+'/',{waitUntil:'networkidle'});views.push('/ → '+(resp?resp.status():'?'));
 metrics.navigation=await page.evaluate(()=>{const n=performance.getEntriesByType('navigation')[0]||{};const res=performance.getEntriesByType('resource');
  const sum=f=>res.filter(f).reduce((a,r)=>a+(r.decodedBodySize||r.encodedBodySize||0),0);
  return {domContentLoadedMs:Math.round(n.domContentLoadedEventEnd||0),loadMs:Math.round(n.loadEventEnd||0),jsBytes:sum(r=>/\\.m?js(\\?|$)/.test(r.name)),cssBytes:sum(r=>/\\.css(\\?|$)/.test(r.name)),requests:res.length}});
 for(const x of await page.evaluate(A11Y))a11y.push({...x,view:'/'});
 await shot(page,'desktop');
 const navs=await page.$$eval('nav a, nav button, header a, header button, [role=navigation] a, [role=navigation] button',els=>els.filter(e=>e.offsetParent!==null).map(e=>(e.textContent||e.getAttribute('aria-label')||'').trim().slice(0,40)).filter(t=>t&&!/sign ?out|log ?out/i.test(t)).slice(0,8));
 for(const label of [...new Set(navs)]){try{await page.locator('nav, header, [role=navigation]').getByText(label,{exact:true}).first().click();await page.waitForLoadState('networkidle');
  views.push('nav "'+label+'" → '+new URL(page.url()).pathname);for(const x of await page.evaluate(A11Y))a11y.push({...x,view:label})}catch(e){errors.push('navigation "'+label+'" failed: '+String(e.message).split('\\n')[0])}}
 for(const p of cfg.pages||[]){if(p==='/')continue;const r=await page.goto(base+p,{waitUntil:'networkidle'});views.push(p+' → '+(r?r.status():'?'));if(r&&r.status()>=400)errors.push('page '+p+' returned HTTP '+r.status());for(const x of await page.evaluate(A11Y))a11y.push({...x,view:p})}
 await ctx.close();
}catch(e){errors.push('crawl failed: '+String(e.message).split('\\n')[0])}
add('E2E_PAGES',errors.length?'FAIL':'PASS',errors.length?errors:['Visited: '+views.join(' · ')]);
// 2) Responsive layouts
const layout=[];
for(const vp of cfg.viewports){try{
 const ctx=await context({width:vp.width,height:vp.height});const page=await ctx.newPage();await page.goto(base+'/',{waitUntil:'networkidle'});
 const o=await page.evaluate(()=>{const w=window.innerWidth;const doc=document.documentElement.scrollWidth-w;
  const wide=[...document.querySelectorAll('body *')].filter(e=>{const r=e.getBoundingClientRect();if(r.width===0||r.right<=w+1)return false;for(let p=e.parentElement;p;p=p.parentElement){const s=getComputedStyle(p).overflowX;if(s==='auto'||s==='scroll'||s==='hidden')return false}return true})
   .slice(0,5).map(e=>e.tagName.toLowerCase()+(e.className&&typeof e.className==='string'?'.'+e.className.split(' ')[0]:''));return {doc,wide}});
 if(o.doc>2)layout.push(vp.name+' ('+vp.width+'px): page scrolls horizontally by '+o.doc+'px — '+o.wide.join(', '));
 if(vp.name!=='desktop')await shot(page,vp.name);await ctx.close();
}catch(e){layout.push(vp.name+': '+String(e.message).split('\\n')[0])}}
add('RESPONSIVE_LAYOUT',layout.length?'FAIL':'PASS',layout.length?layout:[cfg.viewports.map(v=>v.name+' '+v.width+'px').join(', ')+': no horizontal overflow']);
// 3) Generated user flows (locked like tests)
const flowFails=[],flowOk=[];
for(const f of cfg.flows){const ctx=await context({width:1280,height:860});const page=await ctx.newPage();const bag=[];watch(page,bag);
 const expect=(cond,msg)=>{if(!cond)throw new Error('Expectation failed: '+(msg||'condition was false'))};
 try{const mod=await import(pathToFileURL('/workspace/'+f).href);if(typeof mod.default!=='function')throw new Error('must export default async function');
  await Promise.race([mod.default({page,expect,baseURL:base,request:ctx.request}),new Promise((_,j)=>setTimeout(()=>j(new Error('flow timed out after 45s')),45000))]);
  if(bag.length)throw new Error(bag.slice(0,3).join(' | '));flowOk.push(f)}
 catch(e){const at=(String(e.stack||'').match(/\\/workspace\\/(e2e\\/[^:)]+):(\\d+)/)||[]);flowFails.push('FAILED: '+f+' — '+String(e.message).split('\\n')[0]+(at[1]?' AT '+at[1]+':'+at[2]:''));try{await shot(page,'failure-'+path.basename(f,'.e2e.mjs'))}catch{}}
 await ctx.close()}
add('E2E_FLOWS',!cfg.flows.length?'FAIL':flowFails.length?'FAIL':'PASS',!cfg.flows.length?['No e2e/*.e2e.mjs user flows were provided']:flowFails.length?[flowOk.length+' passed, '+flowFails.length+' failed',...flowFails]:[flowOk.length+' user flow(s) passed: '+flowOk.join(', ')]);
// 4) Accessibility
const uniq=[...new Map(a11y.map(x=>[x.rule+'|'+x.target,x])).values()];const serious=uniq.filter(x=>x.impact==='serious'),moderate=uniq.filter(x=>x.impact==='moderate');
add('ACCESSIBILITY',serious.length?'FAIL':moderate.length?'WARN':'PASS',uniq.length?uniq.slice(0,20).map(x=>x.impact.toUpperCase()+' '+x.rule+' @ '+x.target+' ('+x.view+'): '+x.message):['No violations in the automated WCAG 2.2 AA subset (labels, names, contrast, landmarks, lang, ids, focus)']);
metrics.accessibility={serious:serious.length,moderate:moderate.length,minor:uniq.length-serious.length-moderate.length};
// 5) Performance budgets
try{const ctx=await context({width:1440,height:900});const lat=[];const paths=['/health',...(cfg.apiProbe||[]).slice(0,1)];
 for(let round=0;round<5;round++)await Promise.all(Array.from({length:8},async(_,i)=>{const p=paths[i%paths.length];const t=performance.now();await ctx.request.get(base+p);lat.push(performance.now()-t)}));
 lat.sort((a,b)=>a-b);metrics.apiP95Ms=Math.round(lat[Math.floor(lat.length*0.95)-1]||0);await ctx.close()}catch(e){metrics.apiP95Ms=null}
const b=cfg.budgets,n=metrics.navigation||{},perf=[];let worst='PASS';
const grade=(label,val,bud,unit)=>{if(val==null)return;const s=val<=bud.pass?'PASS':val<=bud.warn?'WARN':'FAIL';if(s==='FAIL'||(s==='WARN'&&worst==='PASS'))worst=s;perf.push(s+' '+label+' '+val+unit+' (budget '+bud.pass+unit+')')};
grade('page load',n.loadMs,b.loadMs,' ms');grade('JavaScript',n.jsBytes,b.jsBytes,' bytes');grade('API p95 under 8 concurrent requests',metrics.apiP95Ms,b.apiP95Ms,' ms');
add('PERFORMANCE',worst,perf);
await browser.close();emit();
`;

export async function browserReadiness({exec=dockerExec}={}){
 const r=await exec(['image','inspect','--format','{{.Id}}',PLAYWRIGHT_IMAGE],{timeoutMs:8000});
 if(r.code!==0||!/^sha256:[a-f0-9]{64}$/.test(r.stdout.trim()))return {status:'HOLD',reasonCode:'BROWSER_IMAGE_MISSING',reason:`Browser test image is not installed. Review it, then run once: docker pull ${PLAYWRIGHT_IMAGE}`};
 return {status:'READY',imageId:r.stdout.trim()};
}
/** Installs pinned playwright-core into a shared, reusable tools volume (vetted install stage). */
export async function ensureTools({state,save,ready,registry,workRoot,exec=dockerExec}){
 const cached=state.settings?.e2eTools;
 if(cached?.volume){const v=await exec(['volume','inspect',cached.volume],{timeoutMs:8000});if(v.code===0)return cached}
 const deps={ecosystem:'npm',manifest:TOOLS_MANIFEST,manifestSha256:sha(TOOLS_MANIFEST),direct:{'playwright-core':PLAYWRIGHT_VERSION}};
 const inst=await RT.installDependencies({projectId:'e2etools',profileId:'react-node-postgres',deps,lock:cached?.lock||null,registry,ready,workRoot,exec});
 if(inst.status!=='PASS')throw hold('Browser tools install failed: '+(inst.details||[]).join(' ').slice(0,300));
 state.settings.e2eTools={volume:inst.volume,lock:inst.lock,lockSha256:inst.lockSha256,version:PLAYWRIGHT_VERSION};save();return state.settings.e2eTools;
}
export function seedsOf(files){return Object.keys(files).filter(n=>/^seeds\/\d{3}_[a-z0-9_]+\.sql$/.test(n)).sort()}
export async function applySeeds({name,files,exec=dockerExec}){
 const out=[];for(const s of seedsOf(files)){const r=await exec(['exec','-i',name,'psql','-U','app','-d','app','-v','ON_ERROR_STOP=1','-X','-q','-f','-'],{input:'BEGIN;\n'+files[s]+'\n;COMMIT;\n',timeoutMs:60000});
  if(r.code!==0)return {status:'FAIL',details:[s+' failed: '+String(r.stderr).split('\n').filter(l=>/ERROR/.test(l)).slice(0,2).join(' | ')]};out.push('seeded '+s)}
 return {status:'PASS',details:out.length?out:['no seed data']};
}
/** Runs the full browser suite against a disposable copy of the candidate. */
export async function runE2E({projectId,files,profileId,design,assets,depVolume,tools,ready,browser,workRoot,exec=dockerExec,auth=null,pages=['/'],apiProbe=[],timeoutMs=600_000,security=null}){
 const p=RT.PROFILES[profileId];const tag=randomBytes(6).toString('hex'),net='tcl-e2enet-'+tag,db='tcl-e2edb-'+tag,appName='tcl-e2eapp-'+tag,runner='tcl-e2erun-'+tag;
 const work=RT.freshDir(workRoot,'e2e'),app=path.join(work,'app'),rt=path.join(work,'rt'),out=path.join(work,'out');
 const pw=randomBytes(18).toString('base64url');const gates=[];
 try{
  RT.stageApp(app,{files,profileId,design,assets,auth});RT.writeTree(rt,{'e2e.mjs':E2E_RUNNER,...(security?{'attack.mjs':SIM.ATTACK_RUNNER}:{})});fs.mkdirSync(out,{mode:0o777});fs.chmodSync(out,0o777);
  const n=await exec(['network','create','--internal','--label','tcl.ship.e2e=1',net],{timeoutMs:20000});if(n.code!==0)throw hold('Could not create the isolated browser test network.');
  const env={PORT:'8080',NODE_ENV:'production'};
  if(p.services.includes('postgres')){
   await RT.startPostgres({name:db,network:net,exec,ready,password:pw});
   const mig=await RT.applyMigrations({name:db,files:RT.withPlatformMigrations(files,profileId,auth),exec,destructiveAllowed:true});
   if(mig.status!=='PASS')return {status:'FAIL',gates:[{gate:'E2E_STARTUP',status:'FAIL',details:mig.details}]};
   const seeds=await applySeeds({name:db,files,exec});gates.push({gate:'SEED_DATA',status:seeds.status,details:seeds.details});
   if(seeds.status!=='PASS')return {status:'FAIL',gates};
   env.DATABASE_URL=`postgres://app:${pw}@db:5432/app`;env.PGSSLMODE='disable';
  }
  const admin=auth?{email:'e2e-admin@example.test',password:randomBytes(18).toString('base64url')+'9a'}:null;
  if(admin)Object.assign(env,{TCL_BOOTSTRAP_ADMIN_EMAIL:admin.email,TCL_BOOTSTRAP_ADMIN_PASSWORD:admin.password,TCL_BOOTSTRAP_MUST_CHANGE:'0'});
  const cmd=p.runtime==='node'?['node',p.serverEntry]:['python','-m','uvicorn','app.main:app','--host','0.0.0.0','--port','8080'];
  if(p.runtime==='python')Object.assign(env,{PYTHONPATH:'/deps/site:/workspace',DATA_DIR:'/tmp/data',PYTHONDONTWRITEBYTECODE:'1'});
  const a=await exec(['run','-d','--pull=never','--name',appName,'--network',net,'--network-alias','tclapp','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=256',
   '--user=1000:1000','--memory=768m','--cpus=1','--tmpfs=/tmp:rw,nosuid,nodev,size=128m,mode=1777','--workdir=/workspace','--mount',`type=bind,source=${app},target=/workspace,readonly`,
   ...(depVolume?(p.runtime==='node'?['-v',`${depVolume}:/workspace/node_modules:ro`]:['-v',`${depVolume}:/deps:ro`]):[]),
   ...Object.entries(env).flatMap(([k,v])=>['-e',k+'='+v]),ready.images[RT.runtimeImage(profileId)],...cmd],{timeoutMs:60000});
  if(a.code!==0)throw hold('Could not start the application for browser testing: '+String(a.stderr).slice(-300));
  const nonce=randomBytes(32).toString('hex');
  const flows=Object.keys(files).filter(f=>/^e2e\/[^/]+\.e2e\.mjs$/.test(f)).sort();
  const cfg={nonce,baseURL:'http://tclapp:8080',auth:admin,pages,apiProbe,flows,viewports:VIEWPORTS,budgets:BUDGETS};
  const started=Date.now();
  const r=await exec(['run','--rm','-i','--pull=never','--name',runner,'--network',net,'--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=512',
   '--user=1001:1001','--memory=2048m','--cpus=2','--shm-size=256m','--tmpfs=/tmp:rw,nosuid,nodev,size=768m,mode=1777','-e','HOME=/tmp',
   '-v',`${tools.volume}:/tools/node_modules:ro`,'--mount',`type=bind,source=${rt},target=/tcl,readonly`,'--mount',`type=bind,source=${app},target=/workspace,readonly`,
   '--mount',`type=bind,source=${out},target=/out`,browser.imageId,'node','/tcl/e2e.mjs'],{input:JSON.stringify(cfg),timeoutMs,cleanup:runner});
  const res=RT.parseSigned(r.stdout,nonce);
  if(!res){const logs=await exec(['logs','--tail','15',appName],{timeoutMs:8000});
   gates.push({gate:'BROWSER_TESTS',status:'FAIL',details:[r.timedOut?'Browser tests timed out':'Browser runner produced no signed result (exit '+r.code+')',String(r.stderr).slice(-400),...String(logs.stdout+logs.stderr).split('\n').slice(-6)]});
   return {status:'FAIL',gates,screenshots:[],metrics:{}};}
  const screenshots=[];
  for(const s of res.screenshots||[]){const f=path.join(out,path.basename(s.file));if(!fs.existsSync(f))continue;const buf=fs.readFileSync(f);
   if(sha(buf)!==s.sha256||buf.length>400_000)continue;screenshots.push({name:s.name,sha256:s.sha256,dataUri:'data:image/jpeg;base64,'+buf.toString('base64')})}
  if(res.gates.some(g=>g.gate==='E2E_STARTUP'&&g.status==='FAIL')){const logs=await exec(['logs','--tail','20',appName],{timeoutMs:8000});
   const g=res.gates.find(x=>x.gate==='E2E_STARTUP');g.details=[...g.details,...String(logs.stdout+logs.stderr).split('\n').filter(Boolean).slice(-12).map(l=>'app log: '+l.replace(/postgres:\/\/[^@\s]+@/g,'postgres://[REDACTED]@'))]}
  gates.push(...res.gates);
  const e2eStatus=gates.every(g=>g.status!=='FAIL')?'PASS':'FAIL';
  let sim=null;
  if(security&&e2eStatus==='PASS'){
   // Phases 180–183: authorised attack simulation against this disposable copy, then detection on its own logs.
   const simNonce=randomBytes(32).toString('hex');const t0=Date.now();
   const simCfg={nonce:simNonce,baseURL:'http://tclapp:8080',auth:admin?{...admin,roles:auth?.roles||[]}:null,api:security.api||[],resources:security.resources||[],sleepMs:security.sleepMs||2000,budgetMs:security.budgetMs||420_000};
   const sr=await exec(['run','--rm','-i','--pull=never','--name',runner+'-sim','--network',net,'--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=256',
    '--user=1001:1001','--memory=1536m','--cpus=1','--shm-size=256m','--tmpfs=/tmp:rw,nosuid,nodev,size=512m,mode=1777','-e','HOME=/tmp',
    '-v',`${tools.volume}:/tools/node_modules:ro`,'--mount',`type=bind,source=${rt},target=/tcl,readonly`,browser.imageId,'node','/tcl/attack.mjs'],{input:JSON.stringify(simCfg),timeoutMs:(simCfg.budgetMs||420_000)+120_000,cleanup:runner+'-sim'});
   const parsed=RT.parseSigned(sr.stdout,simNonce);
   const logs=await exec(['logs',appName],{timeoutMs:30000,maxOut:8_000_000});
   if(!parsed)sim={error:'Security simulation produced no signed result (exit '+sr.code+(sr.timedOut?', timed out':'')+')',results:[],durationMs:Date.now()-t0};
   else{const det=SIM.detectionFromLogs(String(logs.stdout||''),parsed.results);
    sim={results:parsed.results,requests:parsed.results.reduce((n,r)=>n+(r.requests||0),0),durationMs:Date.now()-t0,detection:{events:det.events,alerts:det.alerts,incidents:det.incidents,coverage:det.coverage,gate:det.gate,findings:det.findings}}}
  }
  return {status:e2eStatus,gates,screenshots,metrics:res.metrics||{},durationMs:Date.now()-started,simulation:sim};
 }finally{
  for(const c of [appName,db])await exec(['rm','-f',c],{timeoutMs:20000});await exec(['network','rm',net],{timeoutMs:20000});
  fs.rmSync(work,{recursive:true,force:true});
 }
}
// ------------------------------ Quality scorecard ----------------------------
const CATEGORY={SECRET_SCAN:'Security',NO_EXTERNAL_RESOURCES:'Security',CSP_COMPATIBLE_SCRIPTS:'Security',CODE_SAFETY:'Security',SECURITY_HEADERS:'Security',AUTH_ENFORCED:'Security',SECURITY_MIDDLEWARE:'Security',E2E_FLOW_SAFETY:'Security',SEED_SAFETY:'Security',
 DEPENDENCIES:'Dependencies',VULNERABILITY_AUDIT:'Dependencies',DEPENDENCY_POLICY:'Dependencies',DECLARED_IMPORTS:'Dependencies',
 FRONTEND_BUILD:'Build',CONTAINER_SYNTAX:'Build',FRONTEND_CONTRACT:'Build',TESTS_PRESENT:'Build',HEALTH_ENDPOINT:'Build',
 UNIT_TESTS:'Unit & API tests',API_COVERAGE:'Unit & API tests',STARTUP_HEALTH:'Unit & API tests',ERROR_HANDLING:'Unit & API tests',PAGES_LOAD:'Unit & API tests',
 DB_MIGRATIONS:'Database',MIGRATION_NAMING:'Database',MIGRATION_LINT:'Database',SEED_DATA:'Database',
 E2E_PAGES:'Browser end-to-end',E2E_FLOWS:'Browser end-to-end',E2E_STARTUP:'Browser end-to-end',BROWSER_TESTS:'Browser end-to-end',BROWSER_RUNTIME:'Browser end-to-end',E2E_FLOWS_PRESENT:'Browser end-to-end',
 RESPONSIVE_LAYOUT:'Responsive design',ACCESSIBILITY:'Accessibility',PERFORMANCE:'Performance'};
export function scorecard(gates){
 const cats={};for(const g of gates||[]){const c=CATEGORY[g.gate]||'Other';const cur=cats[c]||'PASS';
  const rank={PASS:0,WARN:1,HOLD:2,NOT_RUN:2,FAIL:3};cats[c]=rank[g.status]>rank[cur]?g.status:cur}
 const order=['Security','Dependencies','Build','Unit & API tests','Database','Browser end-to-end','Responsive design','Accessibility','Performance','Other'];
 return order.filter(c=>c in cats).map(c=>({category:c,status:cats[c]}));
}
// ------------------------------ Release ZIP writer ---------------------------
import {deflateRawSync,crc32} from 'node:zlib';
/** Deterministic ZIP (deflate) for release candidates; larger per-file limit than the v0.26 writer. */
export function zipFiles(files,{maxFile=8_000_000,maxTotal=60_000_000}={}){
 const locals=[],central=[];let offset=0,total=0;
 for(const [name,value] of Object.entries(files).sort(([a],[b])=>a.localeCompare(b))){
  if(!/^(?:[A-Za-z0-9_.@+-]+\/)*[A-Za-z0-9_.@+-]+$/.test(name)||name.includes('..')||name.length>240)throw hold('Unsafe archive path '+name,500);
  const data=Buffer.isBuffer(value)?value:Buffer.from(String(value));if(data.length>maxFile)throw hold('Archive file too large: '+name,500);
  total+=data.length;if(total>maxTotal)throw hold('Release archive exceeds limit.',500);
  const nameBuf=Buffer.from(name),comp=deflateRawSync(data),sum=crc32(data);
  const h=Buffer.alloc(30);h.writeUInt32LE(0x04034b50,0);h.writeUInt16LE(20,4);h.writeUInt16LE(0x0800,6);h.writeUInt16LE(8,8);h.writeUInt16LE(0,10);h.writeUInt16LE(0x5821,12);
  h.writeUInt32LE(sum>>>0,14);h.writeUInt32LE(comp.length,18);h.writeUInt32LE(data.length,22);h.writeUInt16LE(nameBuf.length,26);h.writeUInt16LE(0,28);
  locals.push(h,nameBuf,comp);
  const c=Buffer.alloc(46);c.writeUInt32LE(0x02014b50,0);c.writeUInt16LE(20,4);c.writeUInt16LE(20,6);c.writeUInt16LE(0x0800,8);c.writeUInt16LE(8,10);c.writeUInt16LE(0,12);c.writeUInt16LE(0x5821,14);
  c.writeUInt32LE(sum>>>0,16);c.writeUInt32LE(comp.length,20);c.writeUInt32LE(data.length,24);c.writeUInt16LE(nameBuf.length,28);c.writeUInt32LE(0,38);c.writeUInt32LE(offset,42);
  central.push(c,nameBuf);offset+=30+nameBuf.length+comp.length;
 }
 const cd=Buffer.concat(central),e=Buffer.alloc(22);e.writeUInt32LE(0x06054b50,0);e.writeUInt16LE(central.length/2,8);e.writeUInt16LE(central.length/2,10);e.writeUInt32LE(cd.length,12);e.writeUInt32LE(offset,16);
 return Buffer.concat([...locals,cd,e]);
}
