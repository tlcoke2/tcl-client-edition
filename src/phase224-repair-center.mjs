/** TCL v0.234.0 — Phases 224–227: Repair Center.
 * - Doctor: environment, AI, program and build checks, each mapped to a known issue code.
 * - Automatic fixes for safe, reversible problems (start Docker/Ollama, download a missing model,
 *   remove leftover TCL containers, restore changed program files from verified backups).
 * - Build auto-heal: a failed or interrupted build is classified and, when the owner has enabled
 *   automatic repair, resumed from its checkpoint (on Claude only with cloud pre-approval).
 * - History of every scan and fix in .private/repair/repair.json (no secrets).
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {ISSUES,AUTO_FIX_SAFE,classify,classifyBuild,instructions,modelFrom} from './phase223-issues.mjs';
import {checkProgramIntegrity,writeFileAtomic,redactText} from './phase208-reliability.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const hold=(m,c=409)=>Object.assign(new Error(m),{statusCode:c});
const MODEL_RE=/^[A-Za-z0-9_.:/-]{1,80}$/;
export const DEFAULT_POLICY=Object.freeze({safeAutoFix:true,autoRepair:false,cloudPreApproved:false,maxAutoResumes:2,resumeDelayMinutes:5,scanMinutes:10,feedUrl:null});

export function openRepairCenter({base,privateDir,version,exec,fetchFn=globalThis.fetch,platform=process.platform,now=()=>Date.now(),
 pipe=null,providerStatus=async()=>({}),preferred=()=>null,errors=()=>[],monitoring=null,audit=()=>{},spawnDetached=null,nodeVersion=process.versions.node,sleep=ms=>new Promise(r=>setTimeout(r,ms))}){
 const dir=path.join(privateDir,'repair');const file=path.join(dir,'repair.json');
 let st={policy:{...DEFAULT_POLICY},history:[],attempts:{},lastScan:null,background:{}};
 try{st={...st,...JSON.parse(fs.readFileSync(file,'utf8'))};st.policy={...DEFAULT_POLICY,...st.policy}}catch{}
 const save=()=>writeFileAtomic(file,JSON.stringify(st));
 const iso=()=>new Date(now()).toISOString();
 const log=(entry)=>{st.history.push({at:iso(),...entry});if(st.history.length>300)st.history.splice(0,st.history.length-300);save()};
 const run=async(cmd,args,timeout=8000)=>{try{const r=await exec(cmd,args,{timeout});return {ok:r.status===0,stdout:String(r.stdout||''),stderr:String(r.stderr||'')}}catch(e){return {ok:false,stdout:'',stderr:String(e.message)}}};
 const docker=async()=>{const r=await run('docker',['version','--format','{{.Server.Version}}'],6000);return r.ok?r.stdout.trim():null};
 const ollamaModels=async()=>{try{const r=await fetchFn('http://127.0.0.1:11434/api/tags',{signal:AbortSignal.timeout(2500)});if(!r.ok)return null;const j=await r.json();return (j.models||[]).map(m=>m.name)}catch{return null}};

 // ---------------- Doctor ----------------
 async function scan({deep=true}={}){
  const checks=[],issues=[];
  const add=(id,title,status,detail,code=null,extra={})=>{checks.push({id,title,status,detail});
   if(code&&status!=='OK'){const i=instructions(code,{version,model:extra.model});issues.push({key:extra.key||code,...i,evidence:redactText(extra.evidence||detail).slice(0,600),project:extra.project||null,projectTitle:extra.projectTitle||null,
    autoFixSafe:!!i.autoFix&&AUTO_FIX_SAFE.has(i.autoFix),fixable:!!i.autoFix&&fixAvailable(i.autoFix,extra)})}};
  const major=Number(String(nodeVersion).split('.')[0]);add('NODE','Node.js version',major>=22?'OK':'FAIL','Node '+nodeVersion,'TCL-E306');
  const dv=await docker();add('DOCKER','Docker engine',dv?'OK':'FAIL',dv?'Docker '+dv:'Docker is not answering','TCL-E101');
  const models=await ollamaModels();const pref=preferred();
  add('OLLAMA','Ollama (local AI)',models?'OK':(pref&&pref.provider!=='ollama'?'WARN':'FAIL'),models?models.length+' model(s) installed':'Ollama is not answering'+(pref&&pref.provider!=='ollama'?' (your default engine is '+pref.provider+', so builds still work)':''),models?null:'TCL-E102');
  let keys={};try{keys=await providerStatus()}catch{}
  if(pref&&pref.provider!=='ollama'){const ok=!!keys[pref.provider]?.configured;add('CLOUD_KEY','Cloud AI key ('+pref.provider+')',ok?'OK':'FAIL',ok?'Key stored for '+pref.provider:'Default engine is '+pref.provider+' but no key is stored','TCL-E201')}
  else checks.push({id:'CLOUD_KEY',title:'Cloud AI key',status:keys.anthropic?.configured||keys.openai?.configured?'OK':'INFO',detail:keys.anthropic?.configured?'Anthropic key stored':'No cloud key (local builds only)'});
  try{const s=fs.statfsSync(base);const free=s.bavail*s.bsize;add('DISK','Free disk space',free<5e9?'FAIL':free<15e9?'WARN':'OK',(free/1e9).toFixed(1)+' GB free',free<5e9?'TCL-E305':null)}catch{}
  const integ=checkProgramIntegrity(base);
  add('PROGRAM','Program files',integ.status==='VERIFIED'?'OK':integ.status==='CHANGED'?'FAIL':'WARN',integ.status==='CHANGED'?(integ.modified.length+' changed, '+integ.missing.length+' missing: '+[...integ.modified,...integ.missing].slice(0,6).join(', ')):integ.status+' ('+integ.checked+' files)',integ.status==='CHANGED'?'TCL-E301':null,{evidence:'Program integrity: CHANGED '+[...integ.modified,...integ.missing].join(', ')});
  if(dv&&deep){const r=await run('docker',['ps','-a','--filter','name=tcl-','--filter','status=exited','--format','{{.Names}}'],8000);
   const left=r.ok?r.stdout.split(/\r?\n/).filter(n=>/^tcl-(?:build|vdb|install|verify)-/.test(n)):[];
   add('CONTAINERS','Leftover TCL containers',left.length>5?'WARN':'OK',left.length+' stopped TCL container(s)',left.length>5?'TCL-E303':null)}
  // builds
  let projects=[];try{projects=pipe?pipe.list().map(x=>pipe.get(x.id)):[]}catch{}
  for(const p of projects){const c=classifyBuild(p);if(!c)continue;const code=c.codes[0];
   add('BUILD:'+p.id,'Build — '+p.title,'FAIL',ISSUES[code].title,code,{key:code+':'+p.id,project:p.id,projectTitle:p.title,evidence:c.evidence,model:modelFrom(c.evidence),resumable:!!p.checkpoint,codes:c.codes})}
  // recent unexpected errors
  const recent=(errors()||[]).filter(e=>now()-Date.parse(e.at)<24*3600_000).slice(0,30);const seen=new Set(issues.map(i=>i.code));
  for(const e of recent){const code=classify(e.message)[0];if(code&&!seen.has(code)){seen.add(code);add('ERROR:'+e.id,'Recent error '+e.id,'WARN',e.message,code,{key:code+':'+e.id,evidence:e.message})}}
  const order={high:0,medium:1,low:2};issues.sort((a,b)=>order[a.severity]-order[b.severity]);
  const result={at:iso(),version,status:checks.some(c=>c.status==='FAIL')?'ATTENTION':checks.some(c=>c.status==='WARN')?'WATCH':'HEALTHY',checks,issues};
  st.lastScan={at:result.at,status:result.status,issues:issues.map(i=>i.key)};save();
  return result;
 }
 function fixAvailable(fix,extra={}){
  if(fix==='start-docker'||fix==='start-ollama')return platform==='win32'||!!spawnDetached;
  if(fix==='resume-cloud'||fix==='resume-later'||fix==='resume-local')return !!extra.project&&!!pipe;
  if(fix==='check-fixes')return !!st.policy.feedUrl;
  if(fix==='ask-claude')return true;
  return true;
 }

 // ---------------- Automatic fixes ----------------
 const FIXES={
  async 'start-docker'(){
   if(await docker())return {status:'ALREADY_OK',detail:'Docker is already running.'};
   const exe=platform==='win32'?path.join(process.env.ProgramFiles||'C:\\Program Files','Docker','Docker','Docker Desktop.exe'):null;
   if(!spawnDetached||(platform==='win32'&&!fs.existsSync(exe)))return {status:'MANUAL',detail:'Docker Desktop was not found in its usual place. Follow the steps to start or install it.'};
   spawnDetached(exe||'docker',exe?[]:['info']);
   for(let i=0;i<24;i++){await sleep(5000);if(await docker())return {status:'FIXED',detail:'Docker Desktop started.'}}
   return {status:'PENDING',detail:'Docker Desktop is starting but not ready after 2 minutes. Click Re-check in a minute.'};
  },
  async 'start-ollama'(){
   if(await ollamaModels())return {status:'ALREADY_OK',detail:'Ollama is already running.'};
   const exe=platform==='win32'?path.join(process.env.LOCALAPPDATA||'','Programs','Ollama','ollama app.exe'):null;
   if(!spawnDetached)return {status:'MANUAL',detail:'Start Ollama with the steps shown.'};
   if(exe&&fs.existsSync(exe))spawnDetached(exe,[]);else spawnDetached('ollama',['serve']);
   for(let i=0;i<12;i++){await sleep(2500);if(await ollamaModels())return {status:'FIXED',detail:'Ollama started.'}}
   return {status:'MANUAL',detail:'Ollama did not start. It may not be installed: winget install --id Ollama.Ollama -e'};
  },
  async 'pull-model'({model}){
   if(!model||!MODEL_RE.test(model))throw hold('Choose which model to download.',400);
   if(!(await ollamaModels()))return {status:'MANUAL',detail:'Ollama is not running; start it first (TCL-E102).'};
   st.background['pull:'+model]={status:'DOWNLOADING',at:iso()};save();
   (async()=>{try{const r=await fetchFn('http://127.0.0.1:11434/api/pull',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({model,stream:false}),signal:AbortSignal.timeout(3*3600_000)});
     const ok=r.ok;st.background['pull:'+model]={status:ok?'DONE':'FAILED',at:iso(),detail:ok?'Downloaded':'HTTP '+r.status};log({fix:'pull-model',model,status:ok?'FIXED':'FAILED'})}
    catch(e){st.background['pull:'+model]={status:'FAILED',at:iso(),detail:String(e.message).slice(0,160)};save()}})();
   return {status:'STARTED',detail:'Downloading '+model+' through Ollama. Large models take several minutes; progress is shown in Repair Center.'};
  },
  async 'clean-containers'(){
   if(pipe?.list().some(x=>x.job?.status==='RUNNING'||pipe.busy?.()))return {status:'DEFERRED',detail:'A build is running; leftover containers are cleaned when it finishes.'};
   const r=await run('docker',['ps','-a','--filter','name=tcl-','--format','{{.Names}} {{.Status}}'],10000);if(!r.ok)return {status:'MANUAL',detail:'Docker is not answering (TCL-E101).'};
   const names=r.stdout.split(/\r?\n/).map(l=>l.trim().split(' ')).filter(([n,s])=>/^tcl-(?:build|vdb|install|verify)-/.test(n||'')&&/^(?:Exited|Created|Dead)/.test(s||'')).map(([n])=>n);
   let removed=0;for(const n of names){if((await run('docker',['rm','-f',n],15000)).ok)removed++}
   const nets=await run('docker',['network','ls','--filter','name=tcl-vnet-','--format','{{.Name}}'],8000);let nr=0;
   if(nets.ok)for(const n of nets.stdout.split(/\r?\n/).filter(x=>/^tcl-vnet-/.test(x))){if((await run('docker',['network','rm',n],8000)).ok)nr++}
   return {status:'FIXED',detail:'Removed '+removed+' stopped container(s) and '+nr+' unused network(s).'};
  },
  async 'restore-program'(){
   const integ=checkProgramIntegrity(base);if(integ.status==='VERIFIED')return {status:'ALREADY_OK',detail:'All program files match the manifest.'};
   let manifest;try{manifest=JSON.parse(fs.readFileSync(path.join(base,'TCL-PROGRAM-MANIFEST.json'),'utf8'))}catch{return {status:'MANUAL',detail:'The program manifest is missing; re-run the installer.'}}
   const bdir=path.join(base,'.backups');const backups=fs.existsSync(bdir)?fs.readdirSync(bdir).filter(d=>/^before-v/.test(d)).sort().reverse():[];
   const restored=[],unresolved=[];
   for(const f of [...integ.modified,...integ.missing]){const want=manifest.files[f];if(!want||f.includes('..')){unresolved.push(f);continue}
    let done=false;for(const b of backups){const cand=path.join(bdir,b,...f.split('/'));
     if(fs.existsSync(cand)){const buf=fs.readFileSync(cand);if(sha(buf)===want){const dest=path.join(base,...f.split('/'));
      if(fs.existsSync(dest))fs.copyFileSync(dest,dest+'.tcl-replaced-'+new Date(now()).toISOString().replace(/[:.]/g,'-'));
      writeFileAtomic(dest,buf,{mode:0o644});restored.push(f);done=true;break}}}
    if(!done)unresolved.push(f)}
   audit('repair.program_restored',{restored:restored.length,unresolved:unresolved.length});
   return {status:unresolved.length?(restored.length?'PARTIAL':'MANUAL'):'FIXED',restored,unresolved,
    detail:(restored.length?'Restored '+restored.length+' file(s) from verified backups (your edited copies were kept as *.tcl-replaced-*). ':'')+(unresolved.length?unresolved.length+' file(s) have no verified copy: re-run the installer for v'+version+' or apply a fix pack.':'')};
  },
  async 'resume-cloud'({project,engine}){return resume(project,engine||cloudEngine(),'manual')},
  async 'resume-later'({project}){return resume(project,lastEngine(project)||preferred()||cloudEngine(),'manual')},
  async 'resume-local'({project,engine}){return resume(project,engine&&engine.provider==='ollama'?engine:localEngine(),'manual')},
  async 'check-fixes'(){return {status:'INFO',detail:'Use Repair Center → Fix packs → Check for fixes.'}},
  async 'ask-claude'(){return {status:'INFO',detail:'Use Repair Center → Ask Claude to diagnose.'}}
 };
 // v0.258: the local engine for budget fallbacks — your default if it is local, else the speed test's pick, else the standard coder model.
 const localEngine=()=>{const p=preferred();if(p&&p.provider==='ollama')return p;const m=pipe?.localBench?.()?.recommendation?.model;return {provider:'ollama',model:m||'qwen2.5-coder:7b'}};
 const cloudEngine=()=>{const p=preferred();return p&&p.provider!=='ollama'?p:{provider:'anthropic',model:'claude-sonnet-5-5'}};
 const lastEngine=id=>{try{const p=pipe.get(id);const r=p.revisions.at(-1);return r&&r.provider?{provider:r.provider,model:r.model}:null}catch{return null}};
 async function resume(id,engine,why){
  if(!pipe)throw hold('Build pipeline unavailable.');const p=pipe.get(id);
  if(p.job?.status==='RUNNING')return {status:'ALREADY_RUNNING',detail:'The build is already running.'};
  if(!p.checkpoint)return {status:'MANUAL',detail:'This build has no saved progress to resume (it may already be verified). Use a change request to continue.'};
  if(engine.provider!=='ollama'){const keys=await providerStatus().catch(()=>({}));if(!keys[engine.provider]?.configured)return {status:'MANUAL',detail:'No '+engine.provider+' key is stored. Add one in Build & Ship → Cloud AI keys (TCL-E201).'}}
  const plan=await pipe.buildPlan(id,{provider:engine.provider,model:engine.model,resume:true,repairBudget:2});
  pipe.startBuild(id,plan.digest);
  audit('repair.build_resumed',{project:id,provider:engine.provider,model:engine.model,why});
  return {status:'STARTED',detail:'Resumed the build from its saved progress with '+engine.provider+' / '+engine.model+'.',engine};
 }
 async function fix(key,{project=null,model=null,engine=null,actor=null}={}){
  const code=String(key).split(':')[0];const i=ISSUES[code];if(!i)throw hold('Unknown issue code.',404);
  if(!i.autoFix)throw hold('This issue has no automatic fix; follow the steps shown.',400);
  if(engine&&(!MODEL_RE.test(engine.model||'')||!/^(?:ollama|anthropic|openai)$/.test(engine.provider||'')))throw hold('Invalid engine.',400);
  const proj=project||(/^[A-Za-z0-9_-]{6,64}$/.test(String(key).split(':')[1]||'')?String(key).split(':')[1]:null);
  const res=await FIXES[i.autoFix]({project:proj,model,engine});
  log({fix:i.autoFix,code,project:proj,actor,status:res.status,detail:String(res.detail||'').slice(0,240)});
  audit('repair.fix',{code,fix:i.autoFix,status:res.status});
  return {code,fix:i.autoFix,...res};
 }

 // ---------------- Background: safe fixes + automatic build repair ----------------
 let busy=false;
 async function tick(){
  if(busy)return null;busy=true;const done=[];
  try{
   const res=await scan({deep:true});
   for(const is of res.issues){
    if(is.project){
     if(!st.policy.autoRepair)continue;
     const p=pipe.get(is.project);if(!p.checkpoint||p.job?.status==='RUNNING')continue;
     const tag=is.project+':'+(p.checkpoint.at||'');const n=st.attempts[tag]||0;if(n>=st.policy.maxAutoResumes)continue;
     const age=now()-Date.parse(p.job?.finishedAt||p.checkpoint.at||0);if(age<st.policy.resumeDelayMinutes*60_000)continue;
     let engine=null;const fixId=ISSUES[is.code]?.autoFix;
     const cloudOk=st.policy.cloudPreApproved,last=lastEngine(is.project);
     if(fixId==='resume-cloud')engine=cloudOk?cloudEngine():null;                 // local model stalled / too long / failed checks → stronger cloud model
     else if(fixId==='resume-local')engine=localEngine();                          // cloud spending limit reached → local model, no cost
     else if(fixId==='resume-later')engine=last&&(last.provider==='ollama'||cloudOk)?last:(cloudOk?cloudEngine():null); // transient: same engine again
     if(!engine)continue;
     st.attempts[tag]=n+1;save();
     try{const r=await resume(is.project,engine,'auto');done.push({code:is.code,project:is.project,...r});log({auto:true,fix:'resume',code:is.code,project:is.project,status:r.status,detail:r.detail})}
     catch(e){log({auto:true,fix:'resume',code:is.code,project:is.project,status:'FAILED',detail:String(e.message).slice(0,200)})}
    }else if(st.policy.safeAutoFix&&is.autoFixSafe&&['clean-containers','restore-program'].includes(is.autoFix)){
     try{const r=await fix(is.key,{actor:'auto-repair'});done.push(r)}catch{}
    }
   }
  }finally{busy=false}
  return done;
 }
 // v0.246: record how a build that the Repair Center started actually ended.
 function noteFinished(p){
  const started=[...st.history].reverse().find(h=>h.project===p.id&&h.status==='STARTED');
  if(!started||st.history.some(h=>h.project===p.id&&h.fix==='result'&&h.at>=started.at))return null;
  const last=p.revisions?.at?.(-1);const ok=p.job?.status==='VERIFIED';
  const entry={fix:'result',code:started.code,project:p.id,auto:!!started.auto,status:p.job?.status||'UNKNOWN',
   detail:'"'+p.title+'" '+(ok?'is VERIFIED':'ended '+(p.job?.status||'')+(p.job?.status==='FAILED'?' — see "What went wrong" on the project':''))+(last?' (r'+last.n+')':'')};
  log(entry);return entry;
 }
 function policy(){return {...st.policy}}
 function setPolicy(input={}){
  const p={...st.policy};
  for(const k of ['safeAutoFix','autoRepair','cloudPreApproved'])if(k in input)p[k]=!!input[k];
  if('maxAutoResumes' in input)p.maxAutoResumes=Math.max(0,Math.min(5,parseInt(input.maxAutoResumes,10)||0));
  if('resumeDelayMinutes' in input)p.resumeDelayMinutes=Math.max(1,Math.min(120,parseInt(input.resumeDelayMinutes,10)||5));
  if('scanMinutes' in input)p.scanMinutes=Math.max(5,Math.min(240,parseInt(input.scanMinutes,10)||10));
  if('feedUrl' in input){const u=input.feedUrl;if(u===null||u==='')p.feedUrl=null;else{let x;try{x=new URL(u)}catch{throw hold('Fix feed URL is not valid.',400)}
   if(x.protocol!=='https:'||x.username||x.password)throw hold('The fix feed must be an https:// address without credentials.',400);p.feedUrl=x.href}}
  st.policy=p;save();audit('repair.policy',{autoRepair:p.autoRepair,cloudPreApproved:p.cloudPreApproved,safeAutoFix:p.safeAutoFix});return {...p};
 }
 function history(limit=60){return st.history.slice(-limit).reverse()}
 function background(){return {...st.background}}
 function diagnoseProject(id){const p=pipe.get(id);const c=classifyBuild(p);if(!c)return {status:p.job?.status||'IDLE',issues:[]};
  return {status:p.job.status,resumable:!!p.checkpoint,issues:c.codes.map(code=>({...instructions(code,{version,model:modelFrom(c.evidence)}),autoFixSafe:AUTO_FIX_SAFE.has(ISSUES[code].autoFix)})),evidence:redactText(c.evidence)}}
 return {scan,fix,tick,policy,setPolicy,history,background,diagnoseProject,noteFinished,lastScan:()=>st.lastScan};
}
