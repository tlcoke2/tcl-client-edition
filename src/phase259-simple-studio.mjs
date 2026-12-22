/** TCL v0.270.0 — Phases 259–266: Simple Studio — from plain English to a running app.
 *
 * One box: "I want a booking website for my hair salon called Bella." The Workbench works out what
 * kind of software that is, asks at most two simple questions (with sensible answers already
 * chosen), then designs, builds, tests and publishes it — calling the same audited pipeline as the
 * expert screens. The person's "Build it" click is the approval; every step is recorded.
 *
 * It stops and asks the person only when it must: data would be deleted, a security finding blocks
 * the release, a credential was found in the description, or a fix would cost money.
 *
 * Changes are also plain English. Requests about the overall look ("make it navy with bigger text")
 * change design tokens and are published in seconds with no AI cost; anything else is built and
 * tested as a new revision by the AI and published when every check passes. Every change can be undone.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {buildSpec,PROFILES,MOOD_LABELS} from './phase150-ship-spec.mjs';
import {parseStyleRequest,describeLook} from './phase260-style-intent.mjs';
import {writeFileAtomic} from './phase208-reliability.mjs';
import {ISSUES} from './phase223-issues.mjs';

const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const clean=(v,n)=>String(v??'').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,' ').replace(/\s+/g,' ').trim().slice(0,n);
const ID=/^[a-f0-9]{24}$/;

export const KIND_TEXT={'static-web':'a website','node-web-app':'a web app that saves information','react-node-postgres':'a full web app with a database and sign-in','python-fastapi':'a Python web app with a database'};
const STEP_LABELS={understand:'Understanding your idea',design:'Designing the look',build:'Writing the code',test:'Testing everything',publish:'Putting it online',apply:'Applying the new look'};
// Friendly names for pipeline stages.
const STAGE_TEXT=[[/ARCH/,'design','Planning the pages and the data'],[/GENERATE|BATCH|WRITE/,'build','Writing the code'],[/REPAIR|FIX/,'build','Fixing problems the tests found'],
 [/INSTALL|DEPEND/,'test','Installing vetted building blocks'],[/VERIFY|TEST|E2E|BROWSER|SECURITY|SCAN/,'test','Testing everything'],[/IMAGE|BACKUP|MIGRATE|START|HEALTH/,'publish','Putting it online']];

/** A short name from the description: "called Bella", "named “Fresh Bakes”", or "for my bakery" → "My Bakery". */
export function titleFrom(text,entities=[]){
 const t=clean(text,600);
 const q=t.match(/\b(?:called|named|name it|brand(?:ed)? as)\s+["“'‘]?([A-Z0-9][\w&'’ -]{1,40}?)["”'’]?(?=[.,;!?]|\s+(?:that|which|with|for|where|to|and|so)\b|$)/i);
 if(q)return clean(q[1],60);
 const f=t.match(/\bfor\s+(?:my|our|a|an|the)\s+([a-z][a-z' -]{2,40}?)(?=[.,;!?]|\s+(?:that|which|with|where|to|and|so|in|business|company)\b|$)/i);
 if(f){const w=f[1].trim().split(/\s+/).slice(0,4).join(' ');return clean('My '+w.replace(/\b\w/g,c=>c.toUpperCase()),60)}
 if(entities.length){const T=w=>w.replace(/\b\w/g,c=>c.toUpperCase());const names=entities.slice(0,2).map(e=>T(e.name.replace(/_/g,' ')+'s'));return clean(names.join(' & ')+(entities.length>2?' & More':''),60)}
 const w=t.replace(/^(?:i|we)\s+(?:want|need|would like)\s+(?:to (?:build|make|create|have)\s+)?(?:a|an)?\s*/i,'').split(/\s+/).slice(0,5).join(' ');
 return clean(w.replace(/[.,;!?]+$/,'').replace(/^\w/,c=>c.toUpperCase()),60)||'My project';
}
const LOGIN=/\b(log ?in|sign ?in|sign ?up|accounts?|password|members?|staff|employees?|admins?|roles?|private|only (?:me|us|staff))\b/i;

export function openSimpleStudio({pipe,privateDir,repair=null,preferred=()=>null,localModel=()=>'qwen2.5-coder:7b',cloudReady=async()=>false,audit=()=>{},now=()=>Date.now(),sleep=ms=>new Promise(r=>setTimeout(r,ms)),pollMs=2000,maxFixes=2}){
 const dir=path.join(privateDir,'simple');const file=path.join(dir,'runs.json');
 let runs=[];try{runs=JSON.parse(fs.readFileSync(file,'utf8')).runs||[]}catch{}
 // A run that was in progress when the Workbench stopped is reported honestly, not left spinning.
 for(const r of runs)if(r.status==='RUNNING'){r.status='STOPPED';r.message='The Workbench was restarted while this was running. Press “Try again” to continue — finished work is kept.'}
 const save=()=>{try{fs.mkdirSync(dir,{recursive:true});writeFileAtomic(file,JSON.stringify({runs:runs.slice(-60)}))}catch{}};
 const iso=()=>new Date(now()).toISOString();
 const view=r=>r&&({...r,steps:r.steps.map(s=>({...s,label:STEP_LABELS[s.id]}))});

 function engineFor(choice){
  if(choice&&choice.provider&&choice.model)return {provider:choice.provider,model:choice.model};
  const p=preferred();if(p)return p;
  return {provider:'ollama',model:localModel()};
 }
 /** Read a plain-English idea back to the person, with at most two questions. Nothing is created. */
 function understand(text){
  const t=clean(text,4000);if(t.length<12)throw hold('Tell me a little more — one or two sentences about what it is for and who will use it.',400);
  const brief=t.length>=25?t:t+' — please build this.';
  let spec=buildSpec({title:'My project',brief});const title=titleFrom(t,spec.entities.filter(e=>e.name!=='item'||/\bitems?\b/i.test(t)));spec=buildSpec({title:title.length>=3?title:'My project',brief,profile:spec.profile});
  const login=LOGIN.test(t);const data=spec.profile!=='static-web';
  // Sign-in needs the platform's own secure authentication, which comes with the full app type.
  if(login&&data&&spec.profile!=='react-node-postgres'&&spec.profile!=='python-fastapi')spec=buildSpec({title:spec.title,brief,profile:'react-node-postgres'});
  const questions=[];
  if(data&&!login)questions.push({id:'signIn',text:'Should people sign in before they can see or change the information?',options:[{value:false,label:'No, keep it open on this computer'},{value:true,label:'Yes, with an admin and staff accounts'}],default:false});
  if(!data&&/\b(book|booking|appointments?|orders?|sign ?ups?|enquir|contact form|newsletter|reservations?)\b/i.test(t))
   questions.push({id:'saveForms',text:'Should the website keep what visitors send you (bookings, messages) so you can see them later?',options:[{value:false,label:'No — show my email and phone so they contact me'},{value:true,label:'Yes, save them (makes it a small app)'}],default:false});
  const pages=spec.pages.map(p=>p.name);
  return {title:spec.title,profile:spec.profile,kind:KIND_TEXT[spec.profile],
   summary:[ 'I will make '+KIND_TEXT[spec.profile]+' called “'+spec.title+'”.',
    pages.length?'Pages: '+pages.join(', ')+'.':null,
    spec.entities.length?'It keeps track of: '+spec.entities.map(e=>e.name+'s').join(', ')+'.':null,
    login&&spec.auth?.enabled?'People sign in; roles: '+spec.auth.roles.join(', ')+'.':null,
    'Look: '+describeLook(spec.design)+'.'].filter(Boolean),
   look:spec.design,moods:MOOD_LABELS,questions};
 }
 function newRun(kind,projectId,title,steps){
  const r={id:randomBytes(8).toString('hex'),kind,projectId,title,status:'RUNNING',step:steps[0],steps:steps.map((id,i)=>({id,state:i?'todo':'active'})),message:STEP_LABELS[steps[0]]+'…',detail:null,url:null,startedAt:iso(),finishedAt:null,fixes:0,said:[],actions:[]};
  runs.push(r);save();return r;
 }
 function step(r,id,message){let seen=false;for(const s of r.steps){if(s.id===id){s.state='active';seen=true}else if(!seen)s.state='done';else if(s.state!=='done')s.state='todo'}
  r.step=id;r.message=message||STEP_LABELS[id]+'…';save()}
 function finish(r,status,message,extra={}){r.status=status;r.message=message;Object.assign(r,extra);r.finishedAt=iso();
  if(status==='DONE')for(const s of r.steps)s.state='done';else{const a=r.steps.find(s=>s.state==='active');if(a)a.state=status==='NEEDS_YOU'?'waiting':'failed'}
  save();audit('simple.run_'+status.toLowerCase(),{run:r.id,project:r.projectId,kind:r.kind})}
 const proj=id=>pipe.get(id);
 async function waitIdle(r){let n=0;while(pipe.busy()){if(n++%15===0){r.message='Waiting for another build to finish…';save()}await sleep(pollMs)}}
 async function waitJob(r,id){
  for(;;){const p=proj(id);const j=p.job;if(!j||j.status!=='RUNNING')return p;
   const hit=STAGE_TEXT.find(([re])=>re.test(String(j.stage||'')));if(hit&&r.step!==hit[1]&&r.steps.some(s=>s.id===hit[1]))step(r,hit[1],hit[2]+'…');
   else if(hit&&r.message!==hit[2]+'…'){r.message=hit[2]+'…';save()}
   await sleep(pollMs)}
 }
 const verified=p=>[...p.revisions].reverse().find(x=>x.verification?.status==='PASS'&&(x.gates||[]).every(g=>g.status!=='FAIL'));
 /** Explain a stopped build in plain words; fix it automatically when that is free and safe. */
 async function recover(r,id,engine){
  for(;;){
   const p=proj(id);if(p.job?.status==='VERIFIED'||p.job?.status==='LIVE')return p;
   let d=null;try{d=repair?.diagnoseProject(id)}catch{}
   const issue=d?.issues?.[0];
   const fx=ISSUES[issue?.code]?.autoFix||'';
   // Free and safe: infrastructure fixes, or resuming with the local AI (no cost, no data leaves the PC).
   const freeFix=issue&&(issue.autoFixSafe||fx==='resume-local'||(fx==='resume-later'&&engine.provider==='ollama'));
   if(issue&&freeFix&&r.fixes<maxFixes){r.fixes++;step(r,'build','Found a problem ('+issue.title.toLowerCase()+'). Fixing it automatically…');
    let res=null;try{res=await repair.fix(issue.code+':'+id,{engine:engine.provider==='ollama'?engine:null,actor:'simple-studio'})}catch(e){res={status:'FAILED',detail:e.message}}
    if(res?.status==='STARTED'){await sleep(pollMs);await waitJob(r,id);continue}
    if(res?.status==='FIXED')continue}
   const why=issue?issue.title+'. '+issue.cause:explainLog(p.job?.log||[]);
   r.actions=[...(issue?.code&&ISSUES[issue.code]?.autoFix?[{id:'fix',label:'Fix it for me',code:issue.code}]:[]),{id:'retry',label:'Try again'},{id:'expert',label:'Open in Expert mode'}];
   finish(r,'NEEDS_YOU','I couldn’t finish this on my own. '+clean(why,500),{detail:issue?{code:issue.code,steps:(issue.steps||[]).map(s=>s.text)}:null});
   return null;
  }
 }
 async function publish(r,id,n){
  step(r,'publish');await waitIdle(r);
  const plan=await pipe.deployPlan(id,n);
  if(plan.destructiveMigrations?.length){r.actions=[{id:'expert',label:'Review in Expert mode'}];
   finish(r,'NEEDS_YOU','This change would delete or change saved information ('+plan.destructiveMigrations.join(', ')+'). I won’t do that without you — review it in Expert mode.');return false}
  const {done}=pipe.startDeploy(id,plan.digest,pipe.DEPLOY_CONFIRMATION);await done;
  const p=proj(id);
  r.revision=n;
  if(p.live&&p.live.revision===n){finish(r,'DONE',(r.kind==='create'?'Your '+(p.fullStack||p.profile!=='static-web'?'app':'website')+' is ready':'Done — your change is live')+'.',{url:p.live.url});return true}
  r.actions=[{id:'retry',label:'Try again'},{id:'expert',label:'Open in Expert mode'}];
  finish(r,'NEEDS_YOU','It was built and tested, but it didn’t start correctly, so '+(p.live?'the previous version is still running':'nothing was published')+'. '+clean((p.job?.log||[]).slice(-1)[0]?.msg||'',300));return false;
 }
 async function build(r,id,engine,instruction=''){
  await waitIdle(r);step(r,'build');
  const p0=proj(id);
  const plan=await pipe.buildPlan(id,{provider:engine.provider,model:engine.model,instruction,repairBudget:2,generation:'auto',baseRevision:instruction?(p0.live?.revision??verified(p0)?.n??null):null});
  const {done}=pipe.startBuild(id,plan.digest);await done.catch(()=>{});
  let p=proj(id);
  if(p.job?.status!=='VERIFIED'){p=await recover(r,id,engine);if(!p)return null}
  step(r,'test','Every check passed.');return verified(p)?.n??null;
 }
 const go=(r,fn)=>{fn().catch(e=>{if(r.status==='RUNNING'){r.actions=[{id:'retry',label:'Try again'},{id:'expert',label:'Open in Expert mode'}];finish(r,'NEEDS_YOU',plain(e.message))}})};
 // The most useful line of a build log, in plain words.
 function explainLog(log){
  const lines=log.map(l=>String(l.msg||'')).reverse();
  for(const l of lines){const t=plain(l,null);if(t)return t}
  if(lines.some(l=>/no valid candidate|Unresolved failures|did not pass/i.test(l)))return 'The AI could not produce code that passes every test within its attempts. Try again (it often works the second time), use Claude for this build, or describe the app a little more simply.';
  return 'The build did not pass its tests.';
 }
 // Plain-language versions of the most common stops.
 function plain(m,fallback=undefined){m=String(m||'');
  if(/Outbound secret screen/i.test(m))return 'Your description seems to contain a password or key, so nothing was sent to the AI. Remove it and try again.';
  if(/Security release gate/i.test(m))return 'The security check found a problem that must be fixed before this can go online. Open it in Expert mode → Security Center.';
  if(/Docker/i.test(m)&&/not running|HOLD|unavailable|daemon/i.test(m))return 'Docker Desktop isn’t running. Start it, then press “Try again”.';
  if(/Ollama/i.test(m))return 'The local AI (Ollama) isn’t answering. Start Ollama, then press “Try again”.';
  if(/Cloud spending limit/i.test(m))return 'Your cloud spending limit was reached. Press “Try again” to finish with the free local AI, or raise the limit.';
  if(/HTTP 401|invalid x-api-key|authentication_error|API key/i.test(m))return 'The cloud AI key was refused. Check it in Expert mode → Cloud AI keys, or build with the free local AI.';
  if(/timed out|sent nothing for/i.test(m))return 'The AI took too long to answer. A smaller local model, or Claude, is faster — then press “Try again”.';
  return fallback===undefined?clean(m,400):fallback}

 /** Create, build, test and publish from a description. */
 function start({text,answers={},look=null,engine=null,orgId='default',actor=null}){
  const u=understand(text);let brief=clean(text,4000);
  if(answers.signIn===true)brief+=' People must sign in. Roles: admin, staff and viewer (secure login).';
  if(answers.saveForms===true)brief+=' Store submissions in a database and show them on an admin dashboard.';
  if(brief.length<25)brief+=' — please build this.';
  const profile=answers.signIn===true?'react-node-postgres':answers.saveForms===true?'node-web-app':u.profile;
  const e=engineFor(engine);
  const p=pipe.create({title:u.title.length>=3?u.title:'My project',brief,profile,orgId});
  const r=newRun('create',p.id,p.title,['understand','design','build','test','publish']);r.engine=e;
  audit('simple.create',{project:p.id,actor,profile:p.profile,engine:e.provider+':'+e.model});
  go(r,async()=>{
   step(r,'design','Choosing colours, fonts and layout…');
   if(look&&typeof look==='object')pipe.restyle(p.id,look,{actor});
   pipe.autoApprove(p.id,{actor});
   const n=await build(r,p.id,e);if(n==null)return;
   await publish(r,p.id,n);
  });
  return view(r);
 }
 /** Apply a plain-English change to a project. */
 function change(projectId,{text,engine=null,actor=null}){
  if(!ID.test(String(projectId)))throw hold('Unknown project.',404);
  const t=clean(text,3000);if(t.length<3)throw hold('Describe the change in a few words.',400);
  const p0=proj(projectId);if(pipe.busy()===projectId)throw hold('This project is busy. Wait for the current step to finish.');
  const parsed=parseStyleRequest(t);const e=engineFor(engine);
  const r=newRun(parsed.styleOnly?'style':'change',projectId,p0.title,parsed.styleOnly?['understand','apply','publish']:['understand','build','test','publish']);
  r.said=parsed.said;r.request=t;r.engine=e;audit('simple.change',{project:projectId,actor,styleOnly:parsed.styleOnly,said:parsed.said});
  go(r,async()=>{
   if(parsed.hasStyle){if(parsed.styleOnly)step(r,'apply','Applying: '+parsed.said.join(', ')+'…');pipe.restyle(projectId,parsed.design,{actor})}
   if(!parsed.rest){
    const p=proj(projectId);
    if(!p.revisions.length){finish(r,'DONE','New look saved: '+parsed.said.join(', ')+'. It will be used when the app is built.');return}
    const n=pipe.styleRevision(projectId);if(n==null){finish(r,'DONE','New look saved. It will be used for the next build.');return}
    if(!p.live){finish(r,'DONE','New look ready (not published, because this project is not online yet).');return}
    await publish(r,projectId,n);return}
   if(proj(projectId).specApproved!==true)pipe.autoApprove(projectId,{actor});
   const n=await build(r,projectId,e,parsed.rest);if(n==null)return;
   await publish(r,projectId,n);
  });
  return view(r);
 }
 /** Undo the last change: the previous look, or the previous published revision. */
 async function undo(projectId,{actor=null}={}){
  const p=proj(projectId);const last=[...runs].reverse().find(x=>x.projectId===projectId&&x.status==='DONE'&&(x.kind==='style'||x.kind==='change'));
  if(!last)throw hold('There is nothing to undo yet.',400);
  const r=newRun('undo',projectId,p.title,['apply','publish']);
  go(r,async()=>{
   if(last.kind==='style'){pipe.undoStyle(projectId,{actor});const n=pipe.styleRevision(projectId);
    if(p.live&&n!=null){await publish(r,projectId,n)}else finish(r,'DONE','The previous look is back.');}
   else{const deps=(proj(projectId).deployments||[]).filter(d=>d.status==='LIVE');const prev=deps.length>1?deps.at(-2).revision:null;
    if(prev==null){finish(r,'NEEDS_YOU','There is no earlier published version to go back to.');return}
    step(r,'publish','Going back to the previous version…');await waitIdle(r);
    const rb=await pipe.rollback(projectId,prev,'ROLLBACK');if(rb?.done)await rb.done;
    const q=proj(projectId);q.live?.revision===prev?finish(r,'DONE','The previous version is back online.',{url:q.live.url}):finish(r,'NEEDS_YOU','Going back did not finish. Open Expert mode to see why.')}
   last.undone=true;save();
  });
  return view(r);
 }
 function retry(runId,{actor=null,useFix=false}={}){
  const old=runs.find(x=>x.id===runId);if(!old)throw hold('Unknown run.',404);if(old.status==='RUNNING')throw hold('It is still running.');
  const p=proj(old.projectId);const e=old.engine||engineFor(null);
  const r=newRun(old.kind==='create'?'create':'change',old.projectId,p.title,old.kind==='create'?['build','test','publish']:['build','test','publish']);r.engine=e;r.retryOf=old.id;
  go(r,async()=>{
   if(useFix&&old.detail?.code&&repair){step(r,'build','Fixing: '+(ISSUES[old.detail.code]?.title||'the problem')+'…');const res=await repair.fix(old.detail.code+':'+old.projectId,{actor});if(res?.status==='STARTED'){await sleep(pollMs);await waitJob(r,old.projectId)}}
   let q=proj(old.projectId);let n=verified(q)?.n??null;
   const fresh=n!=null&&q.revisions.find(x=>x.n===n)?.specSha256===q.spec.specSha256&&(!old.request||q.revisions.at(-1)?.n===n);
   if(!fresh||q.job?.status==='FAILED'||q.job?.status==='HOLD'){
    // Continue from saved progress when there is some; otherwise build again.
    if(q.checkpoint&&q.fullStack){await waitIdle(r);step(r,'build','Continuing from where it stopped…');const plan=await pipe.buildPlan(old.projectId,{provider:e.provider,model:e.model,resume:true,repairBudget:2});
     const {done}=pipe.startBuild(old.projectId,plan.digest);await done.catch(()=>{});q=proj(old.projectId);if(q.job?.status!=='VERIFIED'){q=await recover(r,old.projectId,e);if(!q)return}n=verified(q).n}
    else{n=await build(r,old.projectId,e,old.request?parseStyleRequest(old.request).rest:'');if(n==null)return}}
   if(q.live?.revision===n){finish(r,'DONE','It is already online.',{url:q.live.url});return}
   await publish(r,old.projectId,n);
  });
  return view(r);
 }
 /** v0.282: the project's versions in plain words, newest first. */
 function history(projectId){
  const p=proj(projectId);const liveN=p.live?.revision??null;const wasLive=new Set((p.deployments||[]).filter(d=>d.status==='LIVE').map(d=>d.revision));
  const byRev=new Map(runs.filter(x=>x.projectId===projectId&&x.revision!=null).map(x=>[x.revision,x]));
  const ok=r=>r.verification?.status==='PASS'&&(r.gates||[]).every(g=>g.status!=='FAIL');
  return [...p.revisions].reverse().map(v=>{const run=byRev.get(v.n);
   const what=v.kind==='generate'?'First version':v.kind==='style'?(run?.said?.length?'New look: '+run.said.join(', '):'New look'):
    v.kind==='repair'?'Automatic fix of problems found by the tests':(run?.request||v.instruction||v.summary||'Change');
   return {n:v.n,at:v.at,what:clean(what,200),kind:v.kind,passed:ok(v),live:v.n===liveN,wasLive:wasLive.has(v.n),by:v.cloud?'Claude':'local AI',
    canRestore:v.n!==liveN&&ok(v)&&(wasLive.has(v.n)||v.specSha256===p.spec.specSha256)}});
 }
 /** Put an earlier version back online. */
 function restore(projectId,n,{actor=null}={}){
  const p=proj(projectId);const v=p.revisions.find(x=>x.n===Number(n));if(!v)throw hold('Unknown version.',404);
  if(p.live?.revision===v.n)throw hold('That version is already online.');
  const r=newRun('undo',projectId,p.title,['apply','publish']);r.request='Go back to version '+v.n;
  go(r,async()=>{await waitIdle(r);step(r,'publish','Putting version '+v.n+' back online…');
   const wasLive=(proj(projectId).deployments||[]).some(d=>d.revision===v.n&&d.status==='LIVE');
   if(wasLive){const rb=await pipe.rollback(projectId,v.n,'ROLLBACK').catch(e=>({error:e}));
    if(rb?.error){if(!/no longer exists/.test(rb.error.message)){finish(r,'NEEDS_YOU',plain(rb.error.message));return}}
    else{if(rb?.done)await rb.done;const q=proj(projectId);if(q.live?.revision===v.n){r.revision=v.n;finish(r,'DONE','Version '+v.n+' is back online.',{url:q.live.url})}else finish(r,'NEEDS_YOU','Going back did not finish. Open Expert mode to see why.');return}}
   if(v.specSha256!==proj(projectId).spec.specSha256){finish(r,'NEEDS_YOU','Version '+v.n+' was made for an earlier description of the app, so it can’t be published again from here. Open Expert mode to review it.');return}
   await publish(r,projectId,v.n);
  });
  audit('simple.restore',{project:projectId,actor,revision:v.n});return view(r);
 }
 function list({projectId=null}={}){return runs.filter(r=>!projectId||r.projectId===projectId).slice(-20).reverse().map(view)}
 function get(id){return view(runs.find(r=>r.id===id))||null}
 return {understand,start,change,undo,retry,list,get,history,restore,titleFrom};
}
