/** TCL Phases 71–72 — transparent local-first router + immutable regression evidence.
 * Router makes no network call, has no tools or source write privileges.
 * No provider output is silently used as model-training data.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash,createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const sha=b=>createHash('sha256').update(b).digest('hex');
const makeHold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const EVAL_FILES=Object.freeze(['test/phase660-unified-router.test.mjs','test/phase690-hybrid-reasoning.test.mjs']);
const EXPECTED_TEST_COUNT=13; // 8 pinned Phase 66 + 5 pinned Phase 69 assertions.
function pinnedTapSummary(stdout){
 const output=String(stdout||'');
 const count=(name)=>{
  const lines=[...output.matchAll(new RegExp('^# '+name+' ([0-9]+)\\s*$', 'gm'))];
  return lines.length===1?Number(lines[0][1]):null;
 };
 const tests=count('tests'),pass=count('pass'),fail=count('fail');
 const skipped=count('skipped'),cancelled=count('cancelled'),todo=count('todo');
 const valid= /^TAP version 13\s*$/m.test(output) && tests===EXPECTED_TEST_COUNT && pass===EXPECTED_TEST_COUNT && fail===0 && skipped===0 && cancelled===0 && todo===0;
 return {valid,tests,pass,fail,skipped,cancelled,todo};
}

const expected=Object.freeze({
 'test/phase660-unified-router.test.mjs':'5ac1d1265fe955cbed7a937198a265fb65d5eb2b55cca382cf9d2a3a26f931af',
 'test/phase690-hybrid-reasoning.test.mjs':'551c82161a2d3a2e2b14903cd1c30d2710bc16c04be403e3c1d66160a2e23d55'
});
const sanitize=(s,min=20,max=2200)=>typeof s==='string'&&s.trim().length>=min&&s.length<=max&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(s);
function vocabulary(prompt){
 const p=prompt.toLowerCase();
 const fullstack=/(?:database|postgres|sqlite|api\b|backend|server|authentication|login|tenant|customers? records|crm|medical records)/.test(p);
 const website=/(?:web\s*site|landing page|marketing page|responsive page|brochure site|blog)/.test(p);
 const code=/(?:code|repository|bug|refactor|typescript|python|javascript|module|dependency|tests?)/.test(p);
 const complex=/(?:threat model|data residency|regulatory|security architecture|distributed systems|multi.region|migration strategy|zero trust|clinical safety)/.test(p);
 return {fullstack,website,code,complex};
}
export function routeEngineeringRequest({prompt,mode='auto',localModels=[],cloudAvailable=false}){
 if(!sanitize(prompt))throw makeHold('Provide a bounded development instruction (20–2200 characters).',400);
 if(!['auto','local-only','consultation-suggested'].includes(mode))throw makeHold('Unknown model-routing preference.',400);
 if(!Array.isArray(localModels))throw makeHold('Local model registry is invalid.',400);
 const models=localModels.filter(x=>typeof x==='string'&&/^[\w./:-]{2,120}$/.test(x)&&!/:cloud$/i.test(x)).slice(0,20);
 const v=vocabulary(prompt);
 const capability=v.fullstack?'FULLSTACK_LAB':v.website&&!v.code?'WEBSITE_FACTORY':'AI_CODING_AGENT';
 const recommendedModel=models.find(x=>/coder|code/i.test(x))||models[0]||null;
 const optionalEscalation=mode!=='local-only'&&(v.complex||mode==='consultation-suggested');
 return {
  capability,localModel:recommendedModel,localReadiness:!!recommendedModel,
  reasoningRoute:optionalEscalation?'OPTIONAL_CLOUD_REVIEW':'LOCAL_ONLY',
  cloudConfigured:!!cloudAvailable,
  notice:optionalEscalation?'For complex work, optionally prepare an exact-text OpenAI consultation in the existing Advanced Reasoning panel. NO CLOUD CALL IS MADE.':'Use local tools first. No network requests or source changes are performed by routing.',
  nextStep:capability==='WEBSITE_FACTORY'?'Unified AI Desk → Website candidate':capability==='FULLSTACK_LAB'?'Unified AI Desk → Full-stack candidate':'Unified AI Desk → AI Source',
  warnings:[...(!recommendedModel?['No registered LOCAL coding model detected.'] : []),...(v.fullstack?['Generated backend and database require real compilation, security review and user acceptance.']:[])],
  disclaimer:'Planning only. Not a verified build, not autonomous execution, not model training.'
 };
}
function encryptedLedger(dir){
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const k=path.join(dir,'phase72-evals.key'),f=path.join(dir,'phase72-evals.enc');
 if(fs.existsSync(f)&&!fs.existsSync(k))throw makeHold('Encrypted evaluation key missing. HOLD.');
 if(!fs.existsSync(k))fs.writeFileSync(k,randomBytes(32),{flag:'wx',mode:0o600});
 const key=fs.readFileSync(k);if(key.length!==32)throw makeHold('Invalid evaluation encryption key.');
 let state=[];
 if(fs.existsSync(f))try{
   const b=fs.readFileSync(f);if(b.length<29)throw Error('short');
   const d=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));d.setAAD(Buffer.from('TCL_EVALS_72'));d.setAuthTag(b.subarray(12,28));
   state=JSON.parse(Buffer.concat([d.update(b.subarray(28)),d.final()]).toString());
   if(!Array.isArray(state)||state.length>30)throw Error('state');
 }catch{throw makeHold('Encrypted evaluation ledger integrity HOLD. Restore the original key and data.');}
 function save(){
  const nonce=randomBytes(12),c=createCipheriv('aes-256-gcm',key,nonce);c.setAAD(Buffer.from('TCL_EVALS_72'));
  const encrypted=Buffer.concat([c.update(JSON.stringify(state.slice(-20))),c.final()]);
  const b=Buffer.concat([nonce,c.getAuthTag(),encrypted]);
  const tmp=f+'.tmp-'+randomBytes(4).toString('hex');fs.writeFileSync(tmp,b,{flag:'wx',mode:0o600});fs.renameSync(tmp,f);
 }
 return {state,save};
}
export function openEngineeringEvaluations({privateDir,appDir,runner=spawnSync,now=()=>Date.now(),env=process.env}){
 const store=encryptedLedger(path.resolve(privateDir));let busy=false;
 function history(){return store.state.slice(-10).reverse().map(x=>({...x}));}
 function run({consent,confirmation}){
  if(consent!==true||confirmation!=='RUN TRUSTED REGRESSION EVALUATION')throw makeHold('Explicit owner consent required.',403);
  if(busy)throw makeHold('Evaluation already running.');
  const list=[];
  for(const name of EVAL_FILES){
   const target=path.join(appDir,name);
   if(!fs.existsSync(target)||!fs.statSync(target).isFile()||fs.lstatSync(target).isSymbolicLink())throw makeHold('Trusted test missing or invalid: '+name);
   const digest=sha(fs.readFileSync(target));
   if(digest!==expected[name])throw makeHold('Trusted regression test changed. HOLD: '+name);
   list.push({name,sha256:digest});
  }
  busy=true;
  const childEnv={PATH:env.PATH||env.Path||'',SystemRoot:env.SystemRoot||'',TEMP:env.TEMP||env.TMP||'/tmp',TMP:env.TMP||env.TEMP||'/tmp',HOME:env.HOME||'',USERPROFILE:env.USERPROFILE||'',NODE_ENV:'test'};
  // A strictly allowlisted, hash-pinned set of the workbench's OWN regression tests.
  // Secrets and provider credentials are not inherited by the child process.
  try{
   const proc=runner(process.execPath,['--test','--test-concurrency=1','--test-reporter=tap',...EVAL_FILES],{cwd:appDir,encoding:'utf8',timeout:30000,maxBuffer:400_000,env:childEnv,windowsHide:true});
   // Node 23+ defaults to the human-readable spec reporter, even when stdout is piped.
   // Pin TAP and require genuine 13/13 with zero skips/cancellations, not just exit 0.
   const summary=pinnedTapSummary(proc.stdout);
   const passed=proc.status===0&&!proc.error&&summary.valid;
   const reason=passed?'VERIFIED_TAP_PASS':proc.error?'RUNNER_ERROR':proc.status!==0?'TESTS_FAILED':'INCOMPLETE_OR_INVALID_TAP_REPORT';
   const result={id:randomBytes(12).toString('hex'),at:new Date(now()).toISOString(),status:passed?'PASS':'HOLD',
      checks:list,exitCode:Number.isInteger(proc.status)?proc.status:null,reporter:'tap',reportedTests:summary.tests,reasonCode:reason,
      findings:passed?'Trusted local regression subset completed with 13 passing tests, no failures or skips. This is NOT an assessment of a generated application or model intelligence.':'Trusted local regression HOLD ('+reason+'). The runner exited '+String(proc.status)+', reported '+String(summary.tests)+' tests and '+String(summary.fail)+' failures. No release or model-quality claim is authorised.',
      evidenceSha256:sha(JSON.stringify({files:list,stdout:proc.stdout||'',exitCode:proc.status,error:proc.error?.name||null})),
      source:'LOCAL_TESTS_ONLY',providerRequests:0};
   store.state.push(result);if(store.state.length>20)store.state.splice(0,store.state.length-20);store.save();return result;
  }finally{busy=false;}
 }
 return {history,run,allowedTests:EVAL_FILES.slice()};
}
