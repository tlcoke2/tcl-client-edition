/**
 * TCL Phases 67–69 — optional OpenAI API reasoning consultation + local,
 * user-owned engineering practices. This is NOT ChatGPT subscription access,
 * model-weight training, distillation, or a cloud fallback for local agents.
 *
 * Outbound disclosure is reviewed and approved ONCE for a digest-bound plan.
 * No project files, secrets, private database, or conversation history are
 * gathered automatically. Cloud output is advisory, never executable code.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual} from 'node:crypto';

const MODELS=Object.freeze(['gpt-6.1-sol','gpt-6.2-sol','gpt-6-astra']);
const DAILY=3,MONTHLY=15,MAX_OUTPUT=1400;
const ENDPOINT='https://api.openai.com/v1/responses';
const sha=text=>createHash('sha256').update(text).digest('hex');
const hold=(message,status=409)=>Object.assign(new Error(message),{statusCode:status});
const singleLine=(s,max=200)=>typeof s==='string'&&s.trim().length>0&&s.length<=max&&!/[\x00-\x1f\x7f]/.test(s);

function confidential(s){
 // Intentionally conservative, because there is no reliable universal secret detector.
 return /-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:sk-(?:proj-)?|ghp_|gho_|github_pat_|AKIA)[A-Za-z0-9_-]{10,}|\bBearer\s+\S+|(?:password|secret|api[_ -]?key|access[_ -]?token|client[_ -]?secret)\s*[:=]\s*\S+|(?:\b\d{3}-\d{2}-\d{4}\b)|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i.test(s);
}
function utcDay(ms){return new Date(ms).toISOString().slice(0,10)}
function utcMonth(ms){return utcDay(ms).slice(0,7)}
function createStore(dir){
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyFile=path.join(dir,'hybrid-review.key'),dataFile=path.join(dir,'hybrid-review.enc');
 if(fs.existsSync(dataFile)&&!fs.existsSync(keyFile))throw hold('Hybrid knowledge encryption key missing. Restore its original key.');
 if(!fs.existsSync(keyFile))fs.writeFileSync(keyFile,randomBytes(32),{flag:'wx',mode:0o600});
 const key=fs.readFileSync(keyFile);if(key.length!==32)throw hold('Invalid encryption key. No state reset permitted.');
 let record={usage:[],lessons:[]};
 if(fs.existsSync(dataFile)){
  try{
   const raw=fs.readFileSync(dataFile);if(raw.length<32)throw Error('Truncated private store');
   const nonce=raw.subarray(0,12),tag=raw.subarray(12,28),body=raw.subarray(28);
   const dec=createDecipheriv('aes-256-gcm',key,nonce);dec.setAAD(Buffer.from('TCL_HYBRID_REVIEW_V1'));dec.setAuthTag(tag);
   const parsed=JSON.parse(Buffer.concat([dec.update(body),dec.final()]).toString('utf8'));
   if(!Array.isArray(parsed.usage)||!Array.isArray(parsed.lessons))throw Error('Invalid private store');
   record=parsed;
  }catch{throw hold('Hybrid store integrity HOLD. Restore encrypted data and key from backup; no state reset.');}
 }
 function save(){
  const nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,nonce);
  cipher.setAAD(Buffer.from('TCL_HYBRID_REVIEW_V1'));
  const data=Buffer.from(JSON.stringify(record)),encrypted=Buffer.concat([cipher.update(data),cipher.final()]);
  const next=path.join(dir,`hybrid-review.enc.tmp-${randomBytes(5).toString('hex')}`);
  fs.writeFileSync(next,Buffer.concat([nonce,cipher.getAuthTag(),encrypted]),{mode:0o600,flag:'wx'});
  fs.renameSync(next,dataFile);
 }
 return {record,save};
}
function redactApiError(status){
 if(status===401)return 'OpenAI API authentication failed. Verify the separate API project key.';
 if(status===402||status===429)return 'OpenAI API billing or rate limit HOLD. Check API project billing/limits.';
 if(status===403)return 'The OpenAI API project is not authorised for this model or request.';
 return 'OpenAI API request failed (HTTP '+status+'). Review the API project, model access and usage limits.';
}
export function openHybridReview(dir,{fetchFn=globalThis.fetch,env=process.env,getApiKey=null,now=()=>Date.now()}={}){
 const {record,save}=createStore(dir);
 const plans=new Map();let busy=false;
 const key=()=>String(getApiKey?getApiKey():env.TCL_OPENAI_API_KEY||'').trim();
 function counts(){const d=utcDay(now()),m=utcMonth(now());return {
   today:record.usage.filter(x=>x.day===d).length,
   month:record.usage.filter(x=>x.month===m).length};}
 function status(){return {configured:/^sk-[\w-]{15,}$/.test(key()),apiBilling:'SEPARATE_FROM_CHATGPT_SUBSCRIPTION',models:MODELS,
    limits:{callsPerUtcDay:DAILY,callsPerUtcMonth:MONTHLY,maxOutputTokens:MAX_OUTPUT},usage:counts(),
    privacy:'No automatic uploads, provider calls or cloud fallback. Prompts leave this machine only with one explicit approval. ChatGPT subscription cannot be used as an API key.',
    training:'NO_MODEL_WEIGHT_TRAINING_OR_DISTILLATION; local approved practice retrieval only',lessonCount:record.lessons.length};}
 function prepare({prompt,model}){
  if(typeof prompt!=='string'||prompt.trim().length<30||prompt.length>2200||/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(prompt))throw hold('Provide 30–2200 characters of non-sensitive, manually reviewed engineering instructions.',400);
  if(!MODELS.includes(model))throw hold('Choose an explicitly supported reasoning model.',400);
  if(confidential(prompt))throw hold('Potential credentials or personal identifiers detected. Remove them locally; no data was sent.',409);
  const c=counts();if(c.today>=DAILY||c.month>=MONTHLY)throw hold('Optional cloud-call quota reached. Local agent remains available.');
  const id=randomBytes(12).toString('hex'),createdAt=now();const clean=prompt.trim();
  const digest=sha(JSON.stringify({model,prompt:clean,id}));
  plans.set(id,{model,prompt:clean,id,digest,expiresAt:createdAt+180_000});
  if(plans.size>30){for(const [k,p] of plans)if(p.expiresAt<=createdAt)plans.delete(k)}
  return {id,digest,model,disclosure:clean,expiresAt:new Date(createdAt+180_000).toISOString(),
   maxOutputTokens:MAX_OUTPUT,notice:'This EXACT text will be transmitted to OpenAI API only after your next confirmation. Token-based API charges are separate from ChatGPT. No source files or history are attached.'};
 }
 async function execute({id,digest,consent,confirmation,acknowledgeApiCharges,acknowledgeDisclosure}){
  if(consent!==true||confirmation!=='SEND TO OPENAI API ONCE'||acknowledgeApiCharges!==true||acknowledgeDisclosure!==true)throw hold('Separate billing and outbound-disclosure consent required.',403);
  const p=plans.get(id);
  if(!p||!singleLine(digest,64)||p.digest.length!==digest.length||!timingSafeEqual(Buffer.from(p.digest),Buffer.from(digest))||p.expiresAt<now())throw hold('Disclosure plan expired, changed or already used. Review a new plan.');
  if(busy)throw hold('Another optional provider call is already running.');
  if(!/^sk-[\w-]{15,}$/.test(key()))throw hold('Configure TCL_OPENAI_API_KEY in the server environment. Your ChatGPT subscription is not an API credential.');
  const c=counts();if(c.today>=DAILY||c.month>=MONTHLY)throw hold('Optional API call quota reached.');
  plans.delete(id);busy=true;
  // Reserve the call prior to network access; a timeout cannot be used to evade quotas.
  record.usage.push({day:utcDay(now()),month:utcMonth(now()),model:p.model,id,status:'ATTEMPT'});
  record.usage=record.usage.slice(-80);save();
  try{
   const response=await fetchFn(ENDPOINT,{method:'POST',redirect:'error',signal:AbortSignal.timeout(60000),headers:{'Authorization':'Bearer '+key(),'Content-Type':'application/json'},
    body:JSON.stringify({model:p.model,store:false,max_output_tokens:MAX_OUTPUT,reasoning:{effort:'medium'},
      instructions:'You are an expert software-architecture reviewer. Provide practical high-level engineering recommendations, risks, a test plan and acceptance criteria. Do not invent test PASS results. Do not request credentials or personal information. Do not provide hidden reasoning traces. You do not have write access, tool execution or a developer system connection.',input:p.prompt})});
   if(!response.ok)throw hold(redactApiError(response.status));
   const data=await response.json();
   const answer=(data.output||[]).flatMap(item=>(item.content||[]).filter(c=>c.type==='output_text').map(c=>c.text||'')).join('\n').trim();
   if(!answer||answer.length>40000)throw hold('Provider returned no bounded visible response text. No local action taken.');
   return {model:p.model,answer,usage:{inputTokens:Number(data.usage?.input_tokens)||0,outputTokens:Number(data.usage?.output_tokens)||0,totalTokens:Number(data.usage?.total_tokens)||0},
    scope:'ADVISORY_ONLY',source:'OPENAI_RESPONSES_API',noTraining:true,
    message:'Not automatically fed into local model training, project files, agents or deployments. Rework your own instructions if you wish to use the advice.'};
  }catch(e){if(e.statusCode)throw e;throw hold('Provider communication HOLD ('+(e.name==='TimeoutError'?'timeout':'network or provider response')+'). No automatic retry or cloud fallback.');}
  finally{busy=false;}
 }
 function addLesson({title,note,consent,confirmation,source}){
  if(consent!==true||confirmation!=='SAVE USER OWNED ENGINEERING NOTE'||source!=='USER_WRITTEN')throw hold('User-authored practice approval required.',403);
  if(!singleLine(title,90)||typeof note!=='string'||note.trim().length<30||note.length>1300||confidential(note))throw hold('Provide a bounded, non-sensitive user-authored engineering note.',400);
  if(record.lessons.length>=100)throw hold('Local practice library is full; review existing entries.');
  const lesson={id:randomBytes(12).toString('hex'),title:title.trim(),note:note.trim(),source:'USER_WRITTEN',verification:'USER_APPROVED_NOT_AUTOMATICALLY_VERIFIED',createdAt:new Date(now()).toISOString()};
  record.lessons.push(lesson);save();return lesson;
 }
 function lessons(query=''){
  const search=typeof query==='string'?query.toLowerCase().slice(0,200):'';
  const tokens=[...new Set(search.match(/[a-z0-9]{4,}/g)||[])];
  const ranked=record.lessons.map(x=>({...x,score:tokens.filter(k=>(x.title+' '+x.note).toLowerCase().includes(k)).length}));
  return (tokens.length?ranked.filter(x=>x.score>0).sort((a,b)=>b.score-a.score):ranked.slice(-20)).slice(0,8).map(({score,...x})=>x);
 }
 function deleteLesson({id,consent,confirmation}){
  if(consent!==true||confirmation!=='DELETE LOCAL PRACTICE'||!/^([a-f0-9]{24})$/.test(id||''))throw hold('Explicit local note deletion approval required.',403);
  const n=record.lessons.length;record.lessons=record.lessons.filter(x=>x.id!==id);
  if(record.lessons.length===n)throw hold('Local note not found.',404);save();return {ok:true};
 }
 return {status,prepare,execute,addLesson,lessons,deleteLesson};
}
