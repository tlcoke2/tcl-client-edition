/** TCL v0.162.0 — Phase 151: task-based AI model router.
 *
 * Picks a provider/model per engineering task. Local Ollama is the default for
 * every task. A cloud engine (Claude/OpenAI API) is used only when (a) the owner
 * routed a task to it in settings, or (b) escalation is enabled AND the approved
 * build plan includes it. Every call is recorded in a usage/cost ledger.
 * Deterministic work (tests, builds, gates) never calls a model.
 */
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
export const TASKS=Object.freeze({
 architecture:'Architecture & database design',
 generate:'Multi-file code generation',
 repair:'Failure diagnosis & repair',
 review:'Code review & documentation'
});
const DEFAULT_SETTINGS=()=>({
 routes:{architecture:null,generate:null,repair:null,review:null},     // null = use the plan's primary model
 escalation:{enabled:false,provider:'anthropic',model:'claude-sonnet-5-5',afterLocalFailures:2},
 prices:{},            // "provider:model" -> {inputPerMTok, outputPerMTok} in USD, owner-maintained
 monthlyBudgetUsd:null, // optional hard stop for cloud spend estimates
 budget:{...DEFAULT_BUDGET}, // v0.258: daily and per-project limits, warning share
 useCache:true,       // v0.246: answer identical generation requests from the local cache
 preferred:null,      // v0.222.1: default engine pre-selected for new build plans ({provider,model})
 enginePolicy:'local-first' // v0.378: local-only | local-first | smart (maps to escalation)
});
const key=(p,m)=>p+':'+m;

import {CACHEABLE_TASKS,cacheKey} from './phase235-ai-cache.mjs';
import {advise as adviseBuild,ENGINE_POLICIES} from './phase367-build-advisor.mjs';
import {DEFAULT_BUDGET,DEFAULT_PRICES,PRICES_CHECKED,priceFor,costUsd,normalizeBudget,spendStatus,budgetMessage} from './phase247-spend.mjs';
export function openModelRouter(state,{save,gateway,providers,now=()=>Date.now(),hooks={},cache=null}){
 state.router??={settings:DEFAULT_SETTINGS(),ledger:[]};
 const r=state.router;r.settings={...DEFAULT_SETTINGS(),...r.settings,routes:{...DEFAULT_SETTINGS().routes,...(r.settings?.routes||{})},escalation:{...DEFAULT_SETTINGS().escalation,...(r.settings?.escalation||{})},budget:normalizeBudget(null,r.settings?.budget||DEFAULT_BUDGET)};
 r.warned??={};
 const iso=()=>new Date(now()).toISOString();
 function cost(provider,model,usage){
  if(!providers[provider]?.cloud)return 0;
  return costUsd(priceFor(provider,model,r.settings.prices),usage||{});
 }
 const cloudRows=()=>r.ledger.filter(e=>providers[e.provider]?.cloud);
 function spend(project=null){return spendStatus(cloudRows(),{now:now(),monthlyUsd:r.settings.monthlyBudgetUsd,budget:r.settings.budget,project})}
 function noteWarnings(project){const st=spend(project);const day=iso().slice(0,10),month=iso().slice(0,7);
  for(const row of st.rows){if(row.state!=='WARN'&&row.state!=='REACHED')continue;const tag=row.id+':'+(row.id==='daily'?day:month)+(row.id==='project'?':'+project:'');
   if(r.warned[tag])continue;r.warned[tag]=iso();for(const k of Object.keys(r.warned))if(!k.includes(month)&&!k.includes(day))delete r.warned[k];
   try{hooks.onBudget?.({...row,project,forecastMonthUsd:st.forecastMonthUsd})}catch{}}}
 function monthCost(){const m=iso().slice(0,7);return r.ledger.filter(e=>e.at.startsWith(m)).reduce((a,e)=>a+(e.costUsd||0),0)}
 function settings(){return structuredClone(r.settings)}
 function updateSettings(input){
  const next=settings();
  if(input?.routes)for(const [task,v] of Object.entries(input.routes)){
   if(!TASKS[task])throw hold('Unknown task '+task,400);
   if(v===null){next.routes[task]=null;continue}
   if(!providers[v?.provider]||typeof v.model!=='string'||!/^[A-Za-z0-9_.:/-]{2,120}$/.test(v.model))throw hold('Invalid route for '+task,400);
   next.routes[task]={provider:v.provider,model:v.model};
  }
  if(input?.escalation){const e=input.escalation;
   if(e.provider&&!providers[e.provider]?.cloud)throw hold('Escalation must target a cloud provider.',400);
   next.escalation={enabled:!!e.enabled,provider:e.provider||next.escalation.provider,model:typeof e.model==='string'?e.model:next.escalation.model,afterLocalFailures:Math.max(1,Math.min(5,parseInt(e.afterLocalFailures,10)||2))};
  }
  if(input?.prices&&typeof input.prices==='object'){next.prices={};for(const [k,v] of Object.entries(input.prices).slice(0,30)){
   if(!/^(anthropic|openai):[A-Za-z0-9_.:/-]{2,120}$/.test(k))continue;
   next.prices[k]={inputPerMTok:Math.max(0,+v?.inputPerMTok||0),outputPerMTok:Math.max(0,+v?.outputPerMTok||0)}}}
  if('preferred' in (input||{})){const v=input.preferred;
   if(v===null)next.preferred=null;
   else{if(!providers[v?.provider]||typeof v.model!=='string'||!/^[A-Za-z0-9_.:/-]{2,120}$/.test(v.model))throw hold('Invalid default engine.',400);next.preferred={provider:v.provider,model:v.model}}}
  if('useCache' in (input||{}))next.useCache=!!input.useCache;
  if(input?.budget)next.budget=normalizeBudget(input.budget,next.budget);
  if('monthlyBudgetUsd' in (input||{}))next.monthlyBudgetUsd=input.monthlyBudgetUsd==null||input.monthlyBudgetUsd===''?null:Math.max(0,+input.monthlyBudgetUsd);
  if('enginePolicy' in (input||{})){if(!ENGINE_POLICIES.includes(input.enginePolicy))throw hold('Engine policy must be local-only, local-first or smart.',400);
   next.enginePolicy=input.enginePolicy;next.escalation={...next.escalation,enabled:input.enginePolicy==='smart'?true:input.enginePolicy==='local-only'?false:next.escalation.enabled};
   if(input.enginePolicy==='local-only')next.escalation.enabled=false;}
  r.settings=next;save();return settings();
 }
 /** Snapshot bound into a build plan: exactly which engines may be used. */
 function planRoutes(primary,{allowEscalation=false}={}){
  // v0.222.1: when the owner picks a cloud engine for a plan, per-task routes that point to a local
  // model no longer pull that plan back to Ollama (the cloud choice is what was approved).
  const primaryCloud=!!providers[primary.provider]?.cloud;
  const routes={};for(const t of Object.keys(TASKS)){const rt=r.settings.routes[t];routes[t]=rt&&!(primaryCloud&&!providers[rt.provider]?.cloud)?rt:primary}
  const esc=allowEscalation&&r.settings.escalation.enabled?{provider:r.settings.escalation.provider,model:r.settings.escalation.model,afterLocalFailures:r.settings.escalation.afterLocalFailures}:null;
  const engines=[...new Map([...Object.values(routes),...(esc?[esc]:[])].map(x=>[key(x.provider,x.model),x])).values()];
  return {routes,escalation:esc,engines,cloudDestinations:[...new Set(engines.filter(e=>providers[e.provider]?.cloud).map(e=>e.provider))]};
 }
 /** Engine for a task inside an approved plan. Escalates only if the plan allowed it. */
 function resolve(plan,task,{localFailures=0}={}){
  const base=plan.routing.routes[task];
  const e=plan.routing.escalation;
  if(task==='repair'&&e&&!providers[base.provider].cloud&&localFailures>=e.afterLocalFailures)return {...e,escalated:true};
  return {...base,escalated:false};
 }
 async function call(plan,task,{system,user,localFailures=0,numCtx,maxTokens=null,onProgress=null,projectId=null}){
  const engine=resolve(plan,task,{localFailures});
  if(providers[engine.provider].cloud){const st=spend(projectId);if(st.reached)throw Object.assign(hold(budgetMessage(st.reached)),{budget:true,limit:st.reached.id})}
  if(providers[engine.provider].cloud&&hooks.beforeCloud)hooks.beforeCloud(plan.orgId||'default');
  const started=now();
  try{
   if(plan.signal?.aborted)throw Object.assign(new Error('Build cancelled.'),{statusCode:409,cancelled:true});
   const ck=cache&&r.settings.useCache!==false&&CACHEABLE_TASKS.has(task)?cacheKey({provider:engine.provider,model:engine.model,task,system,user}):null;
   if(ck){const hit=cache.get(ck);if(hit?.json){r.ledger.push({at:iso(),task,provider:engine.provider,model:engine.model,escalated:engine.escalated,ok:true,cached:true,ms:now()-started,inputTokens:0,outputTokens:0,costUsd:0,org:plan.orgId||'default',project:projectId||undefined});save();
    return {json:hit.json,usage:{inputTokens:0,outputTokens:0},cached:true,engine}}}
   const out=await gateway.generateJson({provider:engine.provider,model:engine.model,system,user,numCtx,maxTokens,signal:plan.signal||undefined,task:engine.escalated?'escalate':task,onProgress:onProgress?(x=>onProgress({...x,engine})):null});
   const entry={at:iso(),task,provider:engine.provider,model:engine.model,escalated:engine.escalated,ok:true,ms:now()-started,
    inputTokens:out.usage?.inputTokens||0,outputTokens:out.usage?.outputTokens||0};
   entry.costUsd=cost(engine.provider,engine.model,out.usage);
   entry.org=plan.orgId||'default';if(projectId)entry.project=projectId;r.ledger.push(entry);if(r.ledger.length>3000)r.ledger.splice(0,r.ledger.length-3000);save();
   if(entry.costUsd>0)noteWarnings(projectId);
   try{hooks.onUsage?.(entry.org,entry)}catch{}
   if(ck&&out.json)cache.set(ck,{json:out.json,at:iso()});
   return {...out,engine};
  }catch(e){
   // v0.258: a call that failed after the provider did the work (e.g. the answer hit its length limit) is still billed.
   const u=e.usage||{inputTokens:0,outputTokens:0};const c=e.budget?0:cost(engine.provider,engine.model,u);
   r.ledger.push({at:iso(),task,provider:engine.provider,model:engine.model,escalated:engine.escalated,ok:false,ms:now()-started,error:String(e.message).slice(0,160),inputTokens:u.inputTokens||0,outputTokens:u.outputTokens||0,costUsd:c,org:plan.orgId||'default',project:projectId||undefined});save();
   if(c>0)noteWarnings(projectId);
   throw e;
  }
 }
 function usage(){
  const today=iso().slice(0,10),month=iso().slice(0,7);const agg=f=>{const rows=r.ledger.filter(f),by={};
   for(const e of rows){const k=key(e.provider,e.model);by[k]??={provider:e.provider,model:e.model,calls:0,failures:0,inputTokens:0,outputTokens:0,costUsd:0,avgMs:0};
    const b=by[k];b.calls++;if(!e.ok)b.failures++;b.inputTokens+=e.inputTokens;b.outputTokens+=e.outputTokens;b.costUsd+=e.costUsd||0;b.avgMs+=(e.ms-b.avgMs)/b.calls}
   return Object.values(by).map(b=>({...b,costUsd:+b.costUsd.toFixed(4),avgMs:Math.round(b.avgMs)}))};
  const st=spend();const byProject={};for(const e of cloudRows())if(e.at.startsWith(month)&&e.project)byProject[e.project]=+((byProject[e.project]||0)+(e.costUsd||0)).toFixed(4);
  const local=r.ledger.filter(e=>e.at.startsWith(month)&&!providers[e.provider]?.cloud&&e.ok);
  // What the local calls this month would have cost on the default cloud engine (for the savings line).
  const ref=priceFor('anthropic','claude-sonnet-5-5',r.settings.prices);const saved=+local.reduce((a,e)=>a+costUsd(ref,e),0).toFixed(2);
  return {today:agg(e=>e.at.startsWith(today)),month:agg(e=>e.at.startsWith(month)),monthCloudCostUsd:+monthCost().toFixed(4),
   monthlyBudgetUsd:r.settings.monthlyBudgetUsd,budget:r.settings.budget,spend:st,byProject,localSavingsUsd:saved,localCallsMonth:local.length,
   prices:{checked:PRICES_CHECKED,builtIn:DEFAULT_PRICES,yours:r.settings.prices},recent:r.ledger.slice(-25).reverse(),
   note:'Costs are estimates from token counts and list prices (built-in prices checked '+PRICES_CHECKED+'; your own prices win). Local Ollama calls cost nothing.'};
 }
 async function health(){
  const avail=await gateway.availability();const recent=r.ledger.slice(-50);
  const rate=p=>{const rows=recent.filter(e=>e.provider===p);return rows.length?+(rows.filter(e=>!e.ok).length/rows.length).toFixed(2):null};
  return Object.fromEntries(['ollama','anthropic','openai'].map(p=>[p,{configured:avail[p].configured,models:avail[p].models,recentFailureRate:rate(p)}]));
 }
 function advise(spec,{instruction='',kind='generate',cloudAvailable=false,localModel='the local model'}={}){
  const budgetOk=!(spend().month?.over);
  return adviseBuild(spec,{instruction,kind,policy:r.settings.enginePolicy||'local-first',cloudAvailable,budgetOk,localModel});
 }
 return {settings,updateSettings,planRoutes,resolve,call,usage,health,spend,advise,enginePolicy:()=>r.settings.enginePolicy||'local-first'};
}
