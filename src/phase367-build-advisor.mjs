/** TCL v0.378.0 — Phases 367–370: build advisor & engine policy.
 *
 * A local model on this PC handles most apps well, but struggles more as an app gets complex. This
 * estimates how hard a build looks BEFORE it runs — from the spec (profile, entities, pages,
 * features, auth) and the change instruction — and, together with the owner's engine policy, says
 * which engine to use and why:
 *   - local-only  : always local (offline/private/free). Complex builds get an honest heads-up.
 *   - local-first : local, falling back to a cloud model only if local builds keep failing (default).
 *   - smart       : complex builds start on a cloud model when one is configured and within budget;
 *                   simple ones stay local.
 *
 * Pure and fully tested. It recommends; it never spends money or changes an app by itself.
 */
export const ENGINE_POLICIES=Object.freeze(['local-only','local-first','smart']);
const clip=(s,n)=>String(s??'').slice(0,n);

/** Heaviness of each project profile. */
const PROFILE_WEIGHT={'static-site':0,'node-web-app':3,'react-node-postgres':6,'python-fastapi':5};
const AUTH_RE=/\b(sign[- ]?in|log[- ]?in|auth|account|user account|role|permission|password)\b/i;
const PAYMENT_RE=/\b(payment|checkout|stripe|billing|invoice|subscription|credit card)\b/i;
const INTEGRATION_RE=/\b(api key|third[- ]?party|integrat|webhook|oauth|sync with|import from|export to|email|sms|upload)\b/i;
const REALTIME_RE=/\b(real[- ]?time|websocket|live update|chat|notification|streaming)\b/i;

/** Estimate complexity from the spec and (for a change) the instruction. Returns a 0–100 score + band. */
export function estimateComplexity(spec={},{instruction='',kind='generate'}={}){
 const profile=spec.profile||'static-site';
 const entities=Array.isArray(spec.entities)?spec.entities.length:0;
 const fields=Array.isArray(spec.entities)?spec.entities.reduce((n,e)=>n+((e.fields||[]).length),0):0;
 const pages=Array.isArray(spec.pages)?spec.pages.length:0;
 const features=Array.isArray(spec.features)?spec.features.length:0;
 const text=((spec.brief||'')+' '+(instruction||'')+' '+(Array.isArray(spec.features)?spec.features.join(' '):'')).toLowerCase();
 const hasAuth=AUTH_RE.test(text),hasPay=PAYMENT_RE.test(text),hasIntegration=INTEGRATION_RE.test(text),hasRealtime=REALTIME_RE.test(text);
 const signals={profile,entities,fields,pages,features,hasAuth,hasPayments:hasPay,hasIntegration,hasRealtime,kind,instructionLength:instruction.length};
 const reasons=[];let score=0;
 score+=PROFILE_WEIGHT[profile]??3;if(PROFILE_WEIGHT[profile]>=5)reasons.push('full database-backed app');
 if(entities>=5){score+=10;reasons.push(entities+' data types')}else score+=entities*2;
 if(fields>=25){score+=6;reasons.push('many fields')}
 if(pages>=6){score+=6;reasons.push(pages+' pages')}else score+=Math.max(0,pages-2);
 if(features>=6){score+=6;reasons.push(features+' features')}else score+=features;
 if(hasPay){score+=14;reasons.push('payments/billing')}
 if(hasAuth){score+=8;reasons.push('user accounts & roles')}
 if(hasIntegration){score+=8;reasons.push('external integrations')}
 if(hasRealtime){score+=10;reasons.push('real-time behaviour')}
 // A narrow change is easier than a fresh build; a vague or sweeping change is harder.
 if(kind==='revise'){score=Math.round(score*0.5);
  if(/\b(everything|whole|entire|redesign|rebuild|overhaul|all pages)\b/i.test(instruction)){score+=12;reasons.push('sweeping change')}
  else if(instruction && instruction.length<60){score=Math.round(score*0.6)}}
 score=Math.max(0,Math.min(100,Math.round(score)));
 const band=score>=40?'complex':score>=18?'moderate':'simple';
 return {score,band,signals,reasons:reasons.slice(0,6)};
}

/**
 * Recommend an engine.
 *  complexity: from estimateComplexity. policy: one of ENGINE_POLICIES.
 *  cloudAvailable: a cloud engine is configured AND has a working key. budgetOk: within any set budget.
 *  localModel: the local model name (for messaging).
 */
export function recommendEngine({complexity,policy='local-first',cloudAvailable=false,budgetOk=true,localModel='the local model'}={}){
 const band=complexity?.band||'simple';
 const hard=band==='complex';
 const base={band,policy,score:complexity?.score??null};
 if(policy==='local-only'){
  return {...base,engine:'local',suggestCloud:false,
   reason:'Engine policy is local-only, so this builds on '+localModel+' on this PC.',
   warning:hard?'This app looks complex for a local model. Expect it may take a few repair rounds, and some custom logic may need your review. A cloud engine would handle it more reliably if you ever want to switch policy.':null};
 }
 if(policy==='smart'&&hard){
  if(cloudAvailable&&budgetOk)return {...base,engine:'cloud',suggestCloud:true,
   reason:'This build looks complex and the policy is smart, so it starts on your cloud engine for the best result.',warning:null};
  return {...base,engine:'local',suggestCloud:cloudAvailable,
   reason:'This build looks complex, but '+(!cloudAvailable?'no cloud engine is configured':'the cloud budget is used up')+', so it runs on '+localModel+'.',
   warning:!cloudAvailable?'Add a cloud API key (Build & Ship → AI keys) to let smart mode handle complex builds more reliably.':'The cloud budget is used up this period; raise it in AI settings or wait for it to reset.'};
 }
 // local-first, or smart on a non-complex build.
 return {...base,engine:'local',suggestCloud:hard&&cloudAvailable,
  reason:hard?'Runs on '+localModel+' first; if it can\'t get it passing, it falls back to a cloud engine'+(cloudAvailable?'':' (none configured yet)')+'.'
   :'A '+band+' build — '+localModel+' on this PC handles this well.',
  warning:hard&&!cloudAvailable?'This one looks complex. Consider smart mode plus a cloud API key so hard builds can use a stronger model.':null};
}

export function advise(spec,{instruction='',kind='generate',policy='local-first',cloudAvailable=false,budgetOk=true,localModel='the local model'}={}){
 const complexity=estimateComplexity(spec,{instruction,kind});
 const recommendation=recommendEngine({complexity,policy,cloudAvailable,budgetOk,localModel});
 return {title:clip(spec?.title,80)||'this app',complexity,recommendation};
}
