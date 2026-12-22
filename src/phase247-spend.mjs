/** TCL v0.258.0 — Phases 247–249: cloud spend control.
 *
 * - Built-in list prices (USD per million tokens) so the cost ledger is real from the first call.
 *   Prices you type in AI routing settings always win over these defaults.
 * - Daily, monthly and per-project monthly spending limits, with an early warning at a set share.
 * - When a limit is reached the cloud call is not made. The build stops with its progress saved
 *   (TCL-E208) and Repair Center can resume it with a local model, which costs nothing.
 */
export const PRICES_CHECKED='2026-12-04';
// Standard (non-batch, non-fast) API list prices. Long-context tiers apply above `longOver` input tokens.
export const DEFAULT_PRICES=Object.freeze({
 'anthropic:claude-opus-5-5':{inputPerMTok:4,outputPerMTok:20},
 'anthropic:claude-sonnet-5-5':{inputPerMTok:2,outputPerMTok:10},
 'anthropic:claude-haiku-5-5':{inputPerMTok:0.10,outputPerMTok:0.50,longOver:100_000,longInputPerMTok:0.50,longOutputPerMTok:2.50},
 'anthropic:claude-fable-5-2':{inputPerMTok:8,outputPerMTok:40},
 'anthropic:claude-sonnet-5':{inputPerMTok:2,outputPerMTok:10},
 'anthropic:claude-opus-5':{inputPerMTok:5,outputPerMTok:25},
 'anthropic:claude-haiku-4-5':{inputPerMTok:1,outputPerMTok:5},
 'openai:gpt-5.5':{inputPerMTok:5,outputPerMTok:30},
 'openai:gpt-5.4':{inputPerMTok:2.5,outputPerMTok:15},
 'openai:gpt-5.4-mini':{inputPerMTok:0.75,outputPerMTok:4.5},
 'openai:gpt-5':{inputPerMTok:1.25,outputPerMTok:10},
 'openai:gpt-5-mini':{inputPerMTok:0.25,outputPerMTok:2}
});
export const DEFAULT_BUDGET=Object.freeze({dailyUsd:null,projectMonthlyUsd:null,warnAt:0.8});

/** Price for a model: the owner's entry, else the built-in entry for the same model or a dated snapshot of it. */
export function priceFor(provider,model,ownerPrices={}){
 const k=provider+':'+model;
 if(ownerPrices[k])return {...ownerPrices[k],source:'yours'};
 if(DEFAULT_PRICES[k])return {...DEFAULT_PRICES[k],source:'built-in'};
 // "claude-sonnet-5-5-20260928" → "claude-sonnet-5-5"; longest matching built-in name wins.
 const hit=Object.keys(DEFAULT_PRICES).filter(d=>d.startsWith(provider+':')&&(k.startsWith(d+'-')||k.startsWith(d+'@'))).sort((a,b)=>b.length-a.length)[0];
 return hit?{...DEFAULT_PRICES[hit],source:'built-in'}:null;
}
export function costUsd(price,{inputTokens=0,outputTokens=0}={}){
 if(!price)return 0;const long=price.longOver&&inputTokens>price.longOver;
 const i=long?price.longInputPerMTok:price.inputPerMTok,o=long?price.longOutputPerMTok:price.outputPerMTok;
 return ((inputTokens||0)*(+i||0)+(outputTokens||0)*(+o||0))/1e6;
}
export function normalizeBudget(input,prev=DEFAULT_BUDGET){
 const n={...DEFAULT_BUDGET,...prev};const money=v=>v===null||v===''||v===undefined?null:Math.max(0,Math.round(+v*100)/100);
 if(input&&'dailyUsd' in input)n.dailyUsd=money(input.dailyUsd);
 if(input&&'projectMonthlyUsd' in input)n.projectMonthlyUsd=money(input.projectMonthlyUsd);
 if(input&&'warnAt' in input){const w=+input.warnAt;if(!(w>=0.5&&w<=0.95))throw Object.assign(new Error('Warn at must be between 50% and 95%.'),{statusCode:400});n.warnAt=Math.round(w*100)/100}
 for(const k of ['dailyUsd','projectMonthlyUsd'])if(n[k]!=null&&!Number.isFinite(n[k]))n[k]=null;
 return n;
}
/** Spending against each limit. `ledger` rows: {at, costUsd, project?}. */
export function spendStatus(ledger,{now=Date.now(),monthlyUsd=null,budget=DEFAULT_BUDGET,project=null}={}){
 const iso=new Date(now).toISOString(),day=iso.slice(0,10),month=iso.slice(0,7);
 const sum=f=>+ledger.filter(f).reduce((a,e)=>a+(e.costUsd||0),0).toFixed(4);
 const rows=[
  {id:'daily',label:'Today',spent:sum(e=>e.at.startsWith(day)),limit:budget.dailyUsd},
  {id:'monthly',label:'This month',spent:sum(e=>e.at.startsWith(month)),limit:monthlyUsd},
  ...(project?[{id:'project',label:'This project this month',spent:sum(e=>e.at.startsWith(month)&&e.project===project),limit:budget.projectMonthlyUsd}]:[])
 ].map(r=>({...r,share:r.limit?+(r.spent/r.limit).toFixed(3):null,state:r.limit==null?'NO_LIMIT':r.spent>=r.limit?'REACHED':r.spent>=r.limit*budget.warnAt?'WARN':'OK'}));
 // Month-end forecast from the average daily spend so far.
 const d=new Date(now),dom=d.getUTCDate(),days=new Date(Date.UTC(d.getUTCFullYear(),d.getUTCMonth()+1,0)).getUTCDate();
 const m=rows.find(r=>r.id==='monthly');
 return {rows,reached:rows.find(r=>r.state==='REACHED')||null,warn:rows.filter(r=>r.state==='WARN'),forecastMonthUsd:+(m.spent/dom*days).toFixed(2)};
}
export function budgetMessage(r){
 const name={daily:'Daily cloud limit',monthly:'Monthly cloud budget',project:'Monthly limit for this project'}[r.id]||r.label;
 return 'Cloud spending limit reached — '+name+': $'+r.spent.toFixed(2)+' of $'+r.limit.toFixed(2)+'. Nothing was sent. Your progress is saved — resume with a local model (free), or raise the limit in AI routing settings.';
}
