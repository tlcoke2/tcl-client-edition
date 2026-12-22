/** TCL v0.246.0 — Phase 236: local AI speed profile and model recommendation.
 * Benchmarks the installed Ollama models (≈40-token probe each) and recommends which one to build
 * with on THIS computer: the strongest model that is still fast enough, plus a smaller model to
 * download when everything installed is too slow.
 */
export const GOOD_TPS=6,USABLE_TPS=3;
const sizeOf=m=>{const x=String(m).toLowerCase().match(/[:\-_](\d+(?:\.\d+)?)b\b/);return x?Number(x[1]):null};
const coder=m=>/coder|code|deepseek|starcoder|codestral|qwen/i.test(m);
export const SUGGESTED=['qwen2.5-coder:7b','qwen2.5-coder:3b','qwen2.5-coder:1.5b'];

export function recommendLocal(results,installed=[]){
 const ok=results.filter(r=>r.genTps!=null);
 if(!ok.length)return {model:null,reason:installed.length?'No installed model answered the speed test. Check that Ollama is running (TCL-E102).':'No local model is installed.',suggestPull:installed.length?null:SUGGESTED[1],mode:'none'};
 const score=r=>(coder(r.model)?100:0)+(sizeOf(r.model)||3);
 const good=ok.filter(r=>r.genTps>=GOOD_TPS).sort((a,b)=>score(b)-score(a));
 if(good.length){const m=good[0];return {model:m.model,genTps:m.genTps,mode:'good',reason:m.model+' writes about '+m.genTps+' tokens/s here — fast enough for full local builds.',suggestPull:null}}
 const fastest=[...ok].sort((a,b)=>b.genTps-a.genTps)[0];
 const smaller=SUGGESTED.find(s=>!installed.includes(s)&&(sizeOf(s)||99)<(sizeOf(fastest.model)||99));
 if(fastest.genTps>=USABLE_TPS)return {model:fastest.model,genTps:fastest.genTps,mode:'usable',reason:fastest.model+' writes about '+fastest.genTps+' tokens/s: usable with the instant template build and small edit-based repairs.'+(smaller?' '+smaller+' would be faster.':''),suggestPull:smaller||null};
 return {model:fastest.model,genTps:fastest.genTps,mode:'slow',reason:'The fastest installed model ('+fastest.model+') writes only '+fastest.genTps+' tokens/s on this computer.'+(smaller?' Download '+smaller+' (much faster on a CPU) and use the template build; keep the cloud for large changes.':' Use the template build and keep the cloud for large changes.'),suggestPull:smaller||null};
}
export async function benchmarkLocal({availability,probe,limit=5}){
 const st=await availability();const installed=st?.ollama?.models||[];
 const order=[...installed].sort((a,b)=>(coder(b)-coder(a))||((sizeOf(a)||99)-(sizeOf(b)||99))).slice(0,limit);
 const results=[];for(const m of order){try{results.push(await probe(m))}catch(e){results.push({model:m,genTps:null,error:String(e.message).slice(0,160)})}}
 return {at:new Date().toISOString(),installed,results,recommendation:recommendLocal(results,installed)};
}
