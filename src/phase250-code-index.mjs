/** TCL v0.258.0 — Phases 250–252: project code index for local models.
 *
 * Local models have small context windows and slow down sharply as the prompt grows. Instead of
 * sending whole projects (or the first files alphabetically), rank the project's files against the
 * request — a change request, or a failing test's messages — and send only the most relevant files
 * in full. Everything else goes as one-line interfaces. Deterministic, offline, no model calls:
 * BM25 over identifiers (camelCase and snake_case split), with file paths weighted higher.
 */
const STOP=new Set('the and for with from that this are was were you your not but all any can has have its into out use using new let var const function return import export default async await true false null undefined class extends super this else case break continue throw try catch finally typeof instanceof void delete yield static get set def self none pass elif lambda print module require exports json string number object array value values data item items list type types should when then make add get set req res err error test tests expect assert describe file files code app'.split(' '));
export function tokenize(text){
 const out=[];
 for(const raw of String(text||'').match(/[A-Za-z][A-Za-z0-9_]*/g)||[]){
  const parts=raw.replace(/([a-z0-9])([A-Z])/g,'$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g,'$1 $2').split(/[\s_]+/);
  for(const p of parts){const w=p.toLowerCase();if(w.length>=3&&w.length<=30&&!STOP.has(w))out.push(stem(w))}
  if(parts.length>1){const w=raw.toLowerCase();if(w.length<=40&&!STOP.has(w))out.push(w)}
 }
 return out;
}
// Light stemming so "invoices"/"invoice", "paying"/"payment" meet.
function stem(w){
 let x=w;
 if(/ies$/.test(x)&&x.length>4)x=x.slice(0,-3)+'y';
 else if(/(?:ches|shes|sses|xes)$/.test(x))x=x.slice(0,-2);
 else if(/[^su]s$/.test(x)&&x.length>3)x=x.slice(0,-1);
 for(const suf of ['ments','ment','ing','ed'])if(x.endsWith(suf)&&x.length-suf.length>=4){x=x.slice(0,-suf.length);break}
 return x;
}
const indexable=n=>!/\.(png|jpe?g|gif|webp|ico|woff2?|ttf|lock|map|svg)$/i.test(n)&&!/(^|\/)(package-lock\.json|node_modules\/)/.test(n);

export function buildIndex(files){
 const docs=[];const df=new Map();
 for(const [path,content] of Object.entries(files||{})){
  if(!indexable(path))continue;
  const tf=new Map();const add=(t,w)=>tf.set(t,(tf.get(t)||0)+w);
  for(const t of tokenize(String(content||'').slice(0,200_000)))add(t,1);
  for(const t of tokenize(path.replace(/\.[a-z0-9]+$/i,'').replace(/[/.-]/g,' ')))add(t,3);
  let len=0;for(const v of tf.values())len+=v;
  docs.push({path,tf,len,bytes:Buffer.byteLength(String(content||''))});
  for(const t of tf.keys())df.set(t,(df.get(t)||0)+1);
 }
 const avg=docs.reduce((a,d)=>a+d.len,0)/(docs.length||1);
 return {docs,df,avg,n:docs.length};
}
/** BM25 ranking of files for a free-text query. */
export function rank(index,query,{k1=1.2,b=0.75}={}){
 const terms=[...new Set(tokenize(query))];if(!terms.length||!index.n)return [];
 const out=[];
 for(const d of index.docs){let s=0;const hits=[];
  for(const t of terms){const f=d.tf.get(t);if(!f)continue;const n=index.df.get(t)||0;const idf=Math.log(1+(index.n-n+0.5)/(n+0.5));
   s+=idf*(f*(k1+1))/(f+k1*(1-b+b*d.len/(index.avg||1)));hits.push(t)}
  if(s>0)out.push({path:d.path,score:+s.toFixed(3),hits:hits.slice(0,8)});
 }
 return out.sort((a,b2)=>b2.score-a.score||a.path.localeCompare(b2.path));
}
/** Most relevant files for `query` within a byte budget. `pinned` files always come first. */
export function selectContext(files,query,{budgetBytes=24_000,pinned=[],max=40}={}){
 const index=buildIndex(files);const ranked=rank(index,query);
 const order=[...new Set([...pinned.filter(p=>p in files),...ranked.map(r=>r.path)])];
 const out={};let used=0;
 for(const p of order){if(Object.keys(out).length>=max)break;const size=Buffer.byteLength(String(files[p]||''));
  if(used+size>budgetBytes&&Object.keys(out).length)continue;out[p]=files[p];used+=size}
 return {files:out,omitted:Object.keys(files).filter(p=>!(p in out)),bytes:used,ranked:ranked.slice(0,12)};
}
