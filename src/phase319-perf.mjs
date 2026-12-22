/** TCL v0.330.0 — Phases 319–322: performance layer.
 *
 * Three small, dependency-free building blocks used across the Workbench to do less work and to show
 * the owner where time and memory go:
 *   - createCache: a TTL cache with a size cap and hit/miss stats.
 *   - wrap (single-flight + cache): identical expensive calls that arrive while one is already
 *     running share that one result instead of each doing the work; fresh results are reused for a
 *     short time. This is what stops repeated "scan"/"inventory" calls from piling up.
 *   - createTimings: records how long each kind of request takes and reports p50/p95 so slow spots
 *     are visible in Administration → Performance.
 * Everything is in-memory and resets when the Workbench restarts.
 */
const clip=(s,n)=>String(s??'').slice(0,n);

export function percentile(sorted,p){
 if(!sorted.length)return 0;const i=Math.min(sorted.length-1,Math.max(0,Math.ceil(p/100*sorted.length)-1));return sorted[i];
}

/** TTL cache with a bounded size (oldest-expiry evicted first). */
export function createCache({now=()=>Date.now(),max=500,defaultTtl=5000}={}){
 const map=new Map();const stats={hits:0,misses:0,evictions:0,sets:0};
 const live=e=>e&&e.exp>now();
 function get(key){const e=map.get(key);if(live(e)){stats.hits++;return e.v}if(e)map.delete(key);stats.misses++;return undefined}
 function set(key,v,ttl=defaultTtl){
  if(map.size>=max&&!map.has(key)){let oldest=null;for(const [k,e] of map)if(!oldest||e.exp<oldest[1].exp)oldest=[k,e];if(oldest){map.delete(oldest[0]);stats.evictions++}}
  map.set(key,{v,exp:now()+ttl});stats.sets++;return v;
 }
 function has(key){return !!live(map.get(key))}
 function invalidate(prefix){let n=0;for(const k of [...map.keys()])if(!prefix||k===prefix||k.startsWith(prefix+':')){map.delete(k);n++}return n}
 function clear(){const n=map.size;map.clear();return n}
 function snapshot(){const total=stats.hits+stats.misses;return {entries:map.size,max,hits:stats.hits,misses:stats.misses,evictions:stats.evictions,sets:stats.sets,hitRate:total?Math.round(100*stats.hits/total):null}}
 return {get,set,has,invalidate,clear,snapshot,_map:map};
}

/**
 * single-flight + cache. Returns a `wrap(key, ttl, fn)` that:
 *   - returns a fresh cached value when present;
 *   - if an identical call is already in flight, awaits and shares its result (coalescing);
 *   - otherwise runs fn(), caches the resolved value for ttl, and returns it.
 * A rejected fn is never cached, and in-flight entries are always cleared.
 */
export function createCoalescer({cache=createCache(),now=()=>Date.now()}={}){
 const inflight=new Map();const stats={coalesced:0,runs:0};
 async function wrap(key,ttl,fn){
  const hit=cache.get(key);if(hit!==undefined)return hit;
  if(inflight.has(key)){stats.coalesced++;return inflight.get(key)}
  const p=(async()=>fn())().then(v=>{cache.set(key,v,ttl);return v}).finally(()=>inflight.delete(key));
  inflight.set(key,p);stats.runs++;return p;
 }
 return {wrap,cache,inflight,stats,invalidate:cache.invalidate,clear:()=>{inflight.clear();return cache.clear()},
  snapshot:()=>({...cache.snapshot(),inflight:inflight.size,coalesced:stats.coalesced,runs:stats.runs})};
}

/** Per-label request timings with cheap percentiles (bounded ring buffer per label). */
export function createTimings({now=()=>Date.now(),samplesPerLabel=200,maxLabels=300,slowMs=1000}={}){
 const labels=new Map();const startedAt=now();let slowCount=0;
 function record(label,ms,{status=200,error=false}={}){
  label=clip(label,80);let e=labels.get(label);
  if(!e){if(labels.size>=maxLabels){const first=labels.keys().next().value;labels.delete(first)}e={count:0,errors:0,totalMs:0,maxMs:0,lastMs:0,lastAt:null,samples:[]};labels.set(label,e)}
  e.count++;e.totalMs+=ms;e.lastMs=ms;e.lastAt=now();if(ms>e.maxMs)e.maxMs=ms;
  if(error||status>=500)e.errors++;
  e.samples.push(ms);if(e.samples.length>samplesPerLabel)e.samples.shift();
  if(ms>=slowMs)slowCount++;
 }
 function snapshot({top=20}={}){
  const rows=[...labels.entries()].map(([label,e])=>{const s=[...e.samples].sort((a,b)=>a-b);
   return {label,count:e.count,errors:e.errors,errorRate:e.count?Math.round(100*e.errors/e.count):0,avgMs:Math.round(e.totalMs/e.count),
    p50:percentile(s,50),p95:percentile(s,95),maxMs:e.maxMs,lastMs:e.lastMs,lastAt:e.lastAt?new Date(e.lastAt).toISOString():null}});
  const totalReq=rows.reduce((n,r)=>n+r.count,0);
  return {uptimeMs:now()-startedAt,totalRequests:totalReq,slowRequests:slowCount,labelled:rows.length,
   slowest:[...rows].sort((a,b)=>b.p95-a.p95).slice(0,top),busiest:[...rows].sort((a,b)=>b.count-a.count).slice(0,top)};
 }
 return {record,snapshot,reset:()=>{labels.clear();slowCount=0}};
}

/** Normalises a request path to a stable label: drop the query, collapse ids/hashes/numbers. */
export function routeLabel(method,pathname){
 let p=String(pathname||'/').split('?')[0];
 p=p.replace(/\/(?:tgt-|drill-|roll-|dk-|tbl-)[a-z0-9]+/gi,'/:id')
    .replace(/\/[0-9a-f]{8,}/gi,'/:id')
    .replace(/\/\d+/g,'/:n');
 return (method||'GET')+' '+clip(p,72);
}
