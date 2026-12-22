/** TCL v0.246.0 — Phase 235: AI response cache.
 * Identical generation requests (same engine, task, instructions and inputs) are answered from disk
 * instead of the model: a resumed or repeated build re-uses every batch it already generated.
 * Only successful generate/architecture answers are cached (repairs always ask the model again).
 * Stored gzip-compressed under .private/ai-cache, bounded by entry count and total size.
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import {createHash} from 'node:crypto';
export const CACHEABLE_TASKS=new Set(['generate','architecture']);
export function cacheKey({provider,model,task,system,user}){return createHash('sha256').update(JSON.stringify([provider,model,task,system,user])).digest('hex')}
export function openAiCache(dir,{maxEntries=400,maxBytes=200*1024*1024,now=()=>Date.now()}={}){
 const file=k=>path.join(dir,k.slice(0,2),k+'.json.gz');
 function get(k){try{const f=file(k);const v=JSON.parse(zlib.gunzipSync(fs.readFileSync(f)).toString('utf8'));const t=new Date(now());fs.utimesSync(f,t,t);return v}catch{return null}}
 function set(k,value){try{const f=file(k);fs.mkdirSync(path.dirname(f),{recursive:true});fs.writeFileSync(f,zlib.gzipSync(Buffer.from(JSON.stringify(value)),{level:6}));prune()}catch{}}
 function entries(){const out=[];if(!fs.existsSync(dir))return out;for(const d of fs.readdirSync(dir)){const p=path.join(dir,d);let st;try{st=fs.statSync(p)}catch{continue}if(!st.isDirectory())continue;
  for(const f of fs.readdirSync(p)){try{const s=fs.statSync(path.join(p,f));out.push({f:path.join(p,f),size:s.size,t:s.mtimeMs})}catch{}}}return out}
 function prune(){const all=entries().sort((a,b)=>b.t-a.t);let bytes=0;all.forEach((e,i)=>{bytes+=e.size;if(i>=maxEntries||bytes>maxBytes){try{fs.unlinkSync(e.f)}catch{}}})}
 function stats(){const all=entries();return {entries:all.length,bytes:all.reduce((n,e)=>n+e.size,0)}}
 function clear(){fs.rmSync(dir,{recursive:true,force:true});return {cleared:true}}
 return {get,set,stats,clear};
}
