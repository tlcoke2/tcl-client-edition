/** TCL v0.162.0 — Phases 158–160: failure diagnosis, focused repair context,
 * no-progress detection and diagnostic HOLD reports. Deterministic: no model calls.
 */
import {createHash} from 'node:crypto';
import {buildIndex,rank} from './phase250-code-index.mjs';
const sha=t=>createHash('sha256').update(t).digest('hex');
const LOC=[/\bAT\s+([\w./-]+):(\d+)/g,/\/workspace\/([\w./-]+\.(?:m?js|jsx|py|sql)):(\d+)/g,/File "(?:\/workspace\/)?([\w./-]+\.py)", line (\d+)/g,/\b((?:server|web|app|tests|lib|public|migrations)\/[\w./-]+\.(?:m?js|jsx|py|sql|html|css)):(\d+)(?::\d+)?/g,/^([\w.-]+\.(?:m?js|html|css)):(\d+)/gm];

export function diagnose(gates,files){
 const known=new Set(Object.keys(files||{}));const failures=[];
 for(const g of gates||[]){if(g.status!=='FAIL')continue;
  const text=(g.details||[]).join('\n');const locations=[];
  for(const re of LOC)for(const m of text.matchAll(re)){const p=m[1].replace(/^\.\//,'');if(known.has(p)&&!locations.some(l=>l.path===p&&l.line===+m[2]))locations.push({path:p,line:+m[2]})}
  // Files named without a line (e.g. "server.mjs uses child_process", "missing /assets/main.js").
  for(const p of known)if(!locations.some(l=>l.path===p)&&new RegExp('(^|[\\s:/(])'+p.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'($|[\\s:)])','m').test(text))locations.push({path:p,line:null});
  const essence=(g.details||[]).filter(d=>!/^AT /.test(d)).map(d=>d.replace(/\d+(\.\d+)?\s*(ms|s|KB)\b/g,'').replace(/\b\d+ passed, \d+ failed\b/,'').replace(/[0-9a-f]{8,}/g,'#')).join('|').slice(0,600);
  failures.push({gate:g.gate,message:(g.details||[]).slice(0,6).join(' · ').slice(0,700),locations:locations.slice(0,10),signature:sha(g.gate+'|'+essence).slice(0,16)});
 }
 const implicated=[...new Set(failures.flatMap(f=>f.locations.map(l=>l.path)))];
 return {failures,implicated,signatureSet:failures.map(f=>f.signature).sort().join(','),summary:failures.map(f=>f.gate).join(', ')};
}
const importsOf=(name,content)=>{const out=[];const dir=name.split('/').slice(0,-1).join('/');
 for(const m of content.matchAll(/\bfrom\s+['"](\.{1,2}\/[^'"]+)['"]|import\s*\(\s*['"](\.{1,2}\/[^'"]+)['"]|^\s*import\s+['"](\.{1,2}\/[^'"]+)['"]/gm)){
  const parts=(dir?dir.split('/'):[]);for(const s of (m[1]||m[2]||m[3]).split('/')){if(s==='..')parts.pop();else if(s!=='.')parts.push(s)}out.push(parts.join('/'))}
 for(const m of content.matchAll(/^\s*from\s+(app(?:\.\w+)+)\s+import|^\s*import\s+(app(?:\.\w+)+)/gm)){const mod=(m[1]||m[2]).replace(/\./g,'/');out.push(mod+'.py',mod+'/__init__.py')}
 return out;};
/** Smallest useful file set for a repair: implicated files, their imports, related tests, manifests. */
export function repairContext(files,diag,{budgetBytes=60_000,always=['dependencies.json']}={}){
 const pick=new Set(always.filter(n=>n in files));
 // v0.258: with no file named in the failure, rank files by the failure text instead of taking them alphabetically.
 let seed=diag.implicated;let ranked=[];
 if(!seed.length){ranked=rank(buildIndex(files),(diag.failures||[]).map(f=>f.gate+' '+f.message).join('\n')).map(r=>r.path);
  seed=ranked.length?ranked.slice(0,6):Object.keys(files).filter(n=>!/\.(md|txt|svg)$/.test(n))}
 for(const n of seed)pick.add(n);
 for(const n of [...pick])for(const i of importsOf(n,files[n]||''))if(i in files)pick.add(i);
 // Tests that import implicated modules, and modules imported by failing tests.
 for(const [n,c] of Object.entries(files))if(/^tests\//.test(n)&&importsOf(n,c).some(i=>pick.has(i)))pick.add(n);
 const pos=n=>{const i=ranked.indexOf(n);return i<0?1e9:i};
 const ordered=[...pick].sort((a,b)=>(diag.implicated.includes(b)-diag.implicated.includes(a))||pos(a)-pos(b)||a.localeCompare(b));
 const out={};let used=0;
 for(const n of ordered){const size=Buffer.byteLength(files[n]||'');if(used+size>budgetBytes&&Object.keys(out).length)continue;out[n]=files[n];used+=size}
 return {files:out,omitted:Object.keys(files).filter(n=>!(n in out)),bytes:used};
}
export function noProgress(history){return history.length>=2&&history.at(-1)!==''&&history.at(-1)===history.at(-2)}
export function diagnosticReport({project,revision,diag,attempts,reason}){
 return {schema:'TCL_DIAGNOSTIC_V1',status:'HOLD',project,revision,reason,
  failures:diag.failures.map(f=>({gate:f.gate,message:f.message,locations:f.locations})),attempts,
  nextSteps:[diag.failures.some(f=>f.gate==='UNIT_TESTS')?'Read the failing assertions; if the requirement itself was wrong, update the spec and rebuild.':null,
   diag.failures.some(f=>f.gate==='DEPENDENCIES'||f.gate==='DEPENDENCY_POLICY')?'Adjust dependencies.json to approved packages or extend the allow-list deliberately.':null,
   diag.failures.some(f=>f.gate==='DB_MIGRATIONS')?'Fix the SQL migration syntax; released migrations are immutable.':null,
   'Try a change request with more specific instructions, or enable escalation to a stronger model for repairs.'].filter(Boolean)};
}
