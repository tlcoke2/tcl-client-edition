/** TCL Phase 13: bounded read-only project map and review-gated engineering task queue.
 * This is a deterministic source-map adviser, NOT an autonomous code writer.
 * Never executes imported project code, applies code, or calls external services.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash,createCipheriv,createDecipheriv} from 'node:crypto';
import {enforceTrustedRoot} from './core.mjs';
import {listSafeContextFiles} from './project-intake.mjs';
const digest=x=>createHash('sha256').update(x).digest('hex');
const IDENT=/^[a-f0-9]{24}$/;
const IMPLEMENTATION=/\.(?:js|mjs|cjs)$/i;
const SOURCE=/\.(?:js|mjs|cjs|jsx|ts|tsx|css|html)$/i;
const TEST=/(?:^|\/)(?:test|tests|__tests__)(?:\/|$)|\.(?:test|spec)\./i;
const BLOCKED_CONTENT=/-----BEGIN [^-]*PRIVATE KEY-----|\b(?:DATABASE_URL|PRIVATE_KEY|STRIPE_SECRET_KEY|AWS_SECRET_ACCESS_KEY)\s*[=:]|\b(?:sk-proj-|gh[pousr]_|xox[baprs]-)[\w-]{10,}/i;
const STOP=new Set('the a an to for with and from when where into that this need make improve add build my your our of in on using use allow as by ensure please existing current all function functions application application\'s software source code module files feature want should system project'.split(' '));
function problem(message,statusCode=400){const err=new Error(message);err.statusCode=statusCode;throw err;}
function tokens(value){const normalized=String(value||'').replace(/([a-z])([A-Z])/g,'$1 $2').toLowerCase();return [...new Set((normalized.match(/[a-z][a-z0-9]{2,}/g)||[]).map(w=>w.length>4&&w.endsWith('s')&&!w.endsWith('ss')?w.slice(0,-1):w).filter(w=>!STOP.has(w)))].slice(0,70);}
function readSafe(root,rel,cap=14000){
 if(!rel||rel.startsWith('.')||rel.includes('\\')||path.posix.isAbsolute(rel)||rel.split('/').some(x=>!x||x==='.'||x==='..'||x.startsWith('.')))return null;
 let current=root;
 for(const part of rel.split('/')){current=path.join(current,part);if(fs.lstatSync(current).isSymbolicLink())return null;}
 const stat=fs.statSync(current);if(!stat.isFile()||stat.size>cap)return null;
 const bytes=fs.readFileSync(current);let content;
 try{content=new TextDecoder('utf-8',{fatal:true}).decode(bytes)}catch{return null}
 if(content.includes('\0')||BLOCKED_CONTENT.test(content))return null;
 return {content,sha256:digest(bytes)};
}
function extractImports(source){
 const imported=[];
 for(const re of [/\b(?:import|export)\s+(?:[^'"\n]{0,180}?\s+from\s*)?['"]([^'"\n]{1,140})['"]/g,/\brequire\s*\(\s*['"]([^'"\n]{1,140})['"]\s*\)/g]){
  for(const m of source.matchAll(re)){if(m[1].startsWith('.'))imported.push(m[1]);}
 }
 return [...new Set(imported)].slice(0,25);
}
function extractExports(source){
 const output=[];
 for(const match of source.matchAll(/\bexport\s+(?:default\s+)?(?:async\s+)?(?:function\s*\*?|class|const|let|var|interface|type)\s+([\w$]+)/g))output.push(match[1]);
 for(const match of source.matchAll(/\bexport\s*\{([^}]{1,300})\}/g))for(const entry of match[1].split(',')){
  const value=entry.trim().split(/\s+as\s+/i).pop().trim();if(/^[\w$]+$/.test(value))output.push(value);
 }
 return [...new Set(output)].slice(0,18);
}
function resolveImport(base,ref,known){
 const fragment=path.posix.normalize(path.posix.join(path.posix.dirname(base),ref));
 for(const choice of [fragment,fragment+'.js',fragment+'.mjs',fragment+'.cjs',fragment+'.ts',fragment+'.tsx',fragment+'.jsx',fragment+'/index.js',fragment+'/index.mjs',fragment+'/index.ts'])if(known.has(choice))return choice;
 return null;
}
/** Never returns source text. Graph edges are heuristic static imports, not a compiler AST. */
export function mapLocalProject(projectPath,roots,{objective=''}={}){
 const root=enforceTrustedRoot(projectPath,roots),listing=listSafeContextFiles(root);
 const available=listing.files.filter(x=>SOURCE.test(x.path)).slice(0,120);
 let total=0,skipped=0;
 const entries=[];
 for(const file of available){
  if(file.bytes>14000||total+file.bytes>400000){skipped++;continue;}
  let safe;try{safe=readSafe(root,file.path)}catch{}
  if(!safe){skipped++;continue}
  total+=file.bytes;
  entries.push({path:file.path,bytes:file.bytes,sha256:safe.sha256,kind:TEST.test(file.path)?'test':IMPLEMENTATION.test(file.path)?'javascript':'source',exports:extractExports(safe.content),rawImports:extractImports(safe.content)});
 }
 const known=new Set(entries.map(f=>f.path));
 for(const row of entries){row.imports=[...new Set(row.rawImports.map(i=>resolveImport(row.path,i,known)).filter(Boolean))];delete row.rawImports;}
 const incoming=new Map(entries.map(f=>[f.path,0]));
 for(const e of entries)for(const target of e.imports)incoming.set(target,(incoming.get(target)||0)+1);
 for(const e of entries)e.usedBy=incoming.get(e.path)||0;
 const testFiles=entries.filter(x=>x.kind==='test');
 for(const e of entries){if(e.kind==='test')continue;
  const base=path.posix.basename(e.path).replace(/\.(?:m?[jt]sx?|cjs)$/i,'').toLowerCase();
  e.possibleTests=testFiles.filter(t=>t.path.toLowerCase().includes(base)||t.imports.includes(e.path)).map(t=>t.path).slice(0,6);
 }
 const allTerms=tokens(objective),candidates=entries.filter(x=>x.kind==='javascript'&&x.bytes<=6000&&!TEST.test(x.path));
 function score(entry,terms){
  const name=tokens(entry.path.replace(/[/.\-_]/g,' ')),exports=tokens(entry.exports.join(' '));
  return terms.reduce((n,word)=>n+(name.includes(word)?7:0)+(exports.includes(word)?5:0),0)+Math.min(entry.usedBy,6)*0.12;
 }
 const ranked=candidates.map(f=>({...f,relevance:Math.round(score(f,allTerms)*100)/100})).sort((a,b)=>b.relevance-a.relevance||a.path.localeCompare(b.path));
 return {scope:'LOCAL_READ_ONLY_STATIC_SOURCE_MAP',root,inventory:entries,truncated:listing.truncated||available.length<listing.files.filter(x=>SOURCE.test(x.path)).length||skipped>0,skipped,totalBytes:total,ranked,sourceHash:digest(entries.map(f=>`${f.path}:${f.sha256}`).join('\n')),stats:{files:entries.length,implementationFiles:candidates.length,tests:testFiles.length,edges:entries.reduce((n,f)=>n+f.imports.length,0)},limits:'Static approximate import/export map, no code execution. No guarantees of completeness, correctness or test coverage.'};
}
function taskGoals(objective){
 const rows=objective.split(/\r?\n|[.;](?:\s+|$)/).map(x=>x.trim()).filter(x=>x.length>=12);
 const initial=rows.length>1?rows:[objective.trim()];
 const src=initial.flatMap(line=>line.split(/\s+and\s+(?=(?:add|improve|update|create|implement|fix|test|refactor|review|validate|design|build)\b)/i)).map(x=>x.trim()).filter(x=>x.length>=12);
 const targets=src.slice(0,4);
 return targets.map(s=>s.slice(0,600));
}
// A planning sentence is not necessarily an independent source-file edit.
// One source file must have at most one participating full-file replacement.
function combineSameFileTasks(tasks){
 const byPath=new Map(),groups=[];
 for(const t of tasks){
  let group=byPath.get(t.sourcePath);
  if(!group){group={...t,goals:[t.goal],originalTaskIds:[t.id],acceptance:[...t.acceptance]};byPath.set(t.sourcePath,group);groups.push(group)}
  else{
   if(group.sourceSha256!==t.sourceSha256)problem('Conflicting source hashes for same-file planning.');
   group.goals.push(t.goal);group.originalTaskIds.push(t.id);
   for(const criterion of t.acceptance)if(!group.acceptance.includes(criterion))group.acceptance.push(criterion);
   if(!group.analysis&&t.analysis?.sourceSha256===group.sourceSha256)group.analysis={...t.analysis};
  }
 }
 return groups.map((group,index)=>{
  const {goals,originalTaskIds,...rest}=group;
  return {...rest,id:index+1,goal:goals.join('\n'),dependsOn:index||null,
   mergedOriginalTaskIds:originalTaskIds.length>1?originalTaskIds:undefined,
   state:'PLANNED',reviewId:null};
 });
}
function prepareTasks(map,objective){
 if(map.ranked.length===0)problem('No small eligible JavaScript modules found. Project intelligence is read-only; select a small Node source module to use Repository Changes.');
 const goals=taskGoals(objective),used=new Set();
 const selected=goals.map((goal,index)=>{
  const words=tokens(goal),sorted=[...map.ranked].sort((a,b)=>{
   const sa=words.length?words.reduce((v,w)=>v+(tokens(a.path).includes(w)?8:0)+(tokens(a.exports.join(' ')).includes(w)?6:0),0):a.relevance;
   const sb=words.length?words.reduce((v,w)=>v+(tokens(b.path).includes(w)?8:0)+(tokens(b.exports.join(' ')).includes(w)?6:0),0):b.relevance;
   return sb-sa||Number(used.has(a.path))-Number(used.has(b.path))||b.usedBy-a.usedBy||a.path.localeCompare(b.path);
  });
  const target=sorted.find(x=>!used.has(x.path))||sorted[0];used.add(target.path);
  return {id:index+1,sourcePath:target.path,sourceSha256:target.sha256,goal,acceptance:[`Preserve existing named exports in ${target.path}.`,'Do not modify original repository or any regression tests.','Pass existing offline Node unit tests in an isolated lab before treating the proposal as verified.'],state:'PLANNED',reviewId:null,dependsOn:index?index:null};
 });
 return combineSameFileTasks(selected);
}
function repeatedSourcePaths(tasks){const seen=new Set();return [...new Set(tasks.map(t=>t.sourcePath).filter(p=>{if(seen.has(p))return true;seen.add(p);return false}))]}

function atomic(file,buffer){const tmp=file+'.'+randomBytes(5).toString('hex')+'.tmp';fs.writeFileSync(tmp,buffer,{flag:'wx',mode:0o600});try{fs.renameSync(tmp,file)}catch(e){fs.rmSync(tmp,{force:true});throw e}}
export function openProjectIntelligence(privateDir){
 const dir=path.join(privateDir,'project-intelligence');fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyfile=path.join(dir,'key.bin'),datafile=path.join(dir,'plans.enc');
 if(!fs.existsSync(keyfile)){if(fs.existsSync(datafile))problem('Project intelligence encryption key missing; historical plans protected from reset.');fs.writeFileSync(keyfile,randomBytes(32),{flag:'wx',mode:0o600})}
 const key=fs.readFileSync(keyfile);if(key.length!==32)problem('Invalid project intelligence encryption key.');
 const encrypt=v=>{const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv),bytes=Buffer.concat([cipher.update(JSON.stringify(v),'utf8'),cipher.final()]);return Buffer.concat([iv,cipher.getAuthTag(),bytes])};
 const decrypt=b=>{if(b.length<29)problem('Truncated encrypted project intelligence data.');const decipher=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));decipher.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([decipher.update(b.subarray(28)),decipher.final()]).toString('utf8'))};
 let plans=fs.existsSync(datafile)?decrypt(fs.readFileSync(datafile)):[];
 if(!Array.isArray(plans))problem('Invalid encrypted project intelligence data.');
 const save=()=>{if(Buffer.byteLength(JSON.stringify(plans))>500000)problem('Plan storage cap reached.');atomic(datafile,encrypt(plans))};
 // A cancelled or interrupted installer/server must never leave a fake RUNNING/PASS.
 let recovered=false;for(const plan of plans){if(plan.integration?.status==='RUNNING'){plan.integration.status='INTERRUPTED';plan.integration.disposition='INTERRUPTED_PROCESS';plan.integration.finishedAt=new Date().toISOString();recovered=true;}}
 if(recovered)save();
 const find=id=>{if(!IDENT.test(id||''))problem('Invalid project intelligence plan ID.');const plan=plans.find(p=>p.id===id);if(!plan)problem('Project intelligence plan not found.',404);return plan};
 const publicPlan=plan=>({...plan,tasks:plan.tasks.map(t=>({...t}))});
 function create({projectId,projectPath,roots,objective}){
  if(!/^[a-f0-9]{16}$/.test(projectId||'')||typeof objective!=='string'||objective.trim().length<12||objective.length>1700)problem('Select a registered project and provide 12–1700 characters of instructions.');
  if(plans.length>=35)problem('Project intelligence history limit reached (35 plans).');
  const map=mapLocalProject(projectPath,roots,{objective});
  const tasks=prepareTasks(map,objective);
  const rec={id:randomBytes(12).toString('hex'),projectId,objective:objective.trim(),createdAt:new Date().toISOString(),sourceHash:map.sourceHash,stats:map.stats,truncated:map.truncated,modelAdvice:map.stats.files>22||/\b(?:architecture|security|integration|migration|refactor|clinical|complex)\b/i.test(objective)?'Prefer 7B for complex review (local only)':'3B for narrow changes; use 7B if source reasoning is difficult (local only)',tasks,files:map.inventory.map(e=>({path:e.path,kind:e.kind,imports:e.imports,exports:e.exports,usedBy:e.usedBy,possibleTests:e.possibleTests||[],bytes:e.bytes})),notice:'Read-only, heuristic project map and human-gated task queue. Not autonomous code execution or proof of test coverage. Each task is an independent review against the original source, not an integrated cumulative patch.'};
  plans.unshift(rec);save();return publicPlan(rec);
 }
 /** Explicit safe re-plan for an old v0.15.0 plan that assigned two code tasks to one file.
  * Creates a NEW plan; the old encrypted record and any advisory analysis remain unchanged.
  * Never reuses signed evidence or rewrites a verified/in-progress plan.
  */
 function consolidate(id,projectPath,roots){
  const original=find(id),overlaps=repeatedSourcePaths(original.tasks);
  if(!overlaps.length)problem('This plan has no overlapping source tasks. Consolidation is unnecessary.');
  if(original.tasks.some(t=>t.state!=='PLANNED'||t.reviewId)||original.integration)problem('Cannot consolidate a plan with verified/linked work or integration history. Preserve it and create a fresh plan manually.',409);
  const current=mapLocalProject(projectPath,roots,{objective:original.objective});
  if(current.sourceHash!==original.sourceHash)problem('Original source changed since planning; create a fresh analysis instead of consolidating.',409);
  // Repeated button clicks must not exhaust encrypted plan-history capacity.
  const existing=plans.find(p=>p.supersedesPlanId===original.id&&p.creationMethod==='EXPLICIT_OVERLAP_CONSOLIDATION');
  if(existing)return publicPlan(existing);
  if(plans.length>=35)problem('Project intelligence history limit reached (35 plans).');
  const replacements=combineSameFileTasks(original.tasks);
  if(replacements.length>=original.tasks.length||!replacements.length)problem('No safe reduction is available for this plan.');
  const rec={...original,id:randomBytes(12).toString('hex'),createdAt:new Date().toISOString(),tasks:replacements,
   supersedesPlanId:original.id,creationMethod:'EXPLICIT_OVERLAP_CONSOLIDATION',
   notice:'Re-planned as one change per source file. The older encrypted plan remains unchanged. Previous reviews and signed reports are NOT transferred; fresh verification is required. No original source or tests were modified.'};
  // New plan from old metadata retains only the same verified digest context.
  plans.unshift(rec);save();return publicPlan(rec);
 }
 function evidence(id,taskId,projectPath,roots){
  const plan=find(id),task=plan.tasks.find(t=>t.id===Number(taskId));if(!task)problem('Task not found.');
  requireSourceUnchanged(plan,task,projectPath,roots);
  const root=enforceTrustedRoot(projectPath,roots);
  const source=readSafe(root,task.sourcePath,6000);
  if(!source)problem('Selected source is no longer safe or accessible.');
  const entry=plan.files.find(f=>f.path===task.sourcePath);
  // Relative import snippets and likely test snippets are evidence, not instructions.
  const related=[...(entry?.imports||[]),...(entry?.possibleTests||[])];
  const bounded=[...new Set(related)].slice(0,3).map(rel=>{
   let value;try{value=readSafe(root,rel,5000)}catch{return null}
   return value?{path:rel,sha256:value.sha256,excerpt:value.content.slice(0,1700),kind:TEST.test(rel)?'possible-test':'import'}:null;
  }).filter(Boolean);
  return {planId:id,taskId:task.id,goal:task.goal,source:{path:task.sourcePath,sha256:source.sha256,excerpt:source.content.slice(0,5200),exports:entry?.exports||[]},related:bounded,
   limits:'Read-only bounded evidence. Test associations and reasoning are advisory; no original files were executed or changed.'};
 }
 function recordReasoning(id,taskId,projectPath,roots,{model,assessment}){
  const plan=find(id),task=plan.tasks.find(t=>t.id===Number(taskId));if(!task)problem('Task not found.');
  requireSourceUnchanged(plan,task,projectPath,roots);
  if(typeof model!=='string'||model.length>120||typeof assessment!=='string'||assessment.trim().length<40||assessment.length>2600)problem('Invalid or incomplete local AI assessment; nothing saved.');
  if(BLOCKED_CONTENT.test(assessment)||assessment.includes('\0'))problem('Assessment contained unsafe material; nothing saved.');
  task.analysis={model,assessment:assessment.trim(),createdAt:new Date().toISOString(),sourceSha256:task.sourceSha256,scope:'LOCAL_AI_ADVISORY_ONLY'};
  save();return publicPlan(plan);
 }
 /** Records a human-authorised AI advisory WITHOUT treating it as tested code.
  * The model's NO_CHANGE is not a verified factual assertion or a signed test.
  * This deliberately unlocks subsequent planning while retaining an honest outcome.
  */
 function recordNoChange(id,taskId,review,projectPath,roots){
  const plan=find(id),task=plan.tasks.find(t=>t.id===Number(taskId));if(!task)problem('Task not found.');
  if(task.state!=='PLANNED')problem('Only unresolved tasks can be recorded as no-change.');
  if(repeatedSourcePaths(plan.tasks).length)problem('Overlapping legacy plan; consolidate the task scope first.',409);
  requireSourceUnchanged(plan,task,projectPath,roots);
  if(task.dependsOn&&plan.tasks.some(t=>t.id===task.dependsOn&&!['VERIFIED','NO_CHANGE_REVIEWED'].includes(t.state)))problem('Resolve the earlier task before recording NO_CHANGE.');
  if(!review||review.status!=='NO_CHANGE'||!IDENT.test(review.id||'')||review.projectId!==plan.projectId||!Array.isArray(review.files)||review.files.length!==1||review.files[0]!==task.sourcePath||new Date(review.createdAt)<new Date(plan.createdAt)||!Array.isArray(review.changes)||review.changes.length!==0)problem('Select a post-plan, single-file NO_CHANGE advisory matching this task.');
  if(plan.tasks.some(t=>t.id!==task.id&&(t.reviewId===review.id||t.noChangeReviewId===review.id)))problem('One AI advisory cannot resolve multiple tasks.');
  task.state='NO_CHANGE_REVIEWED';task.noChangeReviewId=review.id;task.lastReviewId=review.id;task.noChangeReason=String(review.summary||'The local model did not propose a source change.').slice(0,300);task.noChangeAt=new Date().toISOString();
  save();return publicPlan(plan);
 }
 function recordAttempt(id,taskId,reviewId,projectPath,roots){
  const plan=find(id),task=plan.tasks.find(t=>t.id===Number(taskId));if(!task)problem('Task not found.');
  requireSourceUnchanged(plan,task,projectPath,roots);
  if(!IDENT.test(reviewId||''))problem('Invalid review attempt identifier.');
  task.lastReviewId=reviewId;task.attemptedAt=new Date().toISOString();save();return publicPlan(plan);
 }
 function get(id){return publicPlan(find(id))}
 function list(projectId){return plans.filter(p=>!projectId||p.projectId===projectId).map(p=>({id:p.id,projectId:p.projectId,objective:p.objective,createdAt:p.createdAt,taskCount:p.tasks.length,verified:p.tasks.filter(t=>t.state==='VERIFIED').length,noChange:p.tasks.filter(t=>t.state==='NO_CHANGE_REVIEWED').length,integrationStatus:p.integration?.status||null}));}
 function requireSourceUnchanged(plan,task,projectPath,roots){
  const root=enforceTrustedRoot(projectPath,roots);
  const current=readSafe(root,task.sourcePath,6000);
  if(!current||current.sha256!==task.sourceSha256)problem('Source changed since the plan. Create a fresh project intelligence analysis; no proposal linked.');
 }
 function handoff(id,taskId,projectPath,roots){
  const plan=find(id),task=plan.tasks.find(t=>t.id===Number(taskId));if(!task)problem('Task not found.');
  if(task.state==='VERIFIED')problem('This task is already verified.');
  if(task.state==='NO_CHANGE_REVIEWED')problem('This task has been marked NO_CHANGE advisory (not tested).');
  if(repeatedSourcePaths(plan.tasks).length)problem('This older plan assigns multiple changes to the same source file. Use Consolidate overlapping tasks to create a safe replacement plan before generating new code.',409);
  requireSourceUnchanged(plan,task,projectPath,roots);
  if(task.dependsOn&&plan.tasks.some(t=>t.id===task.dependsOn&&!['VERIFIED','NO_CHANGE_REVIEWED'].includes(t.state)))problem('Previous task must be resolved with signed verification or an explicitly recorded NO_CHANGE advisory before continuing.');
  // The local AI assessment is untrusted, read-only advice. Never forward its
  // proposals as instructions for code execution or test modifications.
  const instruction=`${task.goal}\n\nScope: ${task.sourcePath}. Preserve existing named exports and original functionality. Do not modify tests or add new tests, use external services, add dependencies or introduce new logging of private data. Produce one narrowly scoped correction; if no change is justified, explicitly report NO_CHANGE.`;
  return {projectId:plan.projectId,sourcePath:task.sourcePath,instruction:instruction.slice(0,2400),preferredModel:plan.modelAdvice.startsWith('Prefer 7B')||task.goal.length>240?'7b':'3b',changeMode:'snippet',planId:id,taskId:task.id,notice:'Prefills Repository Changes only. Local AI advisory text is not forwarded as executable instruction. Review and explicitly submit before contacting local Ollama.'};
 }
 function link(id,taskId,review,lab,projectPath,roots){
  const plan=find(id),task=plan.tasks.find(t=>t.id===Number(taskId));if(!task)problem('Task not found.');
  if(task.state==='VERIFIED')problem('Already verified.');
  if(task.state==='NO_CHANGE_REVIEWED')problem('Task is already recorded as NO_CHANGE (unverified advisory).');
  if(repeatedSourcePaths(plan.tasks).length)problem('This older plan has overlapping edits. Create a consolidated replacement plan instead of linking more independent full-file changes.',409);
  requireSourceUnchanged(plan,task,projectPath,roots);
  if(!review||review.projectId!==plan.projectId||!Array.isArray(review.files)||!review.files.includes(task.sourcePath)||review.files.length!==1||new Date(review.createdAt)<new Date(plan.createdAt))problem('Review must be a new, single-file proposal for this project and task.');
  if(review.status==='NO_CHANGE')problem('No-change response is not verified code.');
  if(task.dependsOn&&plan.tasks.some(t=>t.id===task.dependsOn&&!['VERIFIED','NO_CHANGE_REVIEWED'].includes(t.state)))problem('Previous task must be verified or explicitly recorded NO_CHANGE before linking subsequent task reports.');
  if(plan.tasks.some(t=>t.id!==task.id&&t.reviewId===review.id))problem('One signed review cannot verify multiple distinct tasks.');
  if(!['REVIEW_REQUIRED','EXPORTED_COPY'].includes(review.status))problem('Review is not a completed proposal.');
  if(!Array.isArray(review.changes)||review.changes.length!==1||review.changes[0].path!==task.sourcePath)problem('Review proposal scope mismatch.');
  if(!lab||lab.reviewId!==review.id||lab.status!=='PASS')problem('Only a signed passing offline report can mark this task verified.');
  task.reviewId=review.id;task.lastReviewId=review.id;task.state='VERIFIED';task.verifiedAt=new Date().toISOString();save();return publicPlan(plan);
 }
 function beginIntegration(id,candidate){
  const plan=find(id);
  if(plan.integration?.status==='RUNNING')problem('Coordinated verification already running.',409);
  if(!candidate||!IDENT.test(candidate.id||'')||candidate.scope?.planId!==id||candidate.scope?.sourceHash!==plan.sourceHash||!Array.isArray(candidate.scope?.items)||candidate.scope.items.length!==plan.tasks.filter(t=>t.state==='VERIFIED').length)problem('Integration candidate does not match the current plan.');
  plan.integration={reviewId:candidate.id,status:'RUNNING',disposition:'IN_PROGRESS',createdAt:new Date().toISOString(),sourceHash:plan.sourceHash,items:candidate.scope.items.map(x=>({taskId:x.taskId,path:x.path,reviewId:x.reviewId,afterSha256:x.afterSha256}))};save();return publicPlan(plan);
 }
 function finishIntegration(id,reviewId,report,projectPath,roots){
  const plan=find(id);if(plan.integration?.reviewId!==reviewId||plan.integration?.status!=='RUNNING')problem('Integration attempt no longer current.',409);
  const current=mapLocalProject(projectPath,roots,{objective:plan.objective});
  const noDrift=current.sourceHash===plan.sourceHash;
  const pass=noDrift&&report?.reviewId===reviewId&&report.status==='PASS'&&report.workspaceIntact===true&&report.testsPreserved===true;
  plan.integration.status=pass?'PASS':'HOLD';plan.integration.disposition=noDrift?(report?.disposition||'HOLD_REPORT_MISSING'):'HOLD_PROJECT_DRIFT';plan.integration.finishedAt=new Date().toISOString();save();return publicPlan(plan);
 }
 function abortIntegration(id,reviewId,message){
  const plan=find(id);if(plan.integration?.reviewId!==reviewId||plan.integration.status!=='RUNNING')return publicPlan(plan);
  plan.integration.status='HOLD';plan.integration.disposition='HOLD_INTEGRATION_EXECUTION';plan.integration.message=String(message||'Verification failed').slice(0,240);plan.integration.finishedAt=new Date().toISOString();save();return publicPlan(plan);
 }
 return {create,consolidate,get,list,handoff,link,recordNoChange,recordAttempt,evidence,recordReasoning,beginIntegration,finishIntegration,abortIntegration};
}
