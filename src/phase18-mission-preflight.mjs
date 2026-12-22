/** Phase 18: deterministic, read-only evidence before a potentially expensive Ollama mission.
 * No repository code is executed; Docker is inspected for a cached image only.
 */
import {spawn} from 'node:child_process';
import {mapLocalProject} from './project-intelligence.mjs';
import {inspectApplicationStack} from './phase20-project-profile.mjs';
import {PREVIEW_IMAGE} from './phase4.mjs';
const js=/\.(?:js|mjs|cjs)$/i;
const labTest=/(?:^|\/)(?:test|tests|__tests__)\/[^/]+\.(?:test|spec)\.(?:js|mjs|cjs)$|(?:^|\/)[^/]+\.(?:test|spec)\.(?:js|mjs|cjs)$/i;
const localModel=/^[-\w.:/]{2,120}$/;

export async function inspectCachedDockerImage(image=PREVIEW_IMAGE,{timeoutMs=5500}={}){
 return new Promise(resolve=>{
  let closed=false,out='',timer=null;
  const finish=(available,reason)=>{if(closed)return;closed=true;clearTimeout(timer);resolve({available,image,reason})};
  let child;
  try{child=spawn('docker',['image','inspect',image,'--format','{{.Id}}'],{stdio:['ignore','pipe','pipe'],shell:false,windowsHide:true})}
  catch{return finish(false,'Docker executable unavailable. Install/start Docker Desktop and cache the required offline image.')}
  timer=setTimeout(()=>{try{child.kill('SIGKILL')}catch{}finish(false,'Docker image inspection timed out; ensure Docker Desktop is running.')},timeoutMs);
  child.stdout.on('data',b=>out+=String(b).slice(0,200));
  child.on('error',()=>finish(false,'Docker CLI unavailable. Offline verification requires Docker Desktop.'));
  child.on('close',code=>finish(code===0&&out.trim().length>0,code===0&&out.trim()?'Required Docker image is cached locally.':'Required cached offline Docker image is missing or Docker daemon is unavailable.'));
 });
}

export async function assessMissionReadiness({project,roots,model,installedModels=[],imageInspector=inspectCachedDockerImage}){
 const checks=[],add=(key,status,detail)=>checks.push({key,status,detail:String(detail).slice(0,280)});
 if(!project||!project.path||!project.id)throw Error('Registered project required.');
 try{const profile=inspectApplicationStack(project.path,roots);add('framework_support',profile.support==='BOUNDED_NODE_JS_MISSION_ONLY'?'PASS':'HOLD',profile.support==='BOUNDED_NODE_JS_MISSION_ONLY'?'Bounded JavaScript/Node mission only; no TS/React builds are claimed.':'Framework inspection indicates '+profile.framework+'. Current isolated source editor cannot verify React/TypeScript; no mission started.');}catch(e){add('framework_support','HOLD','Framework check failed: '+String(e.message||e).slice(0,160));}
 if(!localModel.test(model||'')||/:cloud$/i.test(model)||!installedModels.includes(model))add('local_model','HOLD','Selected Ollama model is not installed locally or is a cloud model.');
 else add('local_model','PASS','Selected model is installed locally; generation quality is not assured.');
 let info=null;
 try{
  const map=mapLocalProject(project.path,roots,{objective:'Review existing source and unit tests'});
  const sources=map.ranked.filter(x=>js.test(x.path));
  const tests=map.inventory.filter(x=>labTest.test(x.path));
  info={sourceFiles:sources.length,testFiles:tests.length,inventoryFiles:map.stats.files,sourceHash:map.sourceHash,truncated:map.truncated,
   candidates:sources.slice(0,8).map(x=>({path:x.path,sha256:x.sha256,possibleTests:x.possibleTests||[]})),testExamples:tests.slice(0,6).map(x=>x.path)};
  add('safe_source',sources.length?'PASS':'HOLD',sources.length?`${sources.length} small eligible JavaScript module(s) can be analysed.`:'No eligible small Node implementation modules; do not attempt costly model generation.');
  add('original_tests',tests.length?'PASS':'HOLD',tests.length?`${tests.length} existing matching Node test file(s) discovered. Tests were NOT executed.`:'No matching original Node unit test file was discovered. An isolated code-change PASS would be unavailable.');
  add('inventory',!map.truncated?'PASS':'HOLD',!map.truncated?'Bounded source map complete under current constraints.':'Source map truncated, skipped or exceeded safe limits. Plan-wide evidence would be incomplete.');
 }catch(e){add('safe_source','HOLD','Read-only source inventory failed: '+String(e.message||e));}
 let docker;
 try{docker=await imageInspector(PREVIEW_IMAGE)}catch(e){docker={available:false,image:PREVIEW_IMAGE,reason:String(e.message||e)}}
 add('offline_docker',docker.available?'PASS':'HOLD',docker.reason||'Offline Docker image check incomplete.');
 return {projectId:project.id,model,image:PREVIEW_IMAGE,ready:checks.every(x=>x.status==='PASS'),checks,inventory:info,
  notice:'Read-only readiness only. Cached Docker image inspection does not execute tests; installed model does not guarantee correct code. No repo files, tests, Git or production changed.'};
}
