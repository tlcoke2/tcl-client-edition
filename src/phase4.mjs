/** Phase 4 — candidate-only, offline Docker preview.
 * AI-generated code runs only as a non-root user in a restricted Docker container.
 * No production targets, host shell, runtime secrets, network, or application databases.
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createHash, randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {safeRelativePath} from './agent.mjs';
import {redact} from './core.mjs';

export const PREVIEW_IMAGE = 'node:22-bookworm-slim';
const MAX_FILES=1800, MAX_BYTES=65_000_000, MAX_FILE=1_500_000;
const SOURCE_EXTS=new Set(['.js','.cjs','.mjs','.jsx','.ts','.tsx','.json','.css','.html','.svg','.txt','.md','.sql']);
const SKIP_DIRS=new Set(['.git','.private','.backups','.github','node_modules','dist','build','coverage','.next','.cache','out','public-build','.venv','venv','logs','artifacts','evidence','backups','uploads','patients','patient-data','clinical-data','data','keys','secrets','credentials','certs','certificates']);
const JS_EXTS=new Set(['.js','.cjs','.mjs']);
const INSECURE_RULES=[
  ['DYNAMIC_EVAL', /\b(?:eval\s*\(|new\s+Function\s*\()/],
  ['TLS_VERIFICATION_DISABLED', /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0)/],
  ['HARDCODED_CREDENTIAL', /(?:password|apiKey|clientSecret|jwtSecret)\s*[:=]\s*['"][^'"\n]{12,}['"]/i],
];
const hash=x=>createHash('sha256').update(x).digest('hex');
const fail=x=>{throw new Error(x)};
const safeName=x=>/^[\p{L}\p{N}_@+.,()\- ]+$/u.test(x) && !x.startsWith('.') && !/[. ]$/.test(x) && !/^(?:con|prn|nul|aux|com[1-9]|lpt[1-9])(?:\.|$)/i.test(x);
function eligible(relative){
  const parts=relative.replaceAll('\\','/').split('/');
  if(parts.some(x=>SKIP_DIRS.has(x.toLowerCase()) || !safeName(x)))return false;
  const name=parts.at(-1);
  if(/(?:^|[.-])(?:secret|private|credential|password|token|key)(?:[.\-_]|$)/i.test(name))return false;
  if(!SOURCE_EXTS.has(path.extname(name).toLowerCase()))return false;
  return true;
}
function inventory(repo){
  const base=fs.realpathSync.native(repo),files=[];let bytes=0;
  function walk(folder,depth){
    if(depth>11)fail('Repository exceeds safe snapshot depth (11).');
    for(const entry of fs.readdirSync(folder,{withFileTypes:true})){
      if(entry.isSymbolicLink())continue;
      const file=path.join(folder,entry.name),rel=path.relative(base,file).replaceAll('\\','/');
      if(entry.isDirectory()){
        if(SKIP_DIRS.has(entry.name.toLowerCase()) || entry.name.startsWith('.'))continue;
        if(!safeName(entry.name))continue;
        walk(file,depth+1);continue;
      }
      if(!entry.isFile() || !eligible(rel))continue;
      const size=fs.statSync(file).size;
      if(size>MAX_FILE)fail('Snapshot contains a large source file; review project layout before retry: '+rel);
      bytes+=size;if(bytes>MAX_BYTES || ++(inventoryCount.value)>MAX_FILES)fail('Repository exceeds isolated-preview snapshot limits.');
      files.push({rel,absolute:file,contents:fs.readFileSync(file)});
    }
  }
  const inventoryCount={value:0};walk(base,0);
  files.sort((a,b)=>a.rel.localeCompare(b.rel));
  const signatures=files.map(({rel,contents})=>[rel,hash(contents)]);
  return {files,signatures,fingerprint:hash(JSON.stringify(signatures)),bytes};
}
export function sourceFingerprint(repo){return inventory(repo).fingerprint;}
export function prepareCandidate(repo,proposal,storageDir){
  if(!proposal||!Array.isArray(proposal.changes)||!proposal.changes.length||proposal.changes.length>5)fail('Invalid code proposal.');
  if(!/^[a-f0-9]{24}$/.test(proposal.id||''))fail('Invalid proposal ID.');
  const source=inventory(repo);
  const root=fs.realpathSync.native(repo);
  const name='preview-'+proposal.id+'-'+randomBytes(5).toString('hex');
  fs.mkdirSync(storageDir,{recursive:true,mode:0o700});
  const dest=path.join(storageDir,name);fs.mkdirSync(dest,{recursive:false,mode:0o755});
  const touched=[];
  try{
    for(const file of source.files){
      const target=path.join(dest,...file.rel.split('/'));
      fs.mkdirSync(path.dirname(target),{recursive:true});
      fs.writeFileSync(target,file.contents,{mode:0o644,flag:'wx'});
    }
    for(const c of proposal.changes){
      const target=safeRelativePath(root,c.path);
      if(!eligible(c.path))fail('Proposal contains a path excluded from isolated tests: '+c.path);
      const actual=fs.existsSync(target.absolute)?fs.readFileSync(target.absolute,'utf8'):null;
      if(c.action==='create' && actual!==null)fail('Proposal target was created after generation: '+c.path);
      if(c.action==='replace' && (actual===null||hash(actual)!==c.beforeSha256))fail('Source file changed after code proposal: '+c.path);
      if(hash(c.content)!==c.afterSha256)fail('Proposal content checksum mismatch: '+c.path);
      if(c.content.length>45000)fail('Proposed source exceeds safe size.');
      const output=path.join(dest,...c.path.split('/'));
      fs.mkdirSync(path.dirname(output),{recursive:true});
      fs.writeFileSync(output,c.content,{mode:0o644});
      touched.push(c.path);
    }
    return {dest,touched,sourceFingerprint:source.fingerprint,filesCopied:source.files.length,bytesCopied:source.bytes};
  }catch(e){fs.rmSync(dest,{recursive:true,force:true});throw e;}
}
export function previewPlan(proposal){
  const issues=[];
  for(const change of proposal.changes){
    for(const [rule,pattern] of INSECURE_RULES)if(pattern.test(change.content))issues.push({path:change.path,rule});
  }
  const scripts=proposal.changes.filter(x=>JS_EXTS.has(path.extname(x.path).toLowerCase())).map(x=>x.path);
  const tests=proposal.changes.filter(x=>/(?:^|\/)(?:test|tests)\/.*\.test\.(?:c|m)?js$/.test(x.path) || /\.test\.(?:c|m)?js$/.test(x.path)).map(x=>x.path);
  const unsupported=proposal.changes.filter(x=>['.ts','.tsx','.jsx'].includes(path.extname(x.path).toLowerCase())).map(x=>x.path);
  if(!tests.length)issues.push({rule:'NO_ADDED_UNIT_TEST',message:'At least one generated Node unit test is required for a passing isolated preview.'});
  if(unsupported.length)issues.push({rule:'NON_JS_TOOLCHAIN_PENDING',files:unsupported,message:'TypeScript/JSX compilation not yet provided inside the isolated container.'});
  return {issues,syntaxFiles:scripts,tests,unsupported};
}
export function dockerArgsForCandidate(candidateDir,args,containerName){
  if(!Array.isArray(args)||!['--check','--test'].includes(args[0])||args.length<2 || args.length>10)fail('Non-allowlisted Docker command.');
  for(const file of args.slice(1))if(typeof file!=='string'||!file.startsWith('/work/')||file.includes('..')||file.includes('\\')||!/^[\w.\-/]+$/.test(file))fail('Unsafe test filename.');
  if(!/^tcl-p4-[a-f0-9]{20}$/.test(containerName))fail('Invalid Docker sandbox name.');
  return ['run','--rm','--pull=never','--name',containerName,
    '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
    '--pids-limit','64','--memory','768m','--cpus','1.5','--user','65534:65534',
    '--tmpfs','/tmp:rw,nosuid,nodev,size=64m',
    '--mount',`type=bind,src=${path.resolve(candidateDir)},dst=/work,readonly`,
    '--workdir','/work','--env','NODE_ENV=test','--env','TCL_SYNTHETIC_ONLY=1',
    PREVIEW_IMAGE,'node',...args];
}
function execute(file,args,{timeoutMs=60000,maxOutput=40000}={}){
  return new Promise(resolve=>{
    const started=Date.now();let stdout='',done=false,child;
    const cap=x=>{stdout+=(x.toString());if(stdout.length>maxOutput)stdout=stdout.slice(-maxOutput);};
    try{child=spawn(file,args,{windowsHide:true,stdio:['ignore','pipe','pipe'],shell:false,env:{...process.env,DOCKER_DEFAULT_PLATFORM:'linux/amd64'}})}catch(e){return resolve({exitCode:127,error:e.message,output:''})}
    child.stdout.on('data',cap);child.stderr.on('data',cap);
    let timed=false;
    const stop=setTimeout(()=>{timed=true;child.kill('SIGKILL');},timeoutMs);
    const finish=(code,error)=>{if(done)return;done=true;clearTimeout(stop);resolve({exitCode:code??127,error:error||null,timedOut:timed,durationMs:Date.now()-started,output:redact(stdout).slice(-maxOutput)});};
    child.on('error',e=>finish(127,e.message));child.on('close',code=>finish(code));
  });
}
export async function dockerPreviewExecutor(candidateDir,plan,opts={}){
  const run=opts.executor||execute;
  const progress=opts.onProgress||(()=>{});
  progress(`Checking cached Docker image ${PREVIEW_IMAGE}; no network download permitted.`);
  const info=await run('docker',['image','inspect',PREVIEW_IMAGE,'--format','{{.Id}}'],{timeoutMs:9000});
  if(info.exitCode!==0)return {ok:false,disposition:'HOLD_DOCKER_IMAGE_MISSING',checks:[],message:`Docker Desktop must be running, and the local '${PREVIEW_IMAGE}' image must be present. Pull it once with: docker pull ${PREVIEW_IMAGE}. This workflow never pulls automatically.`,diagnostic:info.error||info.output?.slice(-200)};
  const checks=[];
  const commands=plan.syntaxFiles.map(p=>({kind:'syntax',file:p,args:['--check','/work/'+p]}));
  for(const test of plan.tests)commands.push({kind:'unit',file:test,args:['--test','/work/'+test]});
  for(const [i,step] of commands.entries()){
    progress(`Running isolated Docker ${step.kind} check ${i+1}/${commands.length}: ${step.file}`);
    const name='tcl-p4-'+randomBytes(10).toString('hex');
    const args=dockerArgsForCandidate(candidateDir,step.args,name);
    const output=await run('docker',args,{timeoutMs:60000});
    // If the client/CLI was interrupted, forcibly remove only the named disposable container.
    if(output.timedOut)await run('docker',['rm','-f',name],{timeoutMs:9000});
    checks.push({kind:step.kind,file:step.file,exitCode:output.exitCode,timedOut:!!output.timedOut,durationMs:output.durationMs||0,output:(output.output||output.error||'').slice(-16000)});
    progress(`${step.kind.toUpperCase()} ${step.file}: ${output.exitCode===0&&!output.timedOut?'PASS':'HOLD'} (${output.durationMs||0}ms).`);
    if(output.exitCode!==0 || output.timedOut)break;
  }
  const passed=checks.length===commands.length && checks.every(c=>c.exitCode===0&&!c.timedOut);
  return {ok:passed,disposition:passed?'ISOLATED_TESTS_PASSED':'HOLD_TEST_FAILED',checks,image:PREVIEW_IMAGE,network:'none',runAs:'non-root',sourceMount:'read-only',deployment:'none'};
}
export function sealReport(report){const body={...report};delete body.reportSha256;return {...body,reportSha256:hash(JSON.stringify(body))};}
export function verifyReport(report){if(!report||typeof report.reportSha256!=='string')return false;const {reportSha256,...body}=report;return hash(JSON.stringify(body))===reportSha256;}
export async function previewProposal({repo,proposal,workDir,reportDir,executor=dockerPreviewExecutor,onProgress=()=>{}}){
  onProgress('Building isolated source snapshot; excluding credentials, patient data, and hidden directories.');
  const candidate=prepareCandidate(repo,proposal,workDir);
  const plan=previewPlan(proposal);
  let result;
  try{
    if(plan.issues.some(x=>['DYNAMIC_EVAL','TLS_VERIFICATION_DISABLED','HARDCODED_CREDENTIAL'].includes(x.rule))) {
      result={ok:false,disposition:'HOLD_UNSAFE_CODE',checks:[],message:'Proposed code contains a prohibited high-risk pattern.'};
    }else if(plan.issues.some(x=>['NON_JS_TOOLCHAIN_PENDING','NO_ADDED_UNIT_TEST'].includes(x.rule))) {
      result={ok:false,disposition:'HOLD_MISSING_VERIFICATION',checks:[],message:'Add an isolated Node unit test and avoid unsupported language output, or wait for a dedicated toolchain profile.'};
    }else result=await executor(candidate.dest,plan,{onProgress});
    const report=sealReport({kind:'TCL_ISOLATED_CANDIDATE_PREVIEW',version:'0.4.0',proposalId:proposal.id,createdAt:new Date().toISOString(),status:result.ok?'passed':'hold',disposition:result.disposition,sourceFingerprint:candidate.sourceFingerprint,changeDigests:proposal.changes.map(({path,afterSha256})=>({path,afterSha256})),sourceFilesCopied:candidate.filesCopied,bytesCopied:candidate.bytesCopied,checks:result.checks||[],issues:plan.issues,message:result.message||'',securityBoundary:'Local, offline, non-root Docker preview. No patient database, external network, production access, host execute, source write, or deploy. Checks do not constitute penetration testing, clinical UAT or compliance certification.'});
    fs.mkdirSync(reportDir,{recursive:true,mode:0o700});
    const reportFile=path.join(reportDir,proposal.id+'.json');
    fs.writeFileSync(reportFile,JSON.stringify(report,null,2),{mode:0o600});
    onProgress(`Verification evidence saved: ${report.status.toUpperCase()} / ${report.disposition}; source files remain unchanged.`);
    return report;
  }finally{
    // Candidate source may include proprietary application logic; always remove it after each preview.
    fs.rmSync(candidate.dest,{recursive:true,force:true});
  }
}
export function readPreview(dir,id){
  if(!/^[a-f0-9]{24}$/.test(String(id)))fail('Invalid preview ID.');
  const p=path.join(dir,id+'.json');if(!fs.existsSync(p))return null;
  const report=JSON.parse(fs.readFileSync(p,'utf8'));
  if(!verifyReport(report))fail('Preview evidence integrity mismatch.');
  return report;
}
export function requirePassingPreview(repo,proposal,reportDir,integrityCheck=()=>true){
  const report=readPreview(reportDir,proposal.id);
  if(!report||report.status!=='passed')fail('A passing isolated Docker preview is required before applying generated code.');
  if(sourceFingerprint(repo)!==report.sourceFingerprint)fail('Repository source changed after verification. Run a fresh preview.');
  const expected=proposal.changes.map(({path,afterSha256})=>({path,afterSha256}));
  if(JSON.stringify(expected)!==JSON.stringify(report.changeDigests))fail('Proposal content changed after verification.');
  if(!integrityCheck(report))fail('Security audit anchor for the preview is missing or invalid.');
  return report;
}
