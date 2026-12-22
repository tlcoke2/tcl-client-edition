/** TCL Phases133–138 — one conversation orchestration / source-bound review.
 * No code or provider calls in this module. It neither grants model consent
 * nor upgrades a code candidate into a deployable release.
 */
import {createHash} from 'node:crypto';
const sha=x=>createHash('sha256').update(x).digest('hex');
const fail=(message,statusCode=400)=>Object.assign(new Error(message),{statusCode});
const ID=/^[0-9a-f]{24}$/;
const HASH=/^[a-f0-9]{64}$/;
const secrets=/(?:sk-(?:proj-)?[a-z0-9_-]{12,}|-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|(?:password|api[_-]?key|secret|access[_-]?token)\s*[:=]\s*['"]?\S{8,})/i;
const executable=/\.(?:py|js|mjs|cjs|jsx|ts|tsx|go|rs|html|css|sql)$/i;
const safePath=p=>typeof p==='string'&&p.length<=220&&!p.includes('\\')&&!p.startsWith('/')&&!p.includes('\0')&&p.split('/').every(s=>s&&s!=='.'&&s!=='..'&&!s.startsWith('.'));

/** Route instructions, not permissions. The existing mission plan remains the
 * sole gate for the selected local model, and owner still approves generation. */
export function interpretInstruction(input){
 const text=typeof input==='string'?input:input?.text;
 if(typeof text!=='string'||text.trim().length<12||text.length>2800||/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text))throw fail('Describe your question or project in 12–2,800 characters.');
 if(secrets.test(text))throw fail('Potential secret in the instruction. Remove credentials before proceeding.');
 const prompt=text.trim();
 const imperative=/\b(?:build|develop|implement|generate|code|create|construct|program|make|scaffold|refactor|modify|upgrade|fix|repair)\b/i.test(prompt);
 const advisory=/\b(?:why|what|how|explain|brainstorm|recommend|compare|design ideas|discuss|help me understand|review|audit|evaluate|analyse|analyze)\b/i.test(prompt);
 const question=/^(?:can|could|should|what|how|why|when|where|which|is|are|do|does)\b/i.test(prompt);
 // Prefer a discussion for questions even when they mention a build process.
 const action=imperative&&!(question&&advisory)?'BUILD':'DISCUSS';
 const tokens=prompt.replace(/[\r\n]/g,' ').replace(/[^\p{L}\p{N} ,.-]/gu,' ').trim().replace(/\s+/g,' ');
 const title=tokens.slice(0,66) || 'New engineering project';
 const stack=/\b(python|fastapi)\b/i.test(prompt)?'python-fastapi':/\b(rust|cargo)\b/i.test(prompt)?'rust-cli':/\b(golang|go service)\b/i.test(prompt)?'go-http':/\b(react|typescript)\b/i.test(prompt)?'react-typescript':/\b(node|javascript)\b/i.test(prompt)?'node-typescript':'undetermined';
 const sensitive=/\b(?:patient|clinic|clinical|healthcare|hospital|bank|payment|cardholder)\b/i.test(prompt);
 return {action,title,stack,sensitive,sha256:sha(prompt),planOnly:action==='BUILD',
   nextAction:action==='BUILD'?'Review and explicitly approve a LOCAL development plan. Generated source is review-only.':'Approve one local Ollama advisory. No code is generated.',
   note:'Intent classification is deterministic. No model, Docker, external service, repository, or production deployment has been invoked.'};
}

/** Static, intentionally conservative source inventory over a source record
 * already verified by the existing encrypted mission store. */
export function inspectMissionSource(mission,source){
 if(!mission||!ID.test(mission.id||'')||mission.status!=='REVIEW_READY')throw fail('No completed source-bound mission is available.',409);
 if(!source||!HASH.test(source.sha256||'')||mission.output?.digest!==source.sha256)throw fail('Source does not match the approved mission digest.',409);
 const files=source.files;
 if(!files||typeof files!=='object'||Array.isArray(files))throw fail('Missing source map.',409);
 const paths=Object.keys(files).sort();
 if(!paths.length||paths.length>140)throw fail('Source file-count limit exceeded.',409);
 let size=0;let executableFiles=0;let testFiles=0;const issues=[];let unreviewedTypes=0;
 for(const file of paths){
  if(!safePath(file)||typeof files[file]!=='string')throw fail('Unsafe source path or non-text source.',409);
  const content=files[file];size+=Buffer.byteLength(content,'utf8');
  if(size>1_200_000)throw fail('Source review size limit exceeded.',409);
  if(executable.test(file))executableFiles++;else unreviewedTypes++;
  if(/(?:^|\/)(?:test|tests|__tests__)\/|\.(?:spec|test)\.(?:[cm]?js|tsx?|py)$|test_[^/]+\.py$/i.test(file))testFiles++;
  // Indicators are conservative warnings, never false claims of secure code.
  const findings=[];
  if(secrets.test(content))findings.push('POTENTIAL_EMBEDDED_SECRET');
  if(/\b(?:eval\s*\(|new\s+Function\s*\(|exec\s*\()/i.test(content))findings.push('DYNAMIC_EXECUTION_REVIEW');
  if(/\b(?:shell\s*:\s*true|subprocess\.(?:Popen|run)\s*\([^)]*shell\s*=\s*True)\b/i.test(content))findings.push('SHELL_EXECUTION_REVIEW');
  if(/(?:Access-Control-Allow-Origin\s*['"],\s*['"]\*|allow_origins\s*=\s*\[\s*['"]\*['"])/i.test(content))findings.push('WILDCARD_CORS_REVIEW');
  for(const code of findings)if(issues.length<24)issues.push({path:file,code,severity:code==='POTENTIAL_EMBEDDED_SECRET'?'HIGH':'REVIEW'});
 }
 const result={kind:'SOURCE_BOUND_STATIC_REVIEW',status:'RELEASE_HOLD',missionId:mission.id,sourceSha256:source.sha256,
  route:mission.route,fileCount:paths.length,sourceBytes:size,executableFiles,testFiles,otherFiles:unreviewedTypes,paths,
  findings:issues,checks:[{name:'Exact encrypted mission/source digest',status:'PASS'},
    {name:'Static file inventory',status:'PASS'},
    {name:'Potential security indicators',status:issues.length?'REVIEW_REQUIRED':'NO_INDICATORS_IN_LIMITED_SCAN'},
    {name:'Dependency and compilation tests',status:'NOT_EXECUTED'},
    {name:'API, database and functional integration tests',status:'NOT_EXECUTED'},
    {name:'Playwright browser and accessibility tests',status:'NOT_EXECUTED'},
    {name:'Production security and release approval',status:'NOT_VERIFIED'}],
  notice:'Source file inventory only. Detection is incomplete and a clean scan is NOT proof of security. No generated source was executed, modified, or certified.'};
 result.reportSha256=sha(JSON.stringify(result));return result;
}
