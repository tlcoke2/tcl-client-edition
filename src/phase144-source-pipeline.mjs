/** TCL v0.144 Phases139–144: bounded source intake, source-bound engineering
 * planning and independent-gate evidence. No host project writes, external
 * connections, dependency installation, model execution or test execution. */
import {createHash} from 'node:crypto';
import {inflateRawSync} from 'node:zlib';
const sha = x => createHash('sha256').update(x).digest('hex');
const HOLD=(message,statusCode=400)=>Object.assign(new Error(message),{statusCode});
const ALLOWED=/\.(?:txt|md|html|css|js|mjs|cjs|jsx|ts|tsx|json|yaml|yml|toml|py|go|rs|sql|lock)$/i;
const HIDDEN=/(^|\/)(?:\.git|\.private|\.env(?:\..*)?|node_modules|dist|build|coverage|vendor|__pycache__|\.ssh)(?:\/|$)/i;
const SECRET=/(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|password|authorization)\s*[:=]\s*['"]?(?!example\b|sample\b|placeholder\b|test\b|dummy\b)[^\s'",]{12,}|sk-(?:proj-)?[A-Za-z0-9_-]{16,})/i;
const MAX_ARCHIVE=600_000,MAX_FILES=64,MAX_TOTAL=2_000_000,MAX_FILE=180_000;
const safeName=(s)=>typeof s==='string'&&s.length>0&&s.length<=190&&!s.includes('\\')&&!s.includes(':')&&!s.includes('\u0000')&&!s.startsWith('/')&&!s.includes('//')&&!HIDDEN.test(s)&&!s.split('/').some(x=>!x||x==='.'||x==='..'||x.startsWith('.')||x.length>90)&&/^[\w@+./() -]+$/.test(s);
const table=Array.from({length:256},(_,k)=>{let c=k;for(let i=0;i<8;i++)c=(c&1)?(0xedb88320^(c>>>1)):(c>>>1);return c>>>0});
const crc32=b=>{let c=0xffffffff;for(const v of b)c=table[(c^v)&255]^(c>>>8);return (c^0xffffffff)>>>0};
const jsonSafe=x=>{try{return JSON.parse(x)}catch{return null}};
function packageManifest(files){
 const present=Object.keys(files),manifest=[],warnings=[];
 for(const [name,content] of Object.entries(files)){
  const base=name.split('/').pop();
  if(base==='package.json'){
   const p=jsonSafe(content);
   if(!p||typeof p!=='object'||Array.isArray(p)) {warnings.push({path:name,code:'INVALID_PACKAGE_JSON'});continue;}
   const deps={...p.dependencies,...p.devDependencies,...p.optionalDependencies};
   for(const [dep,version] of Object.entries(deps||{}).slice(0,160)){
    const unsafe=!/^[@A-Za-z0-9_.\/-]{1,120}$/.test(dep)||typeof version!=='string';
    if(unsafe){warnings.push({path:name,code:'INVALID_DEPENDENCY_DECLARATION'});continue;}
    const floating=version==='*'||/^\s*(?:latest|next|>|>=|\^|~|file:|git\+|https?:|workspace:)/i.test(version);
    manifest.push({ecosystem:'npm',name:dep,version:version.slice(0,70),floating:!!floating});
   }
   const dir=name.slice(0,-base.length),hasLock=present.some(n=>[dir+'package-lock.json',dir+'npm-shrinkwrap.json',dir+'pnpm-lock.yaml',dir+'yarn.lock'].includes(n));
   if(!hasLock&&Object.keys(deps||{}).length)warnings.push({path:name,code:'NO_INCLUDED_PACKAGE_LOCK'});
   if(p.scripts&&Object.keys(p.scripts).some(s=>/^(?:preinstall|install|postinstall|prepare)$/.test(s)))warnings.push({path:name,code:'INSTALL_HOOK_REVIEW'});
  }
  if(base==='requirements.txt'){
   for(const raw of content.split(/\r?\n/).slice(0,160)){
    const s=raw.trim();if(!s||s.startsWith('#'))continue;
    const m=s.match(/^([A-Za-z0-9_.-]+)\s*(==|~=|>=|<=|>|<)?\s*([^;\s]*)/);
    if(!m||s.startsWith('-')||/[\/\\]/.test(m[1])){warnings.push({path:name,code:'PIP_EXTERNAL_OR_UNPARSEABLE_DIRECTIVE'});continue;}
    manifest.push({ecosystem:'pip',name:m[1],version:(m[2]||'')+(m[3]||''),floating:m[2]!=='=='});
   }
  }
  if(base==='go.mod'){
   for(const m of content.matchAll(/^\s*([A-Za-z0-9_.\/-]+)\s+(v\d+\.\d+\.\d+[^\s]*)\s*(?:\/\/.*)?$/gm))
     if(manifest.length<280)manifest.push({ecosystem:'go',name:m[1].slice(0,120),version:m[2].slice(0,70),floating:false});
   if(!present.includes(name.slice(0,-6)+'go.sum'))warnings.push({path:name,code:'NO_INCLUDED_GO_SUM'});
  }
  if(base==='Cargo.toml'){
   const body=(content.match(/^\[dependencies\]([\s\S]*?)(?=^\[|\Z)/m)||[])[1]||'';
   for(const line of body.split('\n').slice(0,120)){
    const m=line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*['"]([^'"]+)['"]/);if(m)manifest.push({ecosystem:'cargo',name:m[1],version:m[2].slice(0,70),floating:m[2]==='*'});
   }
   if(!present.includes(name.slice(0,-10)+'Cargo.lock'))warnings.push({path:name,code:'NO_INCLUDED_CARGO_LOCK'});
  }
 }
 const counts={};for(const p of manifest)counts[p.ecosystem]=(counts[p.ecosystem]||0)+1;
 return {scope:'DECLARED_DEPENDENCIES_ONLY',status:'NOT_A_VULNERABILITY_AUDIT',counts,declarations:manifest.slice(0,280),warnings:warnings.slice(0,40),checks:[{gate:'Installed dependency integrity',status:'NOT_EXECUTED'},{gate:'Advisory and CVE lookup',status:'NOT_EXECUTED'},{gate:'SBOM provenance',status:'NOT_VERIFIED'}]};
}
/** Inspect a ZIP entirely in memory using central-directory metadata, bounded
 * inflation, local header consistency and CRC verification. Reject on ANY
 * unsupported entry; do not silently omit executable/secret content. */
export function inspectArchive(input){
 if(input?.consent!==true||input?.confirmation!=='INSPECT LOCAL SOURCE ARCHIVE')throw HOLD('Explicit owner approval to inspect this local archive is required.',403);
 if(typeof input.name!=='string'||!/^[-\w .()]{1,110}\.zip$/i.test(input.name))throw HOLD('Choose a safely named ZIP source archive.');
 const b64=input.archiveBase64;
 if(typeof b64!=='string'||b64.length>Math.ceil(MAX_ARCHIVE/3)*4+8||! /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(b64))throw HOLD('Invalid or oversized archive payload.');
 const b=Buffer.from(b64,'base64');if(b.length<22||b.length>MAX_ARCHIVE||b.readUInt32LE(0)!==0x04034b50)throw HOLD('Invalid ZIP header or archive exceeds the 600 KB review limit.');
 let eocd=-1;for(let pos=b.length-22;pos>=Math.max(0,b.length-65557);pos--)if(b.readUInt32LE(pos)===0x06054b50&&pos+22+b.readUInt16LE(pos+20)===b.length){eocd=pos;break}
 if(eocd<0)throw HOLD('Missing or malformed ZIP end directory.');
 if(b.readUInt16LE(eocd+4)!==0||b.readUInt16LE(eocd+6)!==0)throw HOLD('Multipart ZIP not supported.');
 const count=b.readUInt16LE(eocd+10),size=b.readUInt32LE(eocd+12),start=b.readUInt32LE(eocd+16);
 if(count<1||count>MAX_FILES||count!==b.readUInt16LE(eocd+8)||start+size!==eocd||size>MAX_ARCHIVE)throw HOLD('ZIP entry-count or central-directory bounds HOLD.');
 const files=Object.create(null),seen=new Set(),usedIntervals=[];let pos=start,total=0;
 for(let i=0;i<count;i++){
  if(pos+46>eocd||b.readUInt32LE(pos)!==0x02014b50)throw HOLD('Invalid ZIP central directory.');
  const flags=b.readUInt16LE(pos+8),method=b.readUInt16LE(pos+10),crc=b.readUInt32LE(pos+16),compressed=b.readUInt32LE(pos+20),uncompressed=b.readUInt32LE(pos+24);
  const nameLen=b.readUInt16LE(pos+28),extraLen=b.readUInt16LE(pos+30),commentLen=b.readUInt16LE(pos+32),external=b.readUInt32LE(pos+38),offset=b.readUInt32LE(pos+42);
  const end=pos+46+nameLen+extraLen+commentLen;
  if(end>eocd||nameLen===0||uncompressed===0xffffffff||compressed===0xffffffff||offset===0xffffffff)throw HOLD('Invalid ZIP64 or entry directory.');
  const name=b.subarray(pos+46,pos+46+nameLen).toString('utf8');pos=end;
  if(name.endsWith('/')){if(!safeName(name.slice(0,-1)))throw HOLD('Unsafe ZIP directory entry.');continue}
  if(!safeName(name)||!ALLOWED.test(name)||SECRET.test(name)||/(?:^|\/)(?:credentials|secrets?|tokens?|id_rsa|\.npmrc)/i.test(name))throw HOLD('Archive contains unsupported or protected filename.');
  const low=name.toLowerCase();if(seen.has(low))throw HOLD('Duplicate case-insensitive archive path.');seen.add(low);
  const unixMode=(external>>>16)&0xffff;
  if((unixMode&0xf000)===0xa000||(unixMode&0xf000)===0x6000)throw HOLD('ZIP symlinks or special files are refused.');
  if((flags&1)!==0||(flags&0x40)!==0||![0,8].includes(method)||uncompressed>MAX_FILE||compressed>MAX_ARCHIVE)throw HOLD('Encrypted, unsupported or oversized archive entry.');
  total+=uncompressed;if(total>MAX_TOTAL)throw HOLD('Archive exceeds uncompressed inspection budget.');
  if(offset+30>start||b.readUInt32LE(offset)!==0x04034b50)throw HOLD('Invalid ZIP local entry.');
  if(b.readUInt16LE(offset+8)!==method||b.readUInt16LE(offset+6)!==flags)throw HOLD('ZIP directory and local entry disagree.');
  if((flags&8)===0&&(b.readUInt32LE(offset+14)!==crc||b.readUInt32LE(offset+18)!==compressed||b.readUInt32LE(offset+22)!==uncompressed))throw HOLD('ZIP entry CRC or local size disagrees with central directory.');
  const lName=b.readUInt16LE(offset+26),lExtra=b.readUInt16LE(offset+28),payload=offset+30+lName+lExtra;
  if(payload+compressed>start||b.subarray(offset+30,offset+30+lName).toString('utf8')!==name)throw HOLD('ZIP local filename or boundaries HOLD.');
  if(usedIntervals.some(([a,z])=>offset<z&&payload+compressed>a))throw HOLD('Overlapping ZIP entries rejected.');usedIntervals.push([offset,payload+compressed]);
  let raw;try{raw=method===0?b.subarray(payload,payload+compressed):inflateRawSync(b.subarray(payload,payload+compressed),{maxOutputLength:MAX_FILE+1});}catch{throw HOLD('ZIP inflation failed or exceeded safe size.');}
  if(raw.length!==uncompressed||crc32(raw)!==crc)throw HOLD('ZIP entry size or CRC mismatch.');
  const txt=raw.toString('utf8');if(Buffer.from(txt,'utf8').length!==raw.length||/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(txt)||SECRET.test(txt))throw HOLD('Binary content, controls or possible credentials detected.');
  files[name]=txt;
 }
 if(pos!==eocd||!Object.keys(files).length)throw HOLD('ZIP central directory mismatch or no supported source files.');
 const paths=Object.keys(files).sort(),dependencies=packageManifest(files);
 const summarized=paths.map(p=>({path:p,bytes:Buffer.byteLength(files[p]),sha256:sha(files[p])}));
 const review={kind:'BOUNDED_ZIP_SOURCE_INSPECTION',status:'REVIEW_ONLY',archiveName:input.name,archiveSha256:sha(b),files:summarized,dependencyInventory:dependencies,notice:'No archive entry was written or executed. Archive inspection is not antivirus scanning, dependency installation, a security test or repository import.'};
 review.reportSha256=sha(JSON.stringify(review));
 // Deliberately no raw source: excerpts can only be included by explicit owner action.
 const excerpts=paths.filter(p=>/\.(?:py|js|ts|tsx|jsx|go|rs|html|json|md)$/i.test(p)).slice(0,5).map(p=>({path:p,excerpt:files[p].slice(0,280)}));
 return {report:review,excerpts};
}
/** Phase 140: source-bound deterministic multi-file change map. Suggestions,
 * never code modifications or model instructions to execute uploaded text. */
export function changePlan({request,paths,sourceSha256}){
 if(typeof request!=='string'||request.trim().length<12||request.length>2800||SECRET.test(request))throw HOLD('Provide a safe, clear change request.');
 if(!Array.isArray(paths)||!paths.length||paths.length>MAX_FILES||!paths.every(safeName)||!/^[0-9a-f]{64}$/.test(sourceSha256))throw HOLD('Bound source inventory required.');
 const words=new Set(request.toLowerCase().match(/[a-z]{4,}/g)||[]);
 const ranked=paths.map(path=>{const terms=path.toLowerCase().match(/[a-z]{4,}/g)||[];let score=terms.reduce((n,t)=>n+(words.has(t)?4:0),0);if(/test|spec/.test(path))score+=1;return {path,score};}).sort((a,b)=>b.score-a.score||a.path.localeCompare(b.path));
 const targets=ranked.slice(0,Math.min(8,paths.length)).map(x=>({path:x.path,action:'REVIEW_FOR_CHANGE',reason:x.score?'Filename relevant to request':'Source inventory candidate — review relevance before editing'}));
 const plan={kind:'DETERMINISTIC_SOURCE_CHANGE_PLAN',status:'AWAITING_OWNER_APPROVAL',sourceSha256,requestSha256:sha(request.trim()),targets,
  stages:[{stage:'Understand requirements and source',status:'PLANNED'},{stage:'Propose coordinated changes',status:'PLANNED'},{stage:'Independent dependency and build checks',status:'NOT_EXECUTED'},{stage:'Isolated functional / browser tests',status:'NOT_EXECUTED'},{stage:'Review bounded repair if verified failure',status:'NOT_STARTED'},{stage:'Production release',status:'HOLD'}],
  notice:'Filename heuristic only; not a semantic understanding of the repository. No code generation or edits were made.'};
 plan.planSha256=sha(JSON.stringify(plan));return plan;
}
export function sourcePacket({kind,id,files,sourceDigest,checks=[],recordDigest}){
 if(!['ai','starter'].includes(kind)||!(/^[a-f0-9]{24}$/).test(id)||!(/^[a-f0-9]{64}$/).test(sourceDigest)||sourceDigest!==recordDigest)throw HOLD('Source record does not match the encrypted candidate digest.',409);
 if(!files||typeof files!=='object'||Array.isArray(files)||Object.keys(files).length>140)throw HOLD('Unsupported candidate source map.',409);
 const paths=Object.keys(files).sort();let size=0;
 for(const p of paths){if(!safeName(p)||typeof files[p]!=='string')throw HOLD('Untrusted source path or bytes.',409);size+=Buffer.byteLength(files[p]);if(size>1_250_000)throw HOLD('Candidate exceeds source review limit.',409)}
 const dependencies=packageManifest(files);
 const inventory=paths.map(p=>({path:p,bytes:Buffer.byteLength(files[p]),sha256:sha(files[p])}));
 const countSyntax=checks.filter(x=>x.status==='PASS').length;
 const packet={schema:'TCL_ENGINEERING_EVIDENCE_V1',kind:'REVIEW_ONLY_EVIDENCE_PACKET',status:'RELEASE_HOLD',candidate:{kind,id,sourceSha256:sourceDigest,files:inventory},
  dependencies,sourceSyntaxEvidence:{scope:'FROM_EXISTING_CANDIDATE_RECORD_ONLY',passedChecks:countSyntax,reportedChecks:checks.slice(0,100)},
  verification:[{gate:'Source store digest binding',status:'PASS'},{gate:'Deterministic source and dependency inventory',status:'PASS'},
   {gate:'Exact compiler and installed dependency verification',status:'NOT_EXECUTED'},
   {gate:'Isolated runtime / API / DB functionality',status:'NOT_EXECUTED'},
   {gate:'Security scans and dependency advisories',status:'NOT_EXECUTED'},
   {gate:'Browser / accessibility / usability',status:'NOT_EXECUTED'},
   {gate:'Deployment and compliance approvals',status:'RELEASE_HOLD'}],
  suggestedNextSteps:kind==='starter'?['Use the existing owner-approved offline Docker verification panel with an installed, pinned image.','Review failure evidence before any local repair.']:['Use an independent, restricted verification plan for custom AI source; do not execute it on the host.','Review dependency declarations and release gates.'],
  notice:'An integrity-verified evidence index, not a digitally signed attestation or a production certification. No source, secrets or executable code included in the packet.'};
 packet.packetSha256=sha(JSON.stringify(packet));return packet;
}
export function boundRepairTriage(packet,job){
 if(packet?.status!=='RELEASE_HOLD'||packet?.candidate?.kind!=='starter')throw HOLD('This repair triage supports only verified isolated starter jobs.',409);
 if(!job||job.status!=='HOLD'||job.candidateId!==packet.candidate.id||job.sourceSha256!==packet.candidate.sourceSha256||!job.finishedAt)throw HOLD('A completed, source-matched failed Docker job is required.',409);
 const outcome={kind:'BOUNDED_REPAIR_TRIAGE',status:'REVIEW_REQUIRED',candidateId:job.candidateId,sourceSha256:job.sourceSha256,jobId:job.id,
  failureCode:String(job.reasonCode||'').slice(0,70),nextAction:String(job.nextAction||'').slice(0,450),
  constraints:['Original source is immutable.','No test deletion or weakening.','Propose only bounded changes tied to this failed job.','Separately approve a new immutable revision and offline retest.','No automatic production promotion.'],
  recommendedWorkflow:'Existing locally approved repair and protected revision flows; no unapproved model invocation or source modification.'};
 outcome.triageSha256=sha(JSON.stringify(outcome));return outcome;
}
