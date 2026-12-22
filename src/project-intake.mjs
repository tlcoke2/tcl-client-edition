/** Read-only source browser and copy-only source intake.
 * Browser selection never grants write access to an existing repository.
 * Source is copied into a fresh isolated project snapshot under an allowed root.
 */
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes, createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';
import { canonicalDir, isWithin } from './core.mjs';
import { safeRelativePath } from './agent.mjs';

export const INTAKE_MAX_FILES = 35;
export const INTAKE_MAX_TOTAL_BYTES = 1_200_000;
export const INTAKE_MAX_FILE_BYTES = 110_000;
const ACCEPTABLE = new Set(['.mjs','.cjs','.js','.jsx','.ts','.tsx','.html','.css','.json','.md','.txt','.svg']);
const SENSITIVE = /(?:^|\/)(?:\.git|\.private|\.env[^/]*|node_modules|dist|build|coverage|config|keys|secrets|credentials|certs|certificates|backups|uploads|data|patient-data|clinical-data|\.vscode)(?:\/|$)/i;
const BLOCKED_FILES = /(?:^|\/)(?:package(?:-lock)?\.json|.*(?:secret|credential|password|token|private|certificate|patient-data|license-key).*)$/i;
function fail(s){const e=new Error(s);e.statusCode=400;throw e;}
function safePath(rel){
  if(typeof rel!=='string'||rel.length>180||!rel||rel.includes('\\')||rel.includes('\0')||rel.startsWith('/')||/^[a-z]:/i.test(rel))fail('Invalid or absolute source filename.');
  const segments=rel.split('/');
  if(segments.length>12||segments.some(s=>!s||s==='.'||s==='..'||s.startsWith('.')||/[<>:"|?*\u0000-\u001f]/.test(s)||/[. ]$/.test(s)||/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(s)))fail('Unsafe source path rejected.');
  if(SENSITIVE.test(rel)||BLOCKED_FILES.test(rel)||!ACCEPTABLE.has(path.posix.extname(rel).toLowerCase()))fail('Protected or unsupported source file: '+rel.slice(0,100));
  return segments.join('/');
}
function containsSensitiveContent(s){
  return /-----BEGIN [^-]*(?:PRIVATE KEY|OPENSSH PRIVATE KEY)-----|\b(?:sk-proj-|gh[pousr]_|xox[baprs]-)[A-Za-z0-9_\-]{12,}|\b(?:DATABASE_URL|PRIVATE_KEY|STRIPE_SECRET_KEY|AWS_SECRET_ACCESS_KEY)\s*[=:]/i.test(s);
}
export function validateIntake(files){
  if(!Array.isArray(files)||!files.length||files.length>INTAKE_MAX_FILES)fail(`Select 1 to ${INTAKE_MAX_FILES} allowed source files.`);
  let total=0;const names=new Set();const accepted=[];
  for(const row of files){
    if(!row||typeof row!=='object'||typeof row.contentBase64!=='string')fail('Invalid file upload format.');
    const rel=safePath(row.path);
    if(names.has(rel.toLowerCase()))fail('Duplicate file: '+rel);names.add(rel.toLowerCase());
    if(row.contentBase64.length>Math.ceil(INTAKE_MAX_FILE_BYTES*4/3)+12||! /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(row.contentBase64))fail('Invalid or too-large base64 source file: '+rel);
    const bytes=Buffer.from(row.contentBase64,'base64');
    if(bytes.length>INTAKE_MAX_FILE_BYTES)fail('File exceeds 110 KB: '+rel);
    total+=bytes.length;if(total>INTAKE_MAX_TOTAL_BYTES)fail('Upload exceeds the 1.2 MB source-only limit.');
    let content;try{content=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{fail('Binary or invalid UTF-8 file rejected: '+rel)}
    if(content.includes('\0'))fail('Binary content rejected: '+rel);
    if(containsSensitiveContent(content))fail('Possible credential material found. Remove secrets before importing '+rel);
    accepted.push({path:rel,content,sha256:createHash('sha256').update(bytes).digest('hex'),bytes:bytes.length});
  }
  return {files:accepted,totalBytes:total};
}
export function createSourceSnapshot(root, payload){
  const allowed=canonicalDir(root);
  const validated=validateIntake(payload?.files);
  const dest=path.join(allowed,`tcl-import-${randomBytes(6).toString('hex')}`);
  if(!isWithin(dest,allowed))fail('Snapshot destination rejected.');
  fs.mkdirSync(dest,{mode:0o700});
  try{
    const name=path.basename(dest);
    fs.writeFileSync(path.join(dest,'package.json'),JSON.stringify({name,private:true,version:'0.0.0',type:'module',description:'Isolated source snapshot for review; no untrusted npm scripts'},null,2)+'\n',{mode:0o600,flag:'wx'});
    for(const file of validated.files){
      const target=path.resolve(dest,file.path);
      if(!isWithin(target,dest)||target===dest)fail('Invalid snapshot target.');
      fs.mkdirSync(path.dirname(target),{recursive:true,mode:0o700});
      fs.writeFileSync(target,file.content,{flag:'wx',mode:0o600});
    }
    const manifest={kind:'TCL_SOURCE_SNAPSHOT',createdAt:new Date().toISOString(),sourceLabel:typeof payload?.label==='string'?payload.label.slice(0,80):'Browser upload',notice:'Only selected source copies. Original directory unchanged. No dependency installation, repository operations, tests, execution or deployment performed.',files:validated.files.map(({path,sha256,bytes})=>({path,sha256,bytes}))};
    fs.writeFileSync(path.join(dest,'.tcl-import-manifest.json'),JSON.stringify(manifest,null,2),{mode:0o600,flag:'wx'});
    return {path:dest,files:validated.files.length,totalBytes:validated.totalBytes,manifest:manifest.files};
  }catch(e){fs.rmSync(dest,{recursive:true,force:true});throw e;}
}
export function listSafeContextFiles(repo){
  const root=canonicalDir(repo),skip=new Set(['.git','.private','node_modules','dist','build','coverage','.vscode','.next','data','uploads','keys','secrets','config','backups','certificates']);
  const list=[];let inspected=0;
  const visit=(folder,depth)=>{
    if(depth>8||inspected>600||list.length>=180)return;
    let children=[];try{children=fs.readdirSync(folder,{withFileTypes:true});}catch{return;}
    for(const item of children){if(inspected++>600||list.length>=180)break;
      if(item.isSymbolicLink()||item.name.startsWith('.'))continue;
      const abs=path.join(folder,item.name),relative=path.relative(root,abs).split(path.sep).join('/');
      if(item.isDirectory()){if(!skip.has(item.name.toLowerCase()))visit(abs,depth+1);continue;}
      if(!item.isFile())continue;
      try{
        if(!ACCEPTABLE.has(path.extname(item.name).toLowerCase()))continue;
        const safe=safeRelativePath(root,relative);
        const stat=fs.statSync(safe.absolute);if(stat.size>45_000)continue;
        list.push({path:safe.relative,bytes:stat.size});
      }catch{}
    }
  };
  visit(root,0);
  return {files:list.sort((a,b)=>a.path.localeCompare(b.path)),truncated:inspected>600||list.length>=180};
}
