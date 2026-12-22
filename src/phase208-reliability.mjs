/** TCL v0.210.0 — Phase 208: reliability primitives.
 * - writeFileAtomic: temp file + fsync + rename + directory fsync, so a crash or
 *   power loss leaves either the old or the new file, never a torn one.
 * - Structured error reporting: every unexpected server error gets an error ID,
 *   a redacted record in .private/errors.jsonl (size-capped, rotated) and the ID is
 *   returned to the browser so a report can be matched to evidence.
 * - Program integrity: compares installed program files with the signed program
 *   manifest shipped with the release.
 * - Version truth: the running version comes from the installed package.json.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex');

export function writeFileAtomic(file,data,{mode=0o600}={}){
 const dir=path.dirname(file);fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const tmp=path.join(dir,'.'+path.basename(file)+'.'+randomBytes(4).toString('hex')+'.tmp');
 const fd=fs.openSync(tmp,'wx',mode);
 try{fs.writeSync(fd,Buffer.isBuffer(data)?data:Buffer.from(String(data),'utf8'));fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
 try{fs.renameSync(tmp,file)}catch(e){fs.rmSync(tmp,{force:true});throw e}
 try{const d=fs.openSync(dir,'r');try{fs.fsyncSync(d)}finally{fs.closeSync(d)}}catch{/* directory fsync is not supported on Windows; rename is still atomic */}
}

const SECRETISH=[/\bgithub_pat_[A-Za-z0-9_]{20,}/g,/\bgh[pousr]_[A-Za-z0-9]{20,}/g,/\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}/g,/\bBearer\s+[A-Za-z0-9._~+/-]{16,}/gi,
 /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi];
const KV=/(password|passwd|secret|token|cookie|authorization)(["'\s:=]+)[^\s"',;]{4,}/gi;
export function redactText(s){let t=String(s??'');for(const re of SECRETISH)t=t.replace(re,'[redacted]');t=t.replace(KV,'$1$2[redacted]');
 t=t.replace(/(\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{1,64}:)[^\s@/]{1,200}@/gi,'$1[redacted]@'); // v0.258: credentials inside URLs (postgres://app:PASSWORD@db)
 return t.replace(/[A-Z]:\\Users\\[^\\\s]+/gi,'C:\\Users\\[user]').replace(/\/home\/[^/\s]+/g,'/home/[user]')}

export function openErrorLog(privateDir,{maxBytes=2_000_000,now=()=>Date.now()}={}){
 const file=path.join(privateDir,'errors.jsonl');
 function record(err,{method='',route='',actor=null}={}){
  const id='ERR-'+new Date(now()).toISOString().slice(0,10).replace(/-/g,'')+'-'+randomBytes(4).toString('hex').toUpperCase();
  const entry={id,at:new Date(now()).toISOString(),method:String(method).slice(0,8),route:redactText(String(route).replace(/[a-f0-9]{24}/g,'{id}').replace(/[a-f0-9]{16}/g,'{run}')).slice(0,160),
   actor:actor?String(actor).slice(0,40):null,message:redactText(err?.message||err).slice(0,500),stack:redactText(String(err?.stack||'').split('\n').slice(1,6).map(l=>l.trim()).join(' | ')).slice(0,800)};
  try{if(fs.existsSync(file)&&fs.statSync(file).size>maxBytes){fs.renameSync(file,file+'.1')}fs.appendFileSync(file,JSON.stringify(entry)+'\n',{mode:0o600})}catch{}
  return id;
 }
 function recent(limit=50){const out=[];for(const f of [file+'.1',file])if(fs.existsSync(f))for(const l of fs.readFileSync(f,'utf8').split('\n'))if(l){try{out.push(JSON.parse(l))}catch{}}return out.slice(-limit).reverse()}
 return {record,recent};
}

/** Files that make up the installed program (never .private, config, backups, projects or node_modules). */
export const PROGRAM_EXCLUDE=/^(?:\.private|config|\.backups|node_modules|\.git|projects|workspace|generated|tmp)(?:\/|$)/;
export function programFiles(root){
 const out=[];
 (function walk(d,rel){for(const e of fs.readdirSync(d,{withFileTypes:true})){const r=rel?rel+'/'+e.name:e.name;if(PROGRAM_EXCLUDE.test(r)||e.name.startsWith('.private'))continue;
  if(e.isDirectory()){if(['src','public','test','scripts','docs'].includes(r.split('/')[0]))walk(path.join(d,e.name),r)}
  else if(e.isFile()&&(rel||/\.(mjs|js|json|cmd|ps1|md|html|css)$/.test(e.name)))out.push(r)}})(root,'');
 return out.sort();
}
export function buildProgramManifest(root,{version}){
 const files=Object.fromEntries(programFiles(root).filter(f=>!/^TCL-PROGRAM-MANIFEST\.json$/.test(f)&&!/^README-|^MANIFEST-|^Install-v/.test(f)).map(f=>[f,sha(fs.readFileSync(path.join(root,f)))]));
 return {format:'TCL-PROGRAM-MANIFEST-1',version,files};
}
export function checkProgramIntegrity(root){
 const mf=path.join(root,'TCL-PROGRAM-MANIFEST.json');
 if(!fs.existsSync(mf))return {status:'NO_MANIFEST',checked:0,modified:[],missing:[]};
 let m;try{m=JSON.parse(fs.readFileSync(mf,'utf8'))}catch{return {status:'MANIFEST_INVALID',checked:0,modified:[],missing:[]}}
 const modified=[],missing=[];let checked=0;
 for(const [f,h] of Object.entries(m.files||{})){if(PROGRAM_EXCLUDE.test(f)||f.includes('..'))continue;const p=path.join(root,f);checked++;
  if(!fs.existsSync(p))missing.push(f);else if(sha(fs.readFileSync(p))!==h)modified.push(f)}
 return {status:modified.length||missing.length?'CHANGED':'VERIFIED',version:m.version,checked,modified:modified.slice(0,50),missing:missing.slice(0,50)};
}
