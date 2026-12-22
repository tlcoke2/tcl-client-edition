/** TCL v0.234.0 — Phase 228: signed fix packs.
 * A fix pack is a normal TCL release ZIP (installer + signed MANIFEST). The Workbench can take one
 * from an upload or download it from an https fix feed, and before anything runs it checks:
 *   ZIP structure → Ed25519 signature against the publisher key pinned in this Workbench →
 *   stable channel → upgrade path from the running version → every file's SHA-256.
 * Verified packs are unpacked to .fixpacks/<release>/ with exact instructions, and can be applied
 * with one click: the Workbench hands over to the pack's own installer (which re-verifies, runs the
 * full regression, backs up and rolls back on failure) and restarts afterwards.
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import {createHash,createPublicKey,verify as verifySig} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex');
const hold=(m,c=409)=>Object.assign(new Error(m),{statusCode:c});
const MAX_ZIP=60*1024*1024,MAX_FILE=40*1024*1024,MAX_ENTRIES=2000;

/** Minimal ZIP reader (stored + deflate), enough for TCL release archives. */
export function readZip(buf){
 if(!Buffer.isBuffer(buf)||buf.length<22)throw hold('This is not a ZIP file.',400);
 if(buf.length>MAX_ZIP)throw hold('Fix pack is larger than 60 MB.',400);
 let eocd=-1;for(let i=buf.length-22;i>=Math.max(0,buf.length-66000);i--)if(buf.readUInt32LE(i)===0x06054b50){eocd=i;break}
 if(eocd<0)throw hold('This is not a ZIP file (no central directory).',400);
 const count=buf.readUInt16LE(eocd+10),cdOff=buf.readUInt32LE(eocd+16);if(count>MAX_ENTRIES)throw hold('ZIP has too many entries.',400);
 const out=new Map();let p=cdOff;let total=0;
 for(let n=0;n<count;n++){
  if(buf.readUInt32LE(p)!==0x02014b50)throw hold('ZIP central directory is damaged.',400);
  const method=buf.readUInt16LE(p+10),csize=buf.readUInt32LE(p+20),usize=buf.readUInt32LE(p+24),nlen=buf.readUInt16LE(p+28),xlen=buf.readUInt16LE(p+30),clen=buf.readUInt16LE(p+32),lho=buf.readUInt32LE(p+42);
  const name=buf.slice(p+46,p+46+nlen).toString('utf8');p+=46+nlen+xlen+clen;
  if(name.endsWith('/'))continue;
  if(name.includes('..')||name.startsWith('/')||/^[A-Za-z]:/.test(name)||name.includes('\\'))throw hold('ZIP contains an unsafe path: '+name.slice(0,80),400);
  if(usize>MAX_FILE)throw hold('A file in the ZIP is too large.',400);total+=usize;if(total>MAX_ZIP*3)throw hold('ZIP expands too much.',400);
  if(buf.readUInt32LE(lho)!==0x04034b50)throw hold('ZIP entry is damaged.',400);
  const start=lho+30+buf.readUInt16LE(lho+26)+buf.readUInt16LE(lho+28);const data=buf.slice(start,start+csize);
  let content;if(method===0)content=Buffer.from(data);else if(method===8)content=zlib.inflateRawSync(data,{maxOutputLength:MAX_FILE});else throw hold('ZIP uses an unsupported compression method.',400);
  if(content.length!==usize)throw hold('ZIP entry size mismatch: '+name.slice(0,80),400);
  out.set(name,content);
 }
 return out;
}

/** Verifies a fix pack ZIP. Returns {release,from,phases,folder,files,manifest}. */
export function verifyFixPack(buf,{pinnedPem,runningVersion}){
 if(!pinnedPem)throw hold('This Workbench has no pinned publisher key (TCL-RELEASE-SIGNING.pub), so fix packs cannot be verified.',409);
 const entries=readZip(buf);
 const mname=[...entries.keys()].find(n=>/^[^/]+\/MANIFEST-v\d+\.\d+\.\d+\.json$/.test(n));if(!mname)throw hold('No signed release manifest in this ZIP — it is not a TCL release or fix pack.',400);
 const folder=mname.split('/')[0];const sig=entries.get(mname+'.sig');if(!sig)throw hold('The release signature is missing. Nothing was applied.',400);
 const mtext=entries.get(mname);
 let ok=false;try{ok=verifySig(null,mtext,createPublicKey(pinnedPem),Buffer.from(sig.toString('utf8').trim(),'base64'))}catch{}
 if(!ok)throw hold('Signature INVALID: this ZIP was changed after signing or was not published with the key pinned in this Workbench. Nothing was applied.',400);
 let m;try{m=JSON.parse(mtext.toString('utf8'))}catch{throw hold('The manifest is not valid JSON.',400)}
 if(m.channel!=='stable')throw hold('Only stable-channel fix packs can be applied.',400);
 if(m.from!==runningVersion)throw hold('This fix pack upgrades v'+m.from+', but this Workbench runs v'+runningVersion+'. '+(cmpVer(m.release,runningVersion)<=0?'It is not newer than what you have.':'Apply the packs in order, or get the pack made for v'+runningVersion+'.'),409);
 const files={};
 for(const [f,h] of Object.entries(m.files||{})){const b=entries.get(folder+'/'+f);if(!b||sha(b)!==h)throw hold('File '+f+' does not match the signed manifest. Nothing was applied.',400);files[f]=b}
 const installer=[...entries.keys()].find(n=>n===folder+'/Install-v'+m.release+'.mjs');if(!installer)throw hold('The pack has no installer for v'+m.release+'.',400);
 return {release:m.release,from:m.from,phases:m.phases||'',folder,manifest:m,files,entries};
}
export function cmpVer(a,b){const x=String(a).split('.').map(Number),y=String(b).split('.').map(Number);for(let i=0;i<3;i++){if((x[i]||0)!==(y[i]||0))return (x[i]||0)-(y[i]||0)}return 0}

export function openFixPacks({base,version,pinnedPem=()=>null,fetchFn=globalThis.fetch,spawnDetached=null,platform=process.platform,audit=()=>{},exit=()=>process.exit(0)}){
 const root=path.join(base,'.fixpacks');
 function stage(buf,{source='upload'}={}){
  const v=verifyFixPack(buf,{pinnedPem:pinnedPem(),runningVersion:version});
  const dir=path.join(root,'v'+v.release);fs.rmSync(dir,{recursive:true,force:true});
  for(const [name,content] of v.entries){if(!name.startsWith(v.folder+'/'))continue;const dest=path.join(dir,...name.slice(v.folder.length+1).split('/'));
   fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,content)}
  const info={release:v.release,from:v.from,phases:v.phases,files:Object.keys(v.manifest.files).length,source,stagedAt:new Date().toISOString(),dir,
   readme:Object.keys(v.manifest.files).find(f=>/^README-v/.test(f))||null};
  fs.writeFileSync(path.join(dir,'TCL-FIXPACK.json'),JSON.stringify(info,null,1));
  audit('repair.fixpack_staged',{release:v.release,from:v.from,source});
  return {...info,instructions:instructionsFor(info)};
 }
 function instructionsFor(info){
  const cmd='cd "'+info.dir+'"\r\n.\\Install-v'+info.release+'-Upgrade.cmd';
  return {oneClick:'Click "Apply now". The Workbench closes, the installer verifies the pack again, runs the full test suite, backs up the files it replaces, installs (or rolls back on any failure) and starts the Workbench again. A log is written to '+path.join(info.dir,'apply-log.txt')+'.',
   manual:['Stop the Workbench (Ctrl+C in its window).','Open PowerShell and run:',cmd,'Start the Workbench again with Start-ControlCentre.ps1.'],command:cmd};
 }
 function list(){if(!fs.existsSync(root))return [];return fs.readdirSync(root).map(d=>{try{const i=JSON.parse(fs.readFileSync(path.join(root,d,'TCL-FIXPACK.json'),'utf8'));return {...i,applicable:i.from===version,instructions:instructionsFor(i)}}catch{return null}}).filter(Boolean).sort((a,b)=>cmpVer(b.release,a.release))}
 /** Fix feed: JSON {"releases":[{"release","from","url","sha256"}]} served over https. */
 async function check(feedUrl){
  if(!feedUrl)return {configured:false,available:[]};
  let feed;try{const r=await fetchFn(feedUrl,{redirect:'error',signal:AbortSignal.timeout(15000)});if(!r.ok)throw new Error('HTTP '+r.status);feed=await r.json()}catch(e){throw hold('Could not read the fix feed: '+String(e.message).slice(0,160),502)}
  const available=(Array.isArray(feed?.releases)?feed.releases:[]).filter(x=>x&&x.from===version&&/^https:\/\//.test(x.url||'')&&/^[a-f0-9]{64}$/.test(x.sha256||'')&&cmpVer(x.release,version)>0).map(x=>({release:String(x.release),from:x.from,url:x.url,sha256:x.sha256,notes:String(x.notes||'').slice(0,400)}));
  return {configured:true,available};
 }
 async function download(item){
  if(!/^https:\/\//.test(item?.url||'')||!/^[a-f0-9]{64}$/.test(item?.sha256||''))throw hold('Invalid fix pack entry.',400);
  let buf;try{const r=await fetchFn(item.url,{redirect:'follow',signal:AbortSignal.timeout(300_000)});if(!r.ok)throw new Error('HTTP '+r.status);
   const len=Number(r.headers?.get?.('content-length')||0);if(len>MAX_ZIP)throw new Error('larger than 60 MB');buf=Buffer.from(await r.arrayBuffer())}catch(e){throw hold('Download failed: '+String(e.message).slice(0,160),502)}
  if(sha(buf)!==item.sha256)throw hold('The downloaded file does not match the published SHA-256. Nothing was applied.',400);
  return stage(buf,{source:new URL(item.url).host});
 }
 function apply(release,{port}){
  const info=list().find(x=>x.release===release);if(!info)throw hold('That fix pack is not staged.',404);
  if(!info.applicable)throw hold('That fix pack is for v'+info.from+'; this Workbench runs v'+version+'.',409);
  if(platform!=='win32'||!spawnDetached)return {status:'MANUAL',instructions:info.instructions};
  const script=path.join(info.dir,'Apply-TCL-Fix.cmd');const logf=path.join(info.dir,'apply-log.txt');
  const nodeExe=process.execPath;
  const lines=['@echo off','title TCL Workbench - applying fix v'+release,'echo Waiting for the Workbench to close ...',
   ':wait','powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort '+Number(port)+' -State Listen -ErrorAction SilentlyContinue) { exit 1 } else { exit 0 }"','if errorlevel 1 ( timeout /t 2 /nobreak >nul & goto wait )',
   'echo Installing v'+release+' (verification and the full test suite run first; this takes a few minutes) ...',
   'cd /d "'+info.dir+'"','"'+nodeExe+'" "Install-v'+release+'.mjs" "'+base+'" > "'+logf+'" 2>&1','set RC=%ERRORLEVEL%','type "'+logf+'"',
   'if not "%RC%"=="0" ( echo. & echo HOLD: the fix was NOT applied. Your Workbench was left as it was. See '+logf+' )',
   'echo Starting the Workbench ...','cd /d "'+base+'"','start "" powershell -NoProfile -ExecutionPolicy Bypass -File "'+path.join(base,'Start-ControlCentre.ps1')+'"','timeout /t 8'];
  fs.writeFileSync(script,lines.join('\r\n')+'\r\n',{encoding:'ascii'});
  audit('repair.fixpack_apply',{release});
  spawnDetached('cmd.exe',['/c',script]); // own console window, independent of the Workbench process
  setTimeout(()=>exit(),1500).unref?.();
  return {status:'APPLYING',detail:'The Workbench is closing so the installer can apply v'+release+'. It starts again automatically in a few minutes; if the installer stops, your current version stays installed.',log:logf};
 }
 return {stage,list,check,download,apply};
}
