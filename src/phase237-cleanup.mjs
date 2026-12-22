/** TCL v0.246.0 — Phases 240–241: Cleanup Center.
 * Finds leftovers that the TCL platform itself created and no longer needs, and never anything else:
 *  - superseded TCL release packages (ZIP, .sha256.txt, extracted folder with a signed MANIFEST) and
 *    their README-vX notes in Downloads / Desktop / Documents (the package of the INSTALLED version is kept);
 *  - Workbench program backups older than the newest two (.backups/before-v*);
 *  - fix packs that are already installed (.fixpacks/v*);
 *  - "*.tcl-replaced-*" copies older than 7 days left by program self-repair;
 *  - old README-vX files in the Workbench folder that are not part of the installed program;
 *  - temporary folders from TCL installers and test runs older than a day;
 *  - Docker build cache and dangling images (reported; removed only on request).
 * Files are MOVED to the Workbench trash (.trash/<batch>) and can be restored; only "Empty trash"
 * deletes permanently. Every path is re-identified at action time and must stay inside its root.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {dockerInventory,classifyDocker,aiInventory,pcInventory,dockerDisk,driveSpace,compactScript,compactLauncher,SAFE_CATEGORIES,CATEGORY_TEXT} from './phase283-space.mjs';
const hold=(m,c=409)=>Object.assign(new Error(m),{statusCode:c});
const DAY=86400_000;
const cmpVer=(a,b)=>{const x=String(a).split('.').map(Number),y=String(b).split('.').map(Number);for(let i=0;i<3;i++){if((x[i]||0)!==(y[i]||0))return (x[i]||0)-(y[i]||0)}return 0};
const PKG=/^TCL-Engineering-Platform-v(\d+\.\d+\.\d+)-[A-Za-z0-9.-]+?(?: \(\d+\))?(\.zip(?:\.sha256\.txt)?)?$/;
const NOTES=/^README-v(\d+\.\d+\.\d+)(?: \(\d+\))?\.md$/;
const TMP=[/^tcl-v\d{3,5}-stage-[A-Za-z0-9]{6,}$/,/^tcl(?:\d{2,4}|162-pipe|-keys|-r10-http|\d{3}-http|-[a-z0-9]+-http|-lz|-rr)-[A-Za-z0-9]{4,}$/i,/^ui\d{3}-[A-Za-z0-9]{6}$/];
function sizeOf(p,limit=200_000){let total=0,n=0;const walk=q=>{let st;try{st=fs.lstatSync(q)}catch{return}if(st.isSymbolicLink())return;if(st.isFile()){total+=st.size;return}
 if(st.isDirectory()){for(const e of fs.readdirSync(q)){if(++n>limit)return;walk(path.join(q,e))}}};walk(p);return total}
const lsafe=p=>{try{const st=fs.lstatSync(p);return st.isSymbolicLink()?null:st}catch{return null}};
const within=(root,p)=>{const r=path.resolve(root)+path.sep;return path.resolve(p).startsWith(r)};

export function openCleanup({base,version,home=os.homedir(),tmp=os.tmpdir(),exec=null,now=()=>Date.now(),audit=()=>{},keepBackups=2,platform=process.platform,
  privateDir=null,fetchFn=globalThis.fetch,keepInfo=async()=>({loaded:false}),aiInUse=async()=>[],busy=()=>false,env=process.env,onKeepAlive=()=>{}}){
 const trashRoot=path.join(base,'.trash');
 const userDirs=['Downloads','Desktop','Documents'].map(d=>path.join(home,d)).filter(d=>lsafe(d)?.isDirectory());
 let manifestFiles=null;try{manifestFiles=new Set(Object.keys(JSON.parse(fs.readFileSync(path.join(base,'TCL-PROGRAM-MANIFEST.json'),'utf8')).files||{}))}catch{}
 const idOf=p=>createHash('sha256').update(path.resolve(p)).digest('hex').slice(0,16);

 function scanFiles(){
  const items=[],kept=[];const add=(category,p,reason,root,extra={})=>{const st=lsafe(p);if(!st)return;items.push({id:idOf(p),category,path:p,root,reason,bytes:st.isDirectory()?sizeOf(p):st.size,ageDays:Math.floor((now()-st.mtimeMs)/DAY),kind:st.isDirectory()?'folder':'file',...extra})};
  for(const d of userDirs){let names=[];try{names=fs.readdirSync(d)}catch{}
   for(const n of names){const p=path.join(d,n);const st=lsafe(p);if(!st)continue;
    let m=n.match(PKG);
    if(m){const v=m[1];
     if(st.isDirectory()&&!fs.existsSync(path.join(p,'MANIFEST-v'+v+'.json')))continue;        // only genuine extracted packages
     if(!st.isDirectory()&&!m[2])continue;
     if(cmpVer(v,version)<0)add('old-packages',p,'TCL v'+v+' package — superseded by the installed v'+version,d,{version:v});
     else kept.push({path:p,reason:cmpVer(v,version)===0?'package of the installed version (kept for re-installation)':'newer than the installed version (not installed yet)'});
     continue}
    m=n.match(NOTES);
    if(m&&st.isFile()){let head='';try{head=fs.readFileSync(p,'utf8').slice(0,200)}catch{}
     if(/TCL Engineering Platform/i.test(head)){if(cmpVer(m[1],version)<0)add('old-notes',p,'release notes for superseded v'+m[1],d,{version:m[1]});else kept.push({path:p,reason:'release notes for the installed version'})}}
   }}
  // Workbench program backups: keep the newest N
  const bdir=path.join(base,'.backups');
  if(lsafe(bdir)?.isDirectory()){const b=fs.readdirSync(bdir).filter(n=>/^before-v\d+-/.test(n)&&lsafe(path.join(bdir,n))?.isDirectory()).sort();
   const old=b.slice(0,Math.max(0,b.length-keepBackups));for(const n of old)add('program-backups',path.join(bdir,n),'older program backup (the newest '+keepBackups+' are kept for self-repair)',bdir);
   for(const n of b.slice(-keepBackups))kept.push({path:path.join(bdir,n),reason:'recent program backup used by self-repair'})}
  // installed fix packs
  const fdir=path.join(base,'.fixpacks');
  if(lsafe(fdir)?.isDirectory())for(const n of fs.readdirSync(fdir)){const m=n.match(/^v(\d+\.\d+\.\d+)$/);if(m&&cmpVer(m[1],version)<=0)add('fixpacks',path.join(fdir,n),'fix pack v'+m[1]+' is already installed',fdir)}
  // *.tcl-replaced-* copies older than 7 days
  for(const sub of ['src','public','test','scripts','docs','']){const d=path.join(base,sub);if(!lsafe(d)?.isDirectory())continue;
   for(const n of fs.readdirSync(d)){if(!/\.tcl-replaced-/.test(n))continue;const p=path.join(d,n);const st=lsafe(p);if(st?.isFile()&&now()-st.mtimeMs>7*DAY)add('replaced-copies',p,'copy kept by program self-repair more than 7 days ago',base)}}
  // old README-vX in the Workbench folder (not part of the installed program)
  for(const n of fs.readdirSync(base)){const m=n.match(NOTES);if(!m||cmpVer(m[1],version)>=0)continue;if(manifestFiles?.has(n))continue;add('old-notes',path.join(base,n),'release notes for superseded v'+m[1]+' in the Workbench folder',base,{version:m[1]})}
  // temporary folders from TCL installers / test runs
  if(lsafe(tmp)?.isDirectory()){let names=[];try{names=fs.readdirSync(tmp)}catch{}
   for(const n of names){if(!TMP.some(re=>re.test(n)))continue;const p=path.join(tmp,n);const st=lsafe(p);if(st?.isDirectory()&&now()-st.mtimeMs>DAY)add('temp',p,'temporary TCL installer/test folder older than a day',tmp)}}
  return {items,kept};
 }
 // v0.294: Docker, local AI models and files on this PC, each with its real size.
 const TCL_SAFE=new Set(['old-packages','old-notes','program-backups','fixpacks','replaced-copies','temp',...SAFE_CATEGORIES]);
 async function collect(){
  const f=scanFiles();const out={items:[...f.items],kept:[...f.kept],notes:[]};
  if(exec){const inv=await dockerInventory(exec);const keep=await keepInfo().catch(()=>({loaded:false}));const d=classifyDocker(inv,keep);out.items.push(...d.items);out.kept.push(...d.kept);out.docker={available:inv.available,reason:inv.reason||null,projectsChecked:!!keep?.loaded}}
  const ai=await aiInventory(fetchFn,await aiInUse().catch(()=>[]));out.items.push(...ai.items);out.kept.push(...ai.kept);out.ai={available:ai.available,loaded:ai.loaded};
  const pc=pcInventory({home,tmp,env,platform,now:now(),privateDir,tclTemp:TMP});out.items.push(...pc.items);out.kept.push(...pc.kept);
  for(const i of out.items){i.selected=TCL_SAFE.has(i.category)&&!i.danger;const t=CATEGORY_TEXT[i.category];if(t){i.how=t.how;if(t.permanent)i.permanent=true}if(i.kind==='docker'||i.kind==='ollama')i.permanent=true}
  return out;
 }
 async function scan(){const c=await collect();const items=c.items;
  const totals={};for(const i of items){totals[i.category]=(totals[i.category]||0)+i.bytes}
  const disk=dockerDisk({env,home,platform});
  return {at:new Date(now()).toISOString(),version,items:items.map(({root,match,...x})=>x),kept:c.kept,totals,bytes:items.reduce((n,i)=>n+i.bytes,0),
   selectedBytes:items.filter(i=>i.selected).reduce((n,i)=>n+i.bytes,0),categories:CATEGORY_TEXT,
   drive:driveSpace(home),dockerDisk:disk,docker:c.docker||{available:false,reason:'Docker checks are off'},ai:c.ai,settings:settings(),
   roots:{user:userDirs,workbench:base,temp:tmp},neverTouched:'Only the items listed here are touched. Your projects’ code, your apps that are online and their data, .private, config, keys and your documents are never touched.'}}

 function move(from,to){try{fs.renameSync(from,to)}catch(e){if(e.code!=='EXDEV')throw e;fs.cpSync(from,to,{recursive:true,errorOnExist:true,verbatimSymlinks:true});fs.rmSync(from,{recursive:true,force:true})}}
 async function quarantine(ids,{confirmData=null,automatic=false}={}){
  const want=new Set((Array.isArray(ids)?ids:[]).map(String));if(!want.size)throw hold('Choose at least one item.',400);
  if(busy())throw hold('A build or deployment is running. Clean up when it has finished.');
  const all=(await collect()).items;const fresh=all.filter(x=>x.kind==='file'||x.kind==='folder');const docker=all.filter(x=>x.kind==='docker'||x.kind==='ollama'||x.kind==='cache');
  const batch=new Date(now()).toISOString().replace(/[:.]/g,'-')+'-'+randomBytes(3).toString('hex');const dir=path.join(trashRoot,batch);
  const moved=[],ran=[],skipped=[];
  for(const id of want){
   const it=fresh.find(x=>x.id===id);
   if(it){if(!within(it.root,it.path)||!lsafe(it.path)){skipped.push({id,why:'no longer present'});continue}
    fs.mkdirSync(dir,{recursive:true});const to=path.join(dir,String(moved.length+1).padStart(3,'0')+'-'+path.basename(it.path));
    try{move(it.path,to);moved.push({from:it.path,to,bytes:it.bytes,category:it.category})}catch(e){skipped.push({id,path:it.path,why:String(e.code||e.message).slice(0,80)})}continue}
   const dk=docker.find(x=>x.id===id);
   if(dk&&dk.kind==='docker'&&exec){
    if(dk.danger&&confirmData!=='DELETE DATA'){skipped.push({id,path:dk.path,why:'needs the confirmation DELETE DATA'});continue}
    const r=await exec('docker',dk.docker,{timeout:300_000}).catch(e=>({status:1,stderr:e.message}));
    ran.push({id,command:'docker '+dk.docker.join(' '),ok:r.status===0,bytes:dk.bytes,error:r.status===0?null:String(r.stderr||'').trim().slice(0,160)});continue}
   if(dk&&dk.kind==='ollama'){let ok=false,error=null;try{const r=await fetchFn('http://127.0.0.1:11434/api/delete',{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({model:dk.model}),signal:AbortSignal.timeout(30000)});ok=r.ok;if(!ok)error='Ollama answered '+r.status}catch(e){error=String(e.message).slice(0,120)}
    ran.push({id,command:'ollama rm '+dk.model,ok,bytes:dk.bytes,error});continue}
   if(dk&&dk.kind==='cache'){if(!within(dk.root,dk.path)||!lsafe(dk.path)?.isDirectory()){skipped.push({id,why:'no longer present'});continue}
    let ok=true,error=null;try{fs.rmSync(dk.path,{recursive:true,force:true,maxRetries:2})}catch(e){ok=false;error=String(e.code||e.message).slice(0,80)}
    ran.push({id,command:'clear '+dk.path,ok,bytes:dk.bytes,error});continue}
   skipped.push({id,why:'not a cleanup candidate (re-scan)'});
  }
  if(moved.length)fs.writeFileSync(path.join(dir,'TCL-TRASH.json'),JSON.stringify({batch,at:new Date(now()).toISOString(),items:moved},null,1));
  const bytes=moved.reduce((n,m)=>n+m.bytes,0)+ran.filter(r=>r.ok).reduce((n,r)=>n+r.bytes,0);
  audit('cleanup.quarantined',{batch:moved.length?batch:null,moved:moved.length,removed:ran.filter(r=>r.ok).length,failed:ran.filter(r=>!r.ok).length,bytes,automatic});
  return {batch:moved.length?batch:null,moved:moved.length,dockerCommands:ran,skipped,bytes};
 }
 function trash(){if(!lsafe(trashRoot)?.isDirectory())return [];
  return fs.readdirSync(trashRoot).map(b=>{try{const j=JSON.parse(fs.readFileSync(path.join(trashRoot,b,'TCL-TRASH.json'),'utf8'));return {batch:j.batch,at:j.at,items:j.items.length,bytes:j.items.reduce((n,i)=>n+i.bytes,0),
   paths:j.items.map(i=>i.from),ageDays:Math.floor((now()-Date.parse(j.at))/DAY)}}catch{return null}}).filter(Boolean).sort((a,b)=>b.at.localeCompare(a.at))}
 function restore(batch){
  if(!/^[\w-]{10,80}$/.test(String(batch||'')))throw hold('Unknown trash batch.',400);const dir=path.join(trashRoot,batch);
  let j;try{j=JSON.parse(fs.readFileSync(path.join(dir,'TCL-TRASH.json'),'utf8'))}catch{throw hold('Unknown trash batch.',404)}
  const restored=[],conflicts=[];
  for(const i of j.items){if(!within(dir,i.to)||!lsafe(i.to)){conflicts.push({path:i.from,why:'missing from trash'});continue}
   if(lsafe(i.from)){conflicts.push({path:i.from,why:'something already exists there'});continue}
   fs.mkdirSync(path.dirname(i.from),{recursive:true});move(i.to,i.from);restored.push(i.from)}
  const left=j.items.filter(i=>!restored.includes(i.from));
  if(!left.length)fs.rmSync(dir,{recursive:true,force:true});else fs.writeFileSync(path.join(dir,'TCL-TRASH.json'),JSON.stringify({...j,items:left},null,1));
  audit('cleanup.restored',{batch,restored:restored.length,conflicts:conflicts.length});
  return {restored,conflicts};
 }
 function empty({batch=null,olderThanDays=null}={}){
  const list=trash().filter(t=>(batch?t.batch===batch:true)&&(olderThanDays!=null?t.ageDays>=olderThanDays:true));
  let bytes=0;for(const t of list){const dir=path.join(trashRoot,t.batch);if(within(trashRoot,dir)){fs.rmSync(dir,{recursive:true,force:true});bytes+=t.bytes}}
  audit('cleanup.emptied',{batches:list.length,bytes});return {emptied:list.length,bytes};
 }
 // ---------------- v0.294: speed, settings, automatic weekly clean-up ----------------
 const setFile=privateDir?path.join(privateDir,'cleanup-settings.json'):null;
 let st={autoWeekly:false,keepAlive:'30m',lastAuto:null,lastAutoResult:null};
 try{if(setFile)st={...st,...JSON.parse(fs.readFileSync(setFile,'utf8'))}}catch{}
 const saveSt=()=>{try{if(setFile){fs.mkdirSync(path.dirname(setFile),{recursive:true});fs.writeFileSync(setFile,JSON.stringify(st,null,1),{mode:0o600})}}catch{}};
 if(st.keepAlive!=='30m')onKeepAlive(st.keepAlive); // 30 minutes is the built-in default
 function settings(){return {autoWeekly:!!st.autoWeekly,keepAlive:st.keepAlive,lastAuto:st.lastAuto,lastAutoResult:st.lastAutoResult}}
 function setSettings(p={}){if('autoWeekly' in p)st.autoWeekly=!!p.autoWeekly;
  if('keepAlive' in p){if(!['5m','30m','2h'].includes(String(p.keepAlive)))throw hold('Choose 5 minutes, 30 minutes or 2 hours.',400);st.keepAlive=String(p.keepAlive);onKeepAlive(st.keepAlive)}
  saveSt();audit('cleanup.settings',settings());return settings()}
 /** Unload local AI models from memory now (they load again in a few seconds when needed). */
 async function freeMemory(){const ai=await aiInventory(fetchFn,[]);const done=[];
  for(const m of ai.loaded){try{const r=await fetchFn('http://127.0.0.1:11434/api/generate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({model:m.name,keep_alive:0}),signal:AbortSignal.timeout(20000)});done.push({model:m.name,bytes:m.bytes,ok:r.ok})}catch(e){done.push({model:m.name,bytes:m.bytes,ok:false})}}
  audit('cleanup.memory_freed',{models:done.length,bytes:done.filter(d=>d.ok).reduce((n,d)=>n+d.bytes,0)});return {unloaded:done,bytes:done.filter(d=>d.ok).reduce((n,d)=>n+d.bytes,0)}}
 function compact(){const d=dockerDisk({env,home,platform});if(!d)throw hold('Docker Desktop’s disk file was not found on this PC.',404);
  return {filename:'Compact-Docker-Disk.ps1',script:compactScript(d.path),launcher:compactLauncher(d.path),launcherName:'Compact-Docker-Disk.cmd',disk:d}}
 /** Weekly: only the safe categories; the trash keeps them restorable, and trash older than 30 days is emptied. */
 async function autoClean(){const items=(await collect()).items.filter(i=>i.selected&&!i.danger);
  let r={moved:0,dockerCommands:[],bytes:0};if(items.length)r=await quarantine(items.map(i=>i.id),{automatic:true});
  const e=empty({olderThanDays:30});st.lastAuto=new Date(now()).toISOString();st.lastAutoResult={items:items.length,bytes:r.bytes,emptiedBytes:e.bytes};saveSt();return st.lastAutoResult}
 let timer=null;
 function schedule(){if(timer)clearInterval(timer);timer=setInterval(()=>{if(!st.autoWeekly||busy())return;if(st.lastAuto&&now()-Date.parse(st.lastAuto)<7*DAY)return;autoClean().catch(()=>{})},3600_000);timer.unref?.()}
 function drive(){return {drive:driveSpace(home),dockerDisk:dockerDisk({env,home,platform}),trashBytes:trash().reduce((n,t)=>n+t.bytes,0),settings:settings()}}
 return {scan,quarantine,trash,restore,empty,settings,setSettings,freeMemory,compact,autoClean,schedule,drive};
}
