/** TCL v0.294.0 — Phases 283–288: free up space and speed up the PC.
 *
 * Finds what takes space and is not needed, with its real size, and says why each item is safe:
 *  Docker  — old app images (the live version and two rollback versions per app are kept), stopped
 *            TCL containers, leftover dependency volumes, build cache, images no container uses,
 *            and (only with a typed confirmation) the data volumes of projects you deleted;
 *  Local AI — Ollama models nothing uses (often 4–8 GB each);
 *  This PC — Windows temporary files older than 7 days, npm/pip download caches, old installers in
 *            Downloads, and build folders the Workbench left behind after a crash.
 * Speed: unload AI models from memory and stop leftover containers.
 * Docker Desktop keeps everything in one virtual disk (docker_data.vhdx) that does not shrink by
 * itself after a clean-up; a script that compacts it is generated for you to run as administrator.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';

const DAY=86400_000;
const BASE_IMAGES=new Set(['node:22-alpine','python:3.13-slim','postgres:17-alpine']);
export const SAFE_CATEGORIES=Object.freeze(['docker-app-images','docker-stopped','docker-dep-volumes','docker-build-cache','docker-dangling','tcl-build-leftovers','temp-tcl']);
export const CATEGORY_TEXT=Object.freeze({
 'docker-app-images':{label:'Old versions of your apps (Docker images)',safe:true,how:'Docker image removed. The version that is online and the two most recent earlier versions of each app are kept for “Go back”.'},
 'docker-stopped':{label:'Stopped Workbench containers',safe:true,how:'Container removed. Your apps that are online are not touched.'},
 'docker-dep-volumes':{label:'Leftover building blocks (dependency volumes)',safe:true,how:'Volume removed. Reinstalled automatically, from the same pinned versions, if an older version is ever rebuilt.'},
 'docker-build-cache':{label:'Docker build cache',safe:true,how:'Cache cleared. Builds re-create what they need.'},
 'docker-dangling':{label:'Untagged Docker image layers',safe:true,how:'Unused layers removed.'},
 'docker-other-images':{label:'Other Docker images no container uses',safe:false,how:'Image removed. Docker downloads it again if something needs it later.'},
 'docker-deleted-data':{label:'Saved data of projects you deleted',safe:false,danger:true,how:'Data volume deleted permanently. Cannot be undone.'},
 'ai-models':{label:'Local AI models you do not use',safe:false,how:'Model removed from Ollama. It can be downloaded again (ollama pull).'},
 'pc-temp':{label:'Windows temporary files older than 7 days',safe:false,how:'Moved to the Workbench trash (restorable until you empty it).'},
 'pc-caches':{label:'Download caches (npm, pip)',safe:false,permanent:true,how:'Cache cleared. Packages are downloaded again when next needed.'},
 'pc-installers':{label:'Old installers in Downloads',safe:false,how:'Moved to the Workbench trash (restorable).'},
 'tcl-build-leftovers':{label:'Build folders left behind',safe:true,how:'Moved to the Workbench trash.'}
});
/** "1.234GB" / "56.7MB" / "12kB" / "0B" → bytes. */
export function parseSize(s){const m=String(s||'').trim().match(/^([\d.]+)\s*([kKMGT]?i?B)?$/);if(!m)return 0;
 const u=(m[2]||'B').toUpperCase().replace('I','');return Math.round(Number(m[1])*({B:1,KB:1e3,MB:1e6,GB:1e9,TB:1e12}[u]||1))}
const idOf=(...parts)=>createHash('sha256').update(parts.join('|')).digest('hex').slice(0,16);
const lsafe=p=>{try{const st=fs.lstatSync(p);return st.isSymbolicLink()?null:st}catch{return null}};
function sizeOf(p,limit=60_000){let total=0,n=0;const walk=q=>{const st=lsafe(q);if(!st)return;if(st.isFile()){total+=st.size;return}
 if(st.isDirectory()){let es=[];try{es=fs.readdirSync(q)}catch{return}for(const e of es){if(++n>limit)return;walk(path.join(q,e))}}};walk(p);return total}

/** One `docker system df -v` call gives images (with their unique size and how many containers use them), containers, volumes and cache. */
export async function dockerInventory(exec){
 const r=await exec('docker',['system','df','-v','--format','{{json .}}'],{timeout:60_000}).catch(e=>({status:1,stderr:String(e.message)}));
 if(!r||r.status!==0)return {available:false,reason:/Cannot connect|daemon|pipe|not recognized|ENOENT/i.test(String(r?.stderr||''))?'Docker is not running':'Docker did not answer'};
 let j=null;for(const line of String(r.stdout).split(/\r?\n/)){try{j=JSON.parse(line);break}catch{}}
 if(!j)return {available:false,reason:'Docker’s disk report could not be read'};
 return {available:true,images:(j.Images||[]).map(x=>({id:String(x.ID||''),repo:String(x.Repository||''),tag:String(x.Tag||''),containers:Number(x.Containers)||0,unique:parseSize(x.UniqueSize),size:parseSize(x.Size),created:String(x.CreatedSince||'')})),
  containers:(j.Containers||[]).map(x=>({id:String(x.ID||''),name:String(x.Names||'').replace(/^\//,''),image:String(x.Image||''),state:String(x.State||''),status:String(x.Status||''),size:parseSize(String(x.Size||'').split(' ')[0])})),
  volumes:(j.Volumes||[]).map(x=>({name:String(x.Name||''),links:Number(x.Links)||0,size:parseSize(x.Size)})),
  buildCache:(j.BuildCache||[]).filter(x=>String(x.InUse)!=='true').reduce((n,x)=>n+parseSize(x.Size),0)};
}
/**
 * Decide what can go. `keep` comes from the Build & Ship pipeline:
 *   {loaded:true, projects:[{id,title,live,keepImages:[n...],keepVolumes:[name...]}]}
 * When the pipeline is not loaded, nothing belonging to an app is offered (it cannot be checked).
 */
export function classifyDocker(inv,keep){
 const items=[],kept=[];if(!inv.available)return {items,kept,note:inv.reason};
 const known=keep?.loaded?new Map(keep.projects.map(p=>[p.id,p])):null;
 for(const im of inv.images){
  const name=im.repo+':'+im.tag;const tcl=im.repo.match(/^tcl-ship-([a-f0-9]{24})$/);const rv=im.tag.match(/^r(\d+)$/);
  if(im.containers>0){kept.push({path:'Docker image '+name,reason:'used by a container'});continue}
  if(tcl&&rv){if(!known){kept.push({path:'Docker image '+name,reason:'belongs to an app (open Build & Ship once so it can be checked)'});continue}
   const p=known.get(tcl[1]);const n=Number(rv[1]);
   if(p&&p.keepImages.includes(n)){kept.push({path:'Docker image '+name,reason:(p.live===n?'the version of “'+p.title+'” that is online':'kept so you can go back to it ('+p.title+')')});continue}
   items.push({id:'dk-img-'+idOf(im.id,name),category:'docker-app-images',path:(p?'“'+p.title+'” version '+n:'Deleted project, version '+n)+' ('+name+')',reason:p?'older version of '+p.title:'image of a project you deleted',bytes:im.unique,kind:'docker',docker:['image','rm',im.id],match:{image:im.id}});continue}
  if(BASE_IMAGES.has(name)){kept.push({path:'Docker image '+name,reason:'needed to build and test your apps'});continue}
  if(im.repo==='<none>'){items.push({id:'dk-img-'+idOf(im.id),category:'docker-dangling',path:'Untagged image '+im.id.replace(/^sha256:/,'').slice(0,12),reason:'layers left over from earlier builds',bytes:im.unique,kind:'docker',docker:['image','rm',im.id],match:{image:im.id}});continue}
  items.push({id:'dk-img-'+idOf(im.id,name),category:'docker-other-images',path:name,reason:'no container uses it'+(im.created?' · created '+im.created:''),bytes:im.unique,kind:'docker',docker:['image','rm',im.id],match:{image:im.id}});
 }
 const liveNames=new Set();
 if(known)for(const p of known.values())if(p.live!=null){liveNames.add(`tcl-ship-${p.id}-r${p.live}`);liveNames.add(`tcl-ship-${p.id}-db`)}
 for(const c of inv.containers){
  if(!/^tcl-/.test(c.name))continue; // only containers the Workbench created
  if(c.state==='running'){if(liveNames.has(c.name)||!known)kept.push({path:'Container '+c.name,reason:liveNames.has(c.name)?'part of an app that is online':'running'});continue}
  if(liveNames.has(c.name)){kept.push({path:'Container '+c.name,reason:'part of an app that is online (it will be restarted by My Apps)'});continue}
  if(!known&&/^tcl-ship-[a-f0-9]{24}-(?:r\d+|db)$/.test(c.name)){kept.push({path:'Container '+c.name,reason:'may belong to an app (open Build & Ship once so it can be checked)'});continue}
  items.push({id:'dk-ctr-'+idOf(c.id,c.name),category:'docker-stopped',path:'Container '+c.name,reason:c.status||'stopped',bytes:c.size,kind:'docker',docker:['container','rm',c.id],match:{container:c.id}});
 }
 for(const v of inv.volumes){
  if(v.links>0){if(/^tcl-/.test(v.name))kept.push({path:'Volume '+v.name,reason:'in use'});continue}
  const dep=v.name.match(/^tcl-(?:nm|py)-([a-f0-9]{24})-[a-f0-9]{16}$/);const data=v.name.match(/^tcl-ship-([a-f0-9]{24})-(?:pg|data)$/);
  if(!dep&&!data)continue; // never touch volumes the Workbench did not create
  if(!known){kept.push({path:'Volume '+v.name,reason:'belongs to an app (open Build & Ship once so it can be checked)'});continue}
  const pid=(dep||data)[1];const p=known.get(pid);
  if(dep){if(p&&p.keepVolumes.includes(v.name)){kept.push({path:'Volume '+v.name,reason:'building blocks of a kept version of '+p.title});continue}
   items.push({id:'dk-vol-'+idOf(v.name),category:'docker-dep-volumes',path:'Volume '+v.name,reason:p?'building blocks of an older version of '+p.title:'building blocks of a deleted project',bytes:v.size,kind:'docker',docker:['volume','rm',v.name],match:{volume:v.name}});continue}
  if(p){kept.push({path:'Volume '+v.name,reason:'saved data of '+p.title});continue}
  items.push({id:'dk-vol-'+idOf(v.name),category:'docker-deleted-data',path:'Volume '+v.name,reason:'saved data (database or files) of a project that no longer exists in the Workbench',bytes:v.size,kind:'docker',docker:['volume','rm',v.name],match:{volume:v.name},danger:true});
 }
 if(inv.buildCache>0)items.push({id:'dk-cache',category:'docker-build-cache',path:'Docker build cache',reason:'cached build steps not in use',bytes:inv.buildCache,kind:'docker',docker:['builder','prune','-f'],match:{cache:true}});
 return {items,kept};
}
/** Ollama models and what is loaded in memory. */
export async function aiInventory(fetchFn,inUse=[]){
 const base='http://127.0.0.1:11434';
 const get=async p=>{try{const r=await fetchFn(base+p,{signal:AbortSignal.timeout(4000)});return r.ok?await r.json():null}catch{return null}};
 const tags=await get('/api/tags');if(!tags)return {available:false,items:[],kept:[],loaded:[]};
 const ps=await get('/api/ps');const use=new Set(inUse.filter(Boolean).map(String));
 const items=[],kept=[];
 for(const m of tags.models||[]){const name=String(m.name||m.model||'');if(!name)continue;const bytes=Number(m.size)||0;
  const used=use.has(name)||use.has(name.replace(/:latest$/,''))||[...use].some(u=>u+':latest'===name);
  if(used){kept.push({path:'AI model '+name,reason:'used by the Workbench'});continue}
  items.push({id:'ai-'+idOf(name),category:'ai-models',path:'AI model '+name,reason:'not used by the Workbench'+(m.modified_at?' · added '+String(m.modified_at).slice(0,10):''),bytes,kind:'ollama',model:name})}
 const loaded=(ps?.models||[]).map(m=>({name:String(m.name||m.model),bytes:Number(m.size)||0,vram:Number(m.size_vram)||0,until:m.expires_at||null}));
 return {available:true,items,kept,loaded};
}
const INSTALLER=/\.(?:exe|msi|msix|msixbundle|appx)$/i;
/** Files on this PC: temp, caches, old installers, and the Workbench's own leftover build folders. */
export function pcInventory({home=os.homedir(),tmp=os.tmpdir(),env=process.env,platform=process.platform,now=Date.now(),privateDir=null,tclTemp=[]}={}){
 const items=[],kept=[];
 // Windows temp: top-level entries older than 7 days (entries TCL already lists are skipped).
 if(lsafe(tmp)?.isDirectory()){let names=[];try{names=fs.readdirSync(tmp)}catch{}
  let n=0;for(const name of names){if(++n>4000)break;if(tclTemp.some(re=>re.test(name)))continue;const p=path.join(tmp,name);const st=lsafe(p);if(!st)continue;
   if(now-st.mtimeMs<7*DAY)continue;items.push({id:'tmp-'+idOf(p),category:'pc-temp',path:p,root:tmp,reason:'not changed for '+Math.floor((now-st.mtimeMs)/DAY)+' days',bytes:st.isDirectory()?sizeOf(p,5000):st.size,kind:st.isDirectory()?'folder':'file'})}}
 // Download caches (cleared, not moved).
 const local=env.LOCALAPPDATA||path.join(home,'AppData','Local');
 const caches=platform==='win32'?[['npm',path.join(local,'npm-cache','_cacache')],['pip',path.join(local,'pip','Cache')],['yarn',path.join(local,'Yarn','Cache')]]
  :[['npm',path.join(home,'.npm','_cacache')],['pip',path.join(home,'.cache','pip')],['yarn',path.join(home,'.cache','yarn')]];
 for(const [tool,p] of caches){if(!lsafe(p)?.isDirectory())continue;const bytes=sizeOf(p);if(bytes<20e6)continue;
  items.push({id:'cache-'+idOf(p),category:'pc-caches',path:p,root:path.dirname(p),reason:tool+' download cache',bytes,kind:'cache'})}
 // Old installers in Downloads.
 const dl=path.join(home,'Downloads');
 if(lsafe(dl)?.isDirectory()){let names=[];try{names=fs.readdirSync(dl)}catch{}
  for(const name of names){if(!INSTALLER.test(name))continue;const p=path.join(dl,name);const st=lsafe(p);if(!st?.isFile()||now-st.mtimeMs<14*DAY)continue;
   items.push({id:'inst-'+idOf(p),category:'pc-installers',path:p,root:dl,reason:'installer downloaded '+Math.floor((now-st.mtimeMs)/DAY)+' days ago',bytes:st.size,kind:'file'})}}
 // Build folders the Workbench left behind after a crash or a killed process.
 if(privateDir)for(const sub of ['work','builds']){const d=path.join(privateDir,'ship-studio',sub);if(!lsafe(d)?.isDirectory())continue;
  for(const name of fs.readdirSync(d)){if(!/^[a-z0-9]{2,20}-[a-f0-9]{12}$/.test(name))continue;const p=path.join(d,name);const st=lsafe(p);if(!st?.isDirectory()||now-st.mtimeMs<DAY)continue;
   items.push({id:'bld-'+idOf(p),category:'tcl-build-leftovers',path:p,root:d,reason:'temporary build folder from '+Math.floor((now-st.mtimeMs)/DAY)+' day(s) ago',bytes:sizeOf(p),kind:'folder'})}}
 return {items,kept};
}
/** Docker Desktop's virtual disk on Windows (it does not shrink by itself). */
export function dockerDisk({env=process.env,home=os.homedir(),platform=process.platform}={}){
 if(platform!=='win32')return null;const local=env.LOCALAPPDATA||path.join(home,'AppData','Local');
 for(const p of [path.join(local,'Docker','wsl','disk','docker_data.vhdx'),path.join(local,'Docker','wsl','data','ext4.vhdx')]){const st=lsafe(p);if(st?.isFile())return {path:p,bytes:st.size}}
 return null;
}
export function driveSpace(p){try{const s=fs.statfsSync(p);return {free:s.bavail*s.bsize,total:s.blocks*s.bsize}}catch{return null}}
/** PowerShell script (run as administrator) that gives Docker's freed space back to Windows. */
export function compactScript(vhdx){
 const q=s=>String(s).replace(/'/g,"''");
 return ['# TCL Workbench — give Docker Desktop\'s freed space back to Windows.',
  '# Run: right-click this file > "Run with PowerShell" as administrator, or from an administrator PowerShell window.',
  '# What it does: quits Docker Desktop, shuts down WSL, compacts the virtual disk with diskpart, and shows the sizes before and after.',
  '# Your images, containers and data are not changed — only empty space inside the disk file is released.','',
  "$ErrorActionPreference = 'Stop'",
  "$disk = '"+q(vhdx)+"'",
  "if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Please run this script as administrator.' -ForegroundColor Yellow; Read-Host 'Press Enter to close'; exit 1 }",
  "if (-not (Test-Path -LiteralPath $disk)) { Write-Host \"Docker's disk was not found at $disk\"; Read-Host 'Press Enter to close'; exit 1 }",
  "$before = (Get-Item -LiteralPath $disk).Length",
  "Write-Host ('Docker disk before: {0:N1} GB' -f ($before/1GB))",
  "Write-Host 'Quitting Docker Desktop…'",
  "Get-Process 'Docker Desktop','com.docker.backend','com.docker.build' -ErrorAction SilentlyContinue | Stop-Process -Force",
  "Start-Sleep -Seconds 5",
  "Write-Host 'Shutting down WSL…'",
  "wsl --shutdown",
  "Start-Sleep -Seconds 5",
  "$running = (wsl -l --running -q 2>$null) -join ' '",
  "if ($running -match 'docker') { Write-Host 'Docker is still running inside WSL. Close Docker Desktop and try again.' -ForegroundColor Yellow; Read-Host 'Press Enter to close'; exit 1 }",
  "$script = Join-Path $env:TEMP ('tcl-compact-' + [guid]::NewGuid().ToString('N') + '.txt')",
  "Set-Content -LiteralPath $script -Encoding ASCII -Value @(\"select vdisk file=`\"$disk`\"\", 'attach vdisk readonly', 'compact vdisk', 'detach vdisk')",
  "Write-Host 'Compacting (this can take several minutes)…'",
  "diskpart /s $script | Out-Host",
  "Remove-Item -LiteralPath $script -Force",
  "$after = (Get-Item -LiteralPath $disk).Length",
  "Write-Host ('Docker disk after:  {0:N1} GB  (gave back {1:N1} GB to Windows)' -f ($after/1GB), (($before-$after)/1GB)) -ForegroundColor Green",
  "Write-Host 'You can start Docker Desktop again now. My Apps restarts your apps when Docker is back.'",
  "Read-Host 'Press Enter to close'"].join('\r\n')+'\r\n';
}

/** v0.306: double-click launcher. A .cmd file that asks for administrator rights itself and runs the
 * compaction script for this one run only (-ExecutionPolicy Bypass), so Windows' "not digitally
 * signed" policy does not block it and nothing about the PC's policy changes. */
export function compactLauncher(vhdx){
 const head=['@echo off','setlocal',
  'rem TCL Workbench - double-click to give Docker\'s freed space back to Windows.',
  'rem It asks for administrator rights, then runs the PowerShell part below for this one run only.',
  'net session >nul 2>&1',
  'if errorlevel 1 (',
  '  powershell -NoProfile -Command "Start-Process -FilePath \'%~f0\' -Verb RunAs"',
  '  exit /b',
  ')',
  'set "TCL_SELF=%~f0"',
  'powershell -NoProfile -ExecutionPolicy Bypass -Command "$t=[IO.File]::ReadAllText($env:TCL_SELF);$i=$t.IndexOf(\'#\'+\'TCL-PS-BEGIN\');Invoke-Expression $t.Substring($i)"',
  'exit /b',
  '#TCL-PS-BEGIN'];
 return head.join('\r\n')+'\r\n'+compactScript(vhdx);
}
