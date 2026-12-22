/** TCL v0.306.0 — Phases 299–300: security check of this PC (read-only).
 *
 * One PowerShell call (no administrator rights needed) reads Microsoft Defender, firewall, listening
 * ports, Remote Desktop, SMBv1, BitLocker, User Account Control, last Windows update and Controlled
 * Folder Access. `docker ps` shows containers published on every network interface. Nothing is
 * changed: every finding comes with the exact steps to fix it. Checks that need administrator
 * rights, or that do not exist on this edition of Windows, are reported as "couldn't check".
 */
const clip=(s,n)=>String(s??'').slice(0,n);
export const POSTURE_SCRIPT=String.raw`$ErrorActionPreference='SilentlyContinue'
$o=[ordered]@{}
try{$m=Get-MpComputerStatus;if($m){$o.defender=[ordered]@{service=[bool]$m.AMServiceEnabled;antivirus=[bool]$m.AntivirusEnabled;realtime=[bool]$m.RealTimeProtectionEnabled;signatureAgeDays=$m.AntivirusSignatureAge;tamper=[bool]$m.IsTamperProtected;mode=[string]$m.AMRunningMode}}}catch{}
try{$o.firewall=@(Get-NetFirewallProfile | ForEach-Object {[ordered]@{name=[string]$_.Name;enabled=($_.Enabled -eq $true -or [string]$_.Enabled -eq 'True')}})}catch{}
try{$n=@{};Get-Process | ForEach-Object {$n[$_.Id]=$_.ProcessName};$o.listen=@(Get-NetTCPConnection -State Listen | ForEach-Object {[ordered]@{addr=[string]$_.LocalAddress;port=[int]$_.LocalPort;process=[string]$n[[int]$_.OwningProcess]}})}catch{}
try{$o.rdpDenied=(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections}catch{}
try{$o.smb1=(Get-SmbServerConfiguration).EnableSMB1Protocol}catch{}
try{$o.bitlocker=(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')}catch{}
try{$h=Get-HotFix | Where-Object {$_.InstalledOn} | Sort-Object InstalledOn -Descending | Select-Object -First 1;if($h){$o.lastUpdate=$h.InstalledOn.ToString('o')}}catch{}
try{$o.uac=(Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA}catch{}
try{$p=Get-MpPreference;if($p){$o.cfa=$p.EnableControlledFolderAccess}}catch{}
$o.os=[System.Environment]::OSVersion.VersionString
$o | ConvertTo-Json -Depth 4 -Compress`;

/** Network services that must not be reachable from other computers. */
export const RISKY_PORTS=Object.freeze({
 2375:{name:'Docker Engine API without encryption',severity:'critical',plain:'Anyone on your network can take full control of this PC through Docker.',fix:'Docker Desktop → Settings → General: untick "Expose daemon on tcp://localhost:2375 without TLS", then Apply & restart.'},
 2376:{name:'Docker Engine API',severity:'medium',plain:'The Docker API is open to the network (with TLS).',fix:'Unless you set this up on purpose, remove the "hosts" tcp entry from Docker Desktop → Settings → Docker Engine.'},
 11434:{name:'Ollama (local AI)',severity:'high',plain:'Other computers can use your AI models, read their names and pull or delete models.',fix:'Remove the OLLAMA_HOST environment variable (or set it to 127.0.0.1), then quit and restart Ollama.'},
 5432:{name:'PostgreSQL database',severity:'high',plain:'A database is listening for connections from other computers.',fix:'Publish it only on this PC: use -p 127.0.0.1:5432:5432 (Workbench apps already do this), or stop the container.'},
 3306:{name:'MySQL database',severity:'high',plain:'A database is listening for connections from other computers.',fix:'Bind it to 127.0.0.1 or stop it.'},
 6379:{name:'Redis',severity:'high',plain:'Redis has no password by default; anyone on the network can read and change it.',fix:'Bind it to 127.0.0.1 or stop it.'},
 27017:{name:'MongoDB',severity:'high',plain:'A database is listening for connections from other computers.',fix:'Bind it to 127.0.0.1 or stop it.'},
 9200:{name:'Elasticsearch',severity:'high',plain:'A search database is open to the network.',fix:'Bind it to 127.0.0.1 or stop it.'},
 5900:{name:'VNC remote screen',severity:'high',plain:'Remote control of this screen is open to the network.',fix:'Turn off the VNC server, or allow it only through a VPN.'},
 23:{name:'Telnet',severity:'high',plain:'Telnet sends passwords in plain text.',fix:'Turn off the Telnet server in Windows Features.'},
 21:{name:'FTP server',severity:'medium',plain:'FTP sends passwords in plain text.',fix:'Turn off the FTP server, or use SFTP instead.'},
 8787:{name:'TCL Workbench',severity:'high',plain:'The Workbench must only listen on this PC.',fix:'Something is forwarding port 8787. Stop the forwarding (for example netsh interface portproxy delete).'},
 8080:{name:'Web app on port 8080',severity:'low',plain:'A web app is reachable from other computers on your network.',fix:'If you did not intend to share it, bind it to 127.0.0.1.'},
 3000:{name:'Web app on port 3000',severity:'low',plain:'A development server is reachable from other computers on your network.',fix:'Start it with host 127.0.0.1, or stop it.'},
});
export const isLoopback=a=>/^(?:127\.|::1$|0:0:0:0:0:0:0:1$|::ffff:127\.)/.test(String(a));
export const isAllInterfaces=a=>['0.0.0.0','::','[::]','*'].includes(String(a));

const item=(id,status,severity,title,plain,fix=null,detail=null)=>({id,status,severity:status==='fix'?severity:'info',title,plain,fix,detail});

/** Turns raw PowerShell output into checks. Pure; tested with recorded output. */
export function assessWindows(raw,{now=Date.now()}={}){
 const out=[];
 if(!raw){out.push(item('windows','unknown','info','Windows security settings','Could not read Windows settings (PowerShell did not answer).'));return out}
 const d=raw.defender;
 if(!d)out.push(item('defender','unknown','high','Antivirus','Could not read Microsoft Defender. If you use another antivirus, check it is on.'));
 else if(/passive|edr/i.test(d.mode||''))out.push(item('defender','ok','info','Antivirus','Another antivirus product is in charge (Defender is in passive mode).'));
 else if(!d.realtime||!d.antivirus)out.push(item('defender','fix','high','Antivirus real-time protection is OFF','Malware can run without being stopped.','Windows Security → Virus & threat protection → Manage settings → turn Real-time protection On.'));
 else{out.push(item('defender','ok','info','Antivirus real-time protection','Microsoft Defender real-time protection is on.'));
  if(Number(d.signatureAgeDays)>7)out.push(item('defender-signatures','fix','medium','Antivirus definitions are '+d.signatureAgeDays+' days old','New threats are not recognised.','Windows Security → Virus & threat protection → Protection updates → Check for updates.'));
  if(d.tamper===false)out.push(item('defender-tamper','fix','medium','Tamper Protection is off','Malware can switch your antivirus off.','Windows Security → Virus & threat protection → Manage settings → Tamper Protection On.'))}
 const fw=Array.isArray(raw.firewall)?raw.firewall:raw.firewall?[raw.firewall]:[];
 if(!fw.length)out.push(item('firewall','unknown','high','Firewall','Could not read the Windows Firewall.'));
 else{const off=fw.filter(p=>!p.enabled).map(p=>p.name);out.push(off.length?item('firewall','fix','high','Firewall is OFF for: '+off.join(', '),'Other computers can reach every service on this PC.','Windows Security → Firewall & network protection → turn the firewall On for '+off.join(' and ')+' networks.'):item('firewall','ok','info','Firewall','Windows Firewall is on for every network type.'))}
 if(raw.rdpDenied===0)out.push(item('rdp','fix','medium','Remote Desktop is ON','Remote Desktop is a common way in for attackers when exposed.','If you do not use it: Settings → System → Remote Desktop → Off. If you do, use a strong password and only over a VPN.'));
 else if(raw.rdpDenied===1)out.push(item('rdp','ok','info','Remote Desktop','Remote Desktop is off.'));
 if(raw.smb1===true)out.push(item('smb1','fix','high','SMBv1 file sharing is ON','SMBv1 is the protocol WannaCry spread through.','Run as administrator: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'));
 else if(raw.smb1===false)out.push(item('smb1','ok','info','SMBv1','The old SMBv1 protocol is off.'));
 else out.push(item('smb1','unknown','info','SMBv1','Needs administrator rights to check.'));
 const bl=raw.bitlocker;
 if([1,3,5].includes(bl))out.push(item('bitlocker','ok','info','Disk encryption','BitLocker protects the system drive.'));
 else if(bl===2)out.push(item('bitlocker','fix','medium','Disk encryption (BitLocker) is OFF','If this PC is lost or stolen, every file — including the Workbench keys — can be read.','Settings → Privacy & security → Device encryption (or Control Panel → BitLocker Drive Encryption) → turn it on, and save the recovery key somewhere safe.'));
 else out.push(item('bitlocker','unknown','info','Disk encryption','Could not tell (Windows Home uses "Device encryption" in Settings → Privacy & security).'));
 if(raw.uac===0)out.push(item('uac','fix','high','User Account Control is OFF','Programs get administrator rights without asking you.','Search "UAC" → Change User Account Control settings → set to the default level, restart.'));
 else if(raw.uac===1)out.push(item('uac','ok','info','User Account Control','Programs must ask before getting administrator rights.'));
 if(raw.lastUpdate){const days=Math.floor((now-Date.parse(raw.lastUpdate))/86400_000);
  out.push(days>45?item('updates','fix','medium','Last Windows update was '+days+' days ago','Security fixes are missing.','Settings → Windows Update → Check for updates, install and restart.'):item('updates','ok','info','Windows updates','Last update installed '+days+' day'+(days===1?'':'s')+' ago.'))}
 else out.push(item('updates','unknown','info','Windows updates','Could not read the update history.'));
 if(raw.cfa===1)out.push(item('cfa','ok','info','Ransomware protection','Controlled folder access is on.'));
 else if(raw.cfa===0)out.push(item('cfa','fix','low','Ransomware protection (Controlled folder access) is off','Turning it on stops unknown programs from changing your documents.','Windows Security → Virus & threat protection → Ransomware protection → Controlled folder access On. Allow Node.js and Docker if they are blocked.'));
 const listen=Array.isArray(raw.listen)?raw.listen:raw.listen?[raw.listen]:[];const seen=new Set();
 for(const l of listen){const r=RISKY_PORTS[l.port];if(!r||isLoopback(l.addr))continue;const k=l.port;if(seen.has(k))continue;seen.add(k);
  out.push(item('port-'+l.port,'fix',r.severity,r.name+' is reachable from other computers (port '+l.port+')',r.plain,r.fix,'Listening on '+l.addr+':'+l.port+(l.process?' ('+clip(l.process,40)+')':'')))}
 if(listen.length&&!seen.size)out.push(item('ports','ok','info','Network exposure','No database, AI or remote-control service is open to other computers.'));
 return out;
}
/** Docker containers published on every interface. */
export function assessDocker(psText){
 const out=[];if(psText==null)return out;
 for(const line of String(psText).split('\n')){let c;try{c=JSON.parse(line)}catch{continue}
  const ports=String(c.Ports||'');const open=[...ports.matchAll(/(0\.0\.0\.0|\[?::\]?):(\d+)->(\d+)\/tcp/g)].map(m=>Number(m[2]));
  const uniq=[...new Set(open)];if(!uniq.length)continue;
  const risky=uniq.map(p=>RISKY_PORTS[p]).find(Boolean);
  out.push(item('docker-'+clip(c.Names,40),'fix',risky?risky.severity:'medium','Container "'+clip(c.Names,40)+'" is open to your network (port '+uniq.join(', ')+')',
   (risky?risky.plain+' ':'')+'Docker publishes on every network interface unless told otherwise.','Recreate it with -p 127.0.0.1:'+uniq[0]+':… (Workbench apps already do this), or stop it if you do not need it.',clip(ports,160)))}
 if(!out.length)out.push(item('docker','ok','info','Docker containers','No container is published to other computers.'));
 return out;
}
export function assessRuntime({nodeVersion=process.versions.node,host='127.0.0.1'}={}){
 const major=Number(String(nodeVersion).split('.')[0]);const out=[];
 if(major%2===0&&major>=22)out.push(item('node','ok','info','Node.js','Node.js '+nodeVersion+' is a supported long-term release.'));
 else out.push(item('node','fix',major%2===1?'low':'medium','Node.js '+nodeVersion+(major%2===1?' is not a long-term support release':' no longer gets security fixes'),'The Workbench runs on Node.js; old versions have known security holes.','Install the current LTS from nodejs.org, then restart the Workbench.'));
 out.push(isLoopback(host)?item('workbench-bind','ok','info','Workbench network','The Workbench only listens on this PC ('+host+').'):item('workbench-bind','fix','high','The Workbench listens on '+host,'Other computers could reach the sign-in page.','Set it back to 127.0.0.1.'));
 return out;
}
export function summarise(checks){
 const fix=checks.filter(c=>c.status==='fix');const rank={critical:4,high:3,medium:2,low:1,info:0};
 fix.sort((a,b)=>rank[b.severity]-rank[a.severity]);
 const worst=fix[0]?.severity||null;
 return {total:checks.length,ok:checks.filter(c=>c.status==='ok').length,toFix:fix.length,unknown:checks.filter(c=>c.status==='unknown').length,worst,
  grade:!fix.length?'A':worst==='critical'?'F':worst==='high'?'D':worst==='medium'?'C':'B'};
}
/** Runs every check. exec(cmd,args,{timeout}) → {status,stdout}. */
export async function checkPosture({exec,platform=process.platform,now=Date.now(),host='127.0.0.1',nodeVersion=process.versions.node}={}){
 let checks=[];let windows=null;
 if(platform==='win32'){
  const r=await exec('powershell.exe',['-NoProfile','-NonInteractive','-Command',POSTURE_SCRIPT],{timeout:25000}).catch(()=>null);
  if(r&&r.status===0){try{windows=JSON.parse(String(r.stdout).trim().split('\n').filter(Boolean).at(-1))}catch{windows=null}}
  checks.push(...assessWindows(windows,{now}));
 }else checks.push(item('windows','unknown','info','Windows security settings','Only checked when the Workbench runs on Windows.'));
 const d=await exec('docker',['ps','--format','{{json .}}'],{timeout:8000}).catch(()=>null);
 if(d&&d.status===0)checks.push(...assessDocker(d.stdout));else checks.push(item('docker','unknown','info','Docker containers','Docker is not running, so containers were not checked.'));
 checks.push(...assessRuntime({nodeVersion,host}));
 const sum=summarise(checks);const rank={critical:4,high:3,medium:2,low:1,info:0};
 checks.sort((a,b)=>({fix:0,unknown:2,ok:1}[a.status]-{fix:0,unknown:2,ok:1}[b.status])||rank[b.severity]-rank[a.severity]);
 return {checkedAt:new Date(now).toISOString(),summary:sum,checks,raw:{windows:!!windows,defender:windows?.defender||null,bitlocker:windows?.bitlocker??null,cfa:windows?.cfa??null,lastUpdate:windows?.lastUpdate||null,os:clip(windows?.os,80)||null}};
}
