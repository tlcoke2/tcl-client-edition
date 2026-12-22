/** TCL Phase 70 — Windows CurrentUser DPAPI-backed optional API credential.
 * Secrets never appear in argv, source, browser, logs or exported evidence.
 * The env var retains precedence for temporary session-only operation.
 */
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';

const KEY_PATTERN=/^sk-[\w-]{15,}$/;
const CONTEXT='TCL_OPENAI_API_DPAPI_V1';
const filename='openai-key.dpapi';
function vaultFile(privateDir){
 const base=path.resolve(privateDir);
 if(fs.existsSync(base) && fs.lstatSync(base).isSymbolicLink())throw Error('Vault directory link HOLD.');
 const dir=path.join(base,'credentials');
 if(fs.existsSync(dir) && fs.lstatSync(dir).isSymbolicLink())throw Error('Vault credential directory link HOLD.');
 const file=path.join(dir,filename);
 if(fs.existsSync(file) && (!fs.lstatSync(file).isFile()||fs.lstatSync(file).isSymbolicLink()))throw Error('Vault credential file type HOLD.');
 return file;
}
// No API credentials are interpolated into PowerShell source or process args.
export const READ_PS=`$ErrorActionPreference='Stop';
  $p=$env:TCL_VAULT_PATH;
  if(-not [IO.File]::Exists($p)){exit 3};
  $cipher=[IO.File]::ReadAllBytes($p);
  $entropy=[Text.Encoding]::UTF8.GetBytes('${CONTEXT}');
  $raw=[Security.Cryptography.ProtectedData]::Unprotect($cipher,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser);
  try { [Console]::Out.Write([Text.Encoding]::UTF8.GetString($raw)) }
  finally { [Array]::Clear($raw,0,$raw.Length) }`;
export const STORE_PS=`$ErrorActionPreference='Stop';
  $p=$env:TCL_VAULT_PATH;
  if([IO.File]::Exists($p)) {
    $ack=Read-Host 'An encrypted key exists. Type REPLACE to overwrite';
    if($ack -cne 'REPLACE') { Write-Host 'No change made.'; exit 3 }
  }
  $secret=Read-Host 'Paste OpenAI project API key (hidden)' -AsSecureString;
  $ptr=[IntPtr]::Zero;$bytes=$null;
  try {
    $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret);
    $plain=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr);
    if($plain -cnotmatch '^sk-[A-Za-z0-9_-]{15,}$') { throw 'Invalid OpenAI API key format' }
    $bytes=[Text.Encoding]::UTF8.GetBytes($plain);
    $plain=$null;
    $entropy=[Text.Encoding]::UTF8.GetBytes('${CONTEXT}');
    $cipher=[Security.Cryptography.ProtectedData]::Protect($bytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser);
    $dir=[IO.Path]::GetDirectoryName($p);[IO.Directory]::CreateDirectory($dir)|Out-Null;
    $temp=$p+'.tmp-'+[Guid]::NewGuid().ToString('N');
    try{[IO.File]::WriteAllBytes($temp,$cipher);[IO.File]::Move($temp,$p,$true)} finally {if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
    Write-Host 'PASS: Encrypted CurrentUser key stored. No plaintext key file created.'
  } finally {
    if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)}
    if($null -ne $bytes){[Array]::Clear($bytes,0,$bytes.Length)}
  }`;
// Windows PowerShell 5.1 lacks File.Move(old,new,overwrite); use verified backup/restore move.
export const STORE_PS_COMPAT=STORE_PS.replace('[IO.File]::Move($temp,$p,$true)',"if([IO.File]::Exists($p)){[IO.File]::Replace($temp,$p,$null)}else{[IO.File]::Move($temp,$p)}");

export function openSecureApiVault(privateDir,{platform=process.platform,env=process.env,runner=spawnSync}={}){
 const file=vaultFile(privateDir);
 function getKey(){
   if(env.TCL_OPENAI_API_KEY){return KEY_PATTERN.test(String(env.TCL_OPENAI_API_KEY).trim())?String(env.TCL_OPENAI_API_KEY).trim():'';}
   if(platform!=='win32'||!fs.existsSync(file))return '';
   const proc=runner('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-Command',READ_PS],{encoding:'utf8',timeout:12000,maxBuffer:8192,windowsHide:true,env:{...env,TCL_VAULT_PATH:file}});
   if(proc.error||proc.status!==0||!KEY_PATTERN.test(String(proc.stdout||'')))throw Error('Windows DPAPI vault HOLD: unable to decrypt under the current Windows account. No cloud request sent.');
   return String(proc.stdout);
 }
 function status(){
  const fromEnv=!!env.TCL_OPENAI_API_KEY,hasVault=fs.existsSync(file);
  return {credentialSource:fromEnv?'TEMPORARY_PROCESS_ENVIRONMENT':hasVault?'WINDOWS_CURRENT_USER_DPAPI':'NONE',vaultPresent:hasVault,configured:!!getKey(),platformSupported:platform==='win32',note:'Key is never returned to browser. Vault is Windows-user-bound; backups are not portable.'};
 }
 return {getKey,status,file};
}
export function runVaultCli(privateDir,action,{platform=process.platform,env=process.env,runner=spawnSync}={}){
 if(platform!=='win32')throw Error('Windows DPAPI credential manager requires Windows 11.');
 if(!['store','status','remove'].includes(action))throw Error('Select store, status or remove.');
 const file=vaultFile(privateDir);
 if(action==='status')return openSecureApiVault(privateDir,{platform,env,runner}).status();
 if(action==='remove'){
  if(!fs.existsSync(file))return {status:'NOT_PRESENT'};
  fs.unlinkSync(file);return {status:'ENCRYPTED_VAULT_REMOVED',reminder:'Revoke the API key separately in the OpenAI dashboard if it was compromised.'};
 }
 const result=runner('powershell.exe',['-NoLogo','-NoProfile','-Command',STORE_PS_COMPAT],{stdio:'inherit',env:{...env,TCL_VAULT_PATH:file},windowsHide:false});
 if(result.error||result.status!==0)throw Error('Vault setup not completed. Existing application configuration unchanged.');
 return {status:'STORED',note:'Restart Node backend from your normal account to use the protected key.'};
}
