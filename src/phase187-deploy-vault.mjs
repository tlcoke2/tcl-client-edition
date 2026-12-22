/** TCL v0.198.0 — Phase 187: deployment credential vault.
 * GitHub, Railway and Cloudflare tokens live in the Windows CurrentUser DPAPI
 * vault (same mechanism as the AI keys). A token is typed into a hidden
 * PowerShell prompt, never passed on the command line, never returned to the
 * browser, never written to logs, evidence or exported repositories.
 * A TCL_<SERVICE>_TOKEN process variable may be used temporarily (tests, CI).
 */
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {dpapiReadScript,dpapiStoreScript} from './phase150-ai-providers.mjs';

const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
export const SERVICES=Object.freeze({
 github:{label:'GitHub fine-grained personal access token',env:'TCL_GITHUB_TOKEN',file:'github-token.dpapi',context:'TCL_GITHUB_TOKEN_DPAPI_V1',
  pattern:/^github_pat_[A-Za-z0-9_]{40,255}$/,ps:'^github_pat_[A-Za-z0-9_]{40,255}$',
  guidance:'Create a fine-grained token limited to the one repository: Contents (read/write), Pull requests (read/write), Commit statuses (read/write), Workflows (read/write), Checks (read), Metadata (read). Administration (read/write) only if you want TCL to create the repository or protect the main branch.'},
 railway:{label:'Railway workspace token',env:'TCL_RAILWAY_TOKEN',file:'railway-token.dpapi',context:'TCL_RAILWAY_TOKEN_DPAPI_V1',
  pattern:/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,ps:'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
  guidance:'Create a workspace token (Account → Tokens) for the workspace that owns the project. Project tokens are limited to one environment and cannot promote staging to production.'},
 cloudflare:{label:'Cloudflare API token',env:'TCL_CLOUDFLARE_TOKEN',file:'cloudflare-token.dpapi',context:'TCL_CLOUDFLARE_TOKEN_DPAPI_V1',
  pattern:/^[A-Za-z0-9_-]{40,200}$/,ps:'^[A-Za-z0-9_-]{40,200}$',
  guidance:'Create a custom API token with Zone → DNS → Edit and Zone → Zone → Read, limited to the specific zone(s). Do not use the Global API Key.'}
});
export const CLASSIC_GITHUB=/^gh[pousr]_[A-Za-z0-9]{20,}$/;

function vaultFile(privateDir,service,namespace='default'){
 const s=SERVICES[service];if(!s)throw hold('Unknown deployment service.',400);
 const base=path.resolve(privateDir);
 for(const c of [base,path.join(base,'credentials')])if(fs.existsSync(c)&&fs.lstatSync(c).isSymbolicLink())throw hold('Credential directory link HOLD.');
 if(!/^[a-z][a-z0-9-]{2,31}$/.test(namespace))throw hold('Invalid credential namespace.',400);
 // v0.222: each organisation has its own credential folder; the default organisation keeps the original location.
 const file=namespace==='default'?path.join(base,'credentials',s.file):path.join(base,'credentials','org-'+namespace,s.file);
 if(fs.existsSync(file)&&(!fs.lstatSync(file).isFile()||fs.lstatSync(file).isSymbolicLink()))throw hold('Credential file type HOLD.');
 return file;
}
/** Short, non-reversible label for audit records: proves which token was used without revealing it. */
export const tokenFingerprint=t=>t?'sha256:'+createHash('sha256').update('TCL-TOKEN-FP|'+t).digest('hex').slice(0,12):null;

export function openDeployVault(privateDir,{platform=process.platform,env=process.env,runner=spawnSync,namespace='default'}={}){
 function getToken(service){
  const s=SERVICES[service];if(!s)throw hold('Unknown deployment service.',400);
  const fromEnv=namespace==='default'?String(env[s.env]||'').trim():'';
  if(fromEnv){if(service==='github'&&CLASSIC_GITHUB.test(fromEnv))throw hold('Classic GitHub tokens are refused. Use a fine-grained token limited to one repository.');return s.pattern.test(fromEnv)?fromEnv:''}
  const file=vaultFile(privateDir,service,namespace);
  if(platform!=='win32'||!fs.existsSync(file))return '';
  const r=runner('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-Command',dpapiReadScript(s.context)],
   {encoding:'utf8',timeout:12000,maxBuffer:8192,windowsHide:true,env:{...env,TCL_VAULT_PATH:file}});
  const out=String(r.stdout||'');
  if(r.error||r.status!==0||!s.pattern.test(out))throw hold('Windows DPAPI vault HOLD for '+service+': unable to decrypt under this Windows account. Nothing was sent.');
  return out;
 }
 function status(){
  return Object.fromEntries(Object.entries(SERVICES).map(([id,s])=>{
   let configured=false,error=null,source='NONE',fingerprint=null;
   try{const file=vaultFile(privateDir,id,namespace);source=env[s.env]?'TEMPORARY_PROCESS_ENVIRONMENT':fs.existsSync(file)?'WINDOWS_CURRENT_USER_DPAPI':'NONE';const t=getToken(id);configured=!!t;fingerprint=tokenFingerprint(t)}
   catch(e){error=String(e.message).slice(0,180)}
   return [id,{label:s.label,configured,source,fingerprint,error,guidance:s.guidance,command:'node Manage-TCL-Deploy-Keys.mjs '+id+' store'+(namespace==='default'?'':' --org '+namespace)}];
  }));
 }
 return {getToken,status};
}

export function runDeployVaultCli(privateDir,service,action,{platform=process.platform,env=process.env,runner=spawnSync,namespace='default'}={}){
 const s=SERVICES[service];if(!s)throw Error('Select a service: github, railway or cloudflare.');
 if(!['store','status','remove'].includes(action))throw Error('Select store, status or remove.');
 if(action==='status'){const st=openDeployVault(privateDir,{platform,env,runner,namespace}).status()[service];return {service,configured:st.configured,source:st.source,fingerprint:st.fingerprint,error:st.error,guidance:st.guidance}}
 if(platform!=='win32')throw Error('The DPAPI credential vault requires Windows. Use a temporary '+s.env+' variable instead.');
 const file=vaultFile(privateDir,service,namespace);fs.mkdirSync(path.dirname(file),{recursive:true,mode:0o700});
 if(action==='remove'){if(!fs.existsSync(file))return {status:'NOT_PRESENT'};fs.unlinkSync(file);return {status:'ENCRYPTED_TOKEN_REMOVED',reminder:'Also revoke the token at the provider if it may be compromised.'}}
 console.log(s.guidance);
 const r=runner('powershell.exe',['-NoLogo','-NoProfile','-Command',dpapiStoreScript(s.context,s.label,s.ps)],{stdio:'inherit',env:{...env,TCL_VAULT_PATH:file},windowsHide:false});
 if(r.error||r.status!==0)throw Error('Vault setup not completed. Nothing changed.');
 return {status:'STORED',note:'Restart the Workbench to use the protected token.'};
}
