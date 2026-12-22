/** TCL v0.150.0 — Phases 145–150: AI provider gateway for the Build & Ship Studio.
 *
 * - LOCAL (Ollama on 127.0.0.1) is the default and needs no credential.
 * - CLOUD (Anthropic Claude, OpenAI) is OFF unless the owner (1) stores a key in
 *   the Windows CurrentUser DPAPI vault or a temporary process variable, and
 *   (2) approves a digest-bound plan that discloses the exact outbound payload.
 * - Keys are never returned to the browser, logged, written to evidence or
 *   placed in process arguments. Cloud is NEVER a silent fallback for local.
 * - Model output is treated as untrusted DATA and validated by the caller.
 */
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import http from 'node:http';

/** v0.174.1: local generation limits. A large local model on a desktop can need well over 5 minutes per batch. */
export const LOCAL_DEADLINE_MS=45*60_000;   // whole reply
export const LOCAL_IDLE_MS=15*60_000;       // nothing received at all (model load + prompt evaluation, or a stall)
const tagged=(msg,extra)=>Object.assign(new Error(msg),extra);
/** Parses an Ollama /api/chat reply (NDJSON chunks or one JSON object) and watches the generated text:
 *  - complete: the top-level JSON object has closed → the caller can stop immediately (small models in JSON
 *    mode often keep emitting whitespace until num_predict, which on a CPU can take most of an hour);
 *  - runaway: thousands of whitespace characters or the same text repeated → abort within seconds. */
export function ollamaReader({earlyStop=true}={}){
 let content='',last=null,chunks=0,depth=0,started=false,inStr=false,esc=false,complete=false,ws=0;
 function watch(t){
  for(const ch of t){
   if(complete)break;
   if(/\s/.test(ch)){ws++;}else ws=0;
   if(inStr){if(esc)esc=false;else if(ch==='\\')esc=true;else if(ch==='"')inStr=false;continue}
   if(ch==='"'){if(started)inStr=true;continue}
   if(ch==='{'){depth++;started=true}else if(ch==='}'&&started){depth--;if(depth===0)complete=true}
  }
  if(!complete&&ws>1500)throw tagged('runaway',{runaway:'whitespace'});
  if(!complete&&content.length>6000&&content.length%1000<t.length+1){const tail=content.slice(-1200),unit=tail.slice(-120);if(unit.trim().length>20&&tail.split(unit).length-1>=6)throw tagged('runaway',{runaway:'repetition'})}
 }
 return {line(l){if(!l.trim())return;let o;try{o=JSON.parse(l)}catch{throw tagged('malformed',{malformed:true})}
   if(o.error)throw tagged(String(o.error),{ollamaError:String(o.error)});
   if(o.message?.content){chunks++;if(!complete){content+=o.message.content;watch(o.message.content)}}
   if(o.done!==false)last=o},
  get complete(){return earlyStop&&complete},get tokens(){return chunks},
  result(){if(earlyStop&&complete&&!last)return {done:true,done_reason:'stop',early:true,message:{role:'assistant',content},prompt_eval_count:null,eval_count:chunks};
   if(!last)throw tagged('incomplete',{incomplete:true});return {...last,message:{role:'assistant',content}}}};
}
/** Streams Ollama /api/chat over node:http. Unlike fetch, this has no hidden 5-minute wait-for-headers limit,
 * and the idle timer resets on every streamed token. */
export function ollamaChatHttp(body,{signal,idleMs=LOCAL_IDLE_MS,host='127.0.0.1',port=11434,earlyStop=true,onProgress=null,progressMs=15_000}={}){
 return new Promise((resolve,reject)=>{
  const reader=ollamaReader({earlyStop});let buf='',settled=false,req;const t0=Date.now();let lastProgress=t0;
  const finish=(err,val)=>{if(settled)return;settled=true;signal?.removeEventListener('abort',onAbort);if(err){reject(err);req?.destroy()}else{resolve(val);req?.destroy()}};
  const onAbort=()=>finish(tagged('deadline',{deadline:true}));
  req=http.request({host,port,path:'/api/chat',method:'POST',headers:{'Content-Type':'application/json'}},res=>{
   res.on('error',e=>finish(e));
   if(res.statusCode!==200){let t='';res.setEncoding('utf8');res.on('data',c=>{if(t.length<2000)t+=c});res.on('end',()=>{let m='';try{m=JSON.parse(t).error||''}catch{}finish(tagged('HTTP '+res.statusCode,{httpStatus:res.statusCode,ollamaError:m}))});return}
   res.setEncoding('utf8');
   res.on('data',c=>{if(settled)return;buf+=c;let i;try{while((i=buf.indexOf('\n'))>=0){reader.line(buf.slice(0,i));buf=buf.slice(i+1);if(reader.complete)return finish(null,reader.result())}}catch(e){return finish(e)}
    if(onProgress&&Date.now()-lastProgress>=progressMs){lastProgress=Date.now();try{onProgress({tokens:reader.tokens,ms:lastProgress-t0})}catch{}}});
   res.on('end',()=>{if(settled)return;try{reader.line(buf);finish(null,reader.result())}catch(e){finish(e)}});
  });
  req.on('error',e=>finish(e));
  req.setTimeout(idleMs,()=>finish(tagged('idle',{idle:true})));
  if(signal){if(signal.aborted)return onAbort();signal.addEventListener('abort',onAbort,{once:true})}
  req.end(JSON.stringify(body));
 });
}
export const estimateTokens=t=>Math.ceil(String(t||'').length/3.2);
/** Context window for a local request: prompt + output + margin, rounded up to 2K, between 4K and the cap (≤32K). */
export function localContext({system='',user='',predict=4000,cap=32768}){
 const need=estimateTokens(system)+estimateTokens(user)+predict+512;
 return Math.max(4096,Math.min(Math.min(32768,Number(cap)||32768),Math.ceil(need/2048)*2048));
}
function localFailure(e,model){
 const tail=' No cloud fallback used.';
 if(e.code==='ECONNREFUSED'||e.cause?.code==='ECONNREFUSED')return 'Local Ollama is not running on 127.0.0.1:11434. Start Ollama and retry.'+tail;
 if(e.idle)return 'Local Ollama sent nothing for '+Math.round(LOCAL_IDLE_MS/60000)+' minutes while running '+model+'. The model may be too large for this computer\'s memory or GPU. Try a smaller model, close other heavy apps, or route this task to Claude.'+tail;
 if(e.deadline||e.name==='TimeoutError'||e.name==='AbortError')return 'Local Ollama did not finish within '+Math.round(LOCAL_DEADLINE_MS/60000)+' minutes ('+model+'). Try a smaller or faster model, or route this task to Claude.'+tail;
 if(e.httpStatus===404)return 'Local Ollama does not have model '+model+'. Run: ollama pull '+model+tail;
 if(e.httpStatus)return 'Local Ollama returned HTTP '+e.httpStatus+(e.ollamaError?': '+String(e.ollamaError).slice(0,200):'')+'.';
 if(e.ollamaError)return 'Local Ollama error: '+e.ollamaError.slice(0,200)+tail;
 if(e.malformed)return 'Local Ollama returned malformed JSON.';
 if(e.runaway)return 'Local model '+model+' got stuck '+(e.runaway==='whitespace'?'emitting blank output':'repeating itself')+' and was stopped early. Retry, or use the Template build / a different model.'+tail;
 if(e.incomplete)return 'Local Ollama ended the reply before it was complete (it may have restarted or run out of memory). Retry, or try a smaller model.'+tail;
 return 'Local Ollama connection failed ('+String(e.code||e.cause?.code||e.message||'unknown').slice(0,80)+'). Start Ollama and retry.'+tail;
}

const sha=t=>createHash('sha256').update(t).digest('hex');
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const holdBase=hold;

export const PROVIDERS=Object.freeze({
 ollama:{label:'Local · Ollama (this computer)',cloud:false},
 anthropic:{label:'Cloud · Anthropic Claude API',cloud:true,
  endpoint:'https://api.anthropic.com/v1/messages',
  models:['claude-sonnet-5-5','claude-opus-5-5','claude-haiku-5-5'],
  keyPattern:/^sk-ant-[A-Za-z0-9_-]{20,}$/,env:'TCL_ANTHROPIC_API_KEY',
  vault:{file:'anthropic-key.dpapi',context:'TCL_ANTHROPIC_API_DPAPI_V1',label:'Anthropic Claude API key'}},
 openai:{label:'Cloud · OpenAI API',cloud:true,
  endpoint:'https://api.openai.com/v1/responses',
  models:['gpt-6.2-sol','gpt-6.1-sol','gpt-6-astra'],
  keyPattern:/^sk-(?!ant-)[A-Za-z0-9_-]{15,}$/,env:'TCL_OPENAI_API_KEY',
  // Shares the v0.72 vault file and DPAPI context, so an existing key keeps working.
  vault:{file:'openai-key.dpapi',context:'TCL_OPENAI_API_DPAPI_V1',label:'OpenAI project API key'}}
});
export const CLOUD_DAILY_CALL_LIMIT=40;
const MAX_OUTPUT_TOKENS=16000;
let LOCAL_KEEP_ALIVE=process.env.TCL_OLLAMA_KEEP_ALIVE||'30m';
/** v0.294: how long a local model stays in memory after use (Cleanup Center → Speed). */
export function setLocalKeepAlive(v){if(/^(?:0|[1-9]\d{0,3}[mh])$/.test(String(v)))LOCAL_KEEP_ALIVE=String(v);return LOCAL_KEEP_ALIVE}
const ANTHROPIC_MAX_TOKENS=128000; // v0.222.5: the models' full output limit — thinking + answer share it on Claude 5.x
// v0.222.5: writing code from an approved architecture needs little deliberation; low effort thinks far less
// (faster, cheaper, leaves room for the files). Repairs keep medium effort.
const ANTHROPIC_EFFORT_BY_TASK={generate:'low',repair:'medium',escalate:'medium'};
/** Reads a Messages API SSE stream into {content,stop_reason,usage}. */
async function readAnthropicStream(response,onProgress){
 const reader=response.body.getReader();const dec=new TextDecoder();let buf='',text='',stop=null,usage={},error=null,chars=0,thinking=false;const t0=Date.now();let last=t0;
 const handle=ev=>{
  if(ev.type==='message_start')usage={...usage,...(ev.message?.usage||{})};
  else if(ev.type==='content_block_delta'&&ev.delta?.type==='text_delta'){text+=ev.delta.text;chars+=ev.delta.text.length}
  else if(ev.type==='content_block_start'&&ev.content_block?.type==='thinking')thinking=true;
  else if(ev.type==='content_block_start'&&ev.content_block?.type==='text')thinking=false;
  else if(ev.type==='message_delta'){stop=ev.delta?.stop_reason??stop;usage={...usage,...(ev.usage||{})}}
  else if(ev.type==='error')error=ev.error||{message:'stream error'};
 };
 for(;;){const {value,done}=await reader.read();if(done)break;buf+=dec.decode(value,{stream:true});
  let i;while((i=buf.indexOf('\n\n'))>=0){const block=buf.slice(0,i);buf=buf.slice(i+2);
   const d=block.split('\n').filter(l=>l.startsWith('data:')).map(l=>l.slice(5).trim()).join('');if(!d)continue;
   try{handle(JSON.parse(d))}catch{}}
  if(onProgress&&Date.now()-last>=15_000){last=Date.now();try{onProgress({tokens:Math.round(chars/4),ms:last-t0,thinking:thinking&&!chars})}catch{}}}
 return {content:[{type:'text',text}],stop_reason:stop,usage,error};
}

/** Conservative outbound secret screen. A HOLD here means nothing is sent.
 * v0.222.3: "ASSIGNED_SECRET" no longer fires on ordinary application code such as
 * `password: e.target.value`, `secret: process.env.SESSION_SECRET` or test fixtures like
 * 'wrong-password-123' — that made every cloud build of an app with sign-in impossible.
 * It still fires on pasted credentials (`password = hunter2hunter`), .env-style lines with real
 * values, and random-looking quoted literals assigned to secret-named fields. */
const SECRET_NAME=/\b(?:[A-Za-z0-9]*_)?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b/i;
const ASSIGN=/\b((?:[A-Za-z0-9]*_)?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret))\s*[:=]\s*(?:(["'`])([^"'`\r\n]{1,200}?)\2|([^\s"'`<>;,){}\]]{1,200}))/gi;
const PLACEHOLDER=/example|change[-_ ]?me|replace|your[-_ ]?|placeholder|dummy|sample|test|wrong|invalid|redacted|secret[-_]?here|password[-_]?here|not[-_ ]?a[-_ ]?secret|xxx|\*\*\*|\.\.\.|<|\$\{|\{\{|%s|null|undefined|none|true|false/i;
const entropy=v=>{const f={};for(const c of v)f[c]=(f[c]||0)+1;return Object.values(f).reduce((h,n)=>h-(n/v.length)*Math.log2(n/v.length),0)};
const passphrase=v=>v.split(/[-_ .]+/).filter(w=>/^[A-Za-z]{3,}$/.test(w)).length>=2;
function secretValue(v,quoted,line,name=''){
 if(PLACEHOLDER.test(v))return false;
 // keys and tokens written as literals are almost always real; passwords in code are usually test fixtures
 if(quoted&&/key|token|client/i.test(name))return v.length>=8&&!/\s/.test(v)&&/[A-Za-z]/.test(v)&&/\d/.test(v)&&!passphrase(v);
 if(quoted)return v.length>=16&&!/\s/.test(v)&&!passphrase(v)&&entropy(v)>=3.6&&/[A-Za-z]/.test(v)&&/[^A-Za-z]/.test(v);
 if(/^[A-Za-z_$][\w$]*(?:[.(\[]|$)/.test(v)&&!/\d/.test(v))return false;         // code: identifiers, member access, calls
 if(/^[A-Za-z_$][\w$]*[.(\[]/.test(v))return false;
 if(/^\s*[A-Z0-9_]+\s*=/.test(line))return v.length>=8;                         // .env style KEY=value
 return v.length>=8&&/[A-Za-z]/.test(v)&&/[^A-Za-z]/.test(v);                     // prose: "password = hunter2hunter"
}
const mask=v=>v.length<=6?'…':v.slice(0,2)+'…'+v.slice(-2);
export function outboundSecretDetails(text){
 // payloads often carry source as JSON strings: undo \" and \n escapes so quoting is seen as in the file
 const s=String(text||'').replace(/\\r\\n|\\n/g,'\n').replace(/\\(["'`])/g,'$1');const out=[];
 const rules=[
  ['PRIVATE_KEY',/-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['PROVIDER_KEY',/\b(?:sk-(?:ant-|proj-)?|ghp_|gho_|github_pat_|xox[bpas]-|AKIA)[A-Za-z0-9_-]{12,}/],
  ['BEARER_TOKEN',/\bBearer\s+[A-Za-z0-9._~+/-]{16,}/],
  ['US_SSN',/\b\d{3}-\d{2}-\d{4}\b/],
  ['CARD_NUMBER',/\b(?:\d[ -]?){15,16}\b/]
 ];
 for(const [code,re] of rules){const m=s.match(re);if(m)out.push({code,hint:mask(m[0])})}
 for(const m of s.matchAll(ASSIGN)){
  const quoted=!!m[2],v=quoted?m[3]:m[4];if(!v)continue;
  const ls=s.lastIndexOf('\n',m.index)+1,line=s.slice(ls,s.indexOf('\n',m.index)<0?undefined:s.indexOf('\n',m.index));
  if(secretValue(v,quoted,line,m[1])){out.push({code:'ASSIGNED_SECRET',hint:m[1]+(quoted?": '"+mask(v)+"'":' = '+mask(v))});break}
 }
 return out;
}
export function outboundSecretFindings(text){return [...new Set(outboundSecretDetails(text).map(d=>d.code))]}
export function secretHoldMessage(text,to){const d=outboundSecretDetails(text);
 return 'Outbound secret screen HOLD ('+[...new Set(d.map(x=>x.code))].join(', ')+'): found '+d.map(x=>x.hint).join('; ')+'. Nothing was sent'+(to?' to '+to:'')+'. Remove the credential from the brief, specification or files (keep real secrets in the deploy vault or environment variables) and try again.'}

// ---- Windows DPAPI vault (CurrentUser scope), parameterised per provider ----
function vaultPath(privateDir,provider){
 const p=PROVIDERS[provider];if(!p?.vault)throw hold('Provider has no credential vault.',400);
 const base=path.resolve(privateDir);
 for(const candidate of [base,path.join(base,'credentials')])
  if(fs.existsSync(candidate)&&fs.lstatSync(candidate).isSymbolicLink())throw hold('Credential directory link HOLD.');
 const file=path.join(base,'credentials',p.vault.file);
 if(fs.existsSync(file)&&(!fs.lstatSync(file).isFile()||fs.lstatSync(file).isSymbolicLink()))throw hold('Credential file type HOLD.');
 return file;
}
// Context strings are fixed constants (never user input); the secret itself is
// only ever read from a hidden prompt inside PowerShell and never crosses argv.
const readScript=ctx=>`$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;$p=$env:TCL_VAULT_PATH;if(-not [IO.File]::Exists($p)){exit 3};
$c=[IO.File]::ReadAllBytes($p);$e=[Text.Encoding]::UTF8.GetBytes('${ctx}');
$r=[Security.Cryptography.ProtectedData]::Unprotect($c,$e,[Security.Cryptography.DataProtectionScope]::CurrentUser);
try{[Console]::Out.Write([Text.Encoding]::UTF8.GetString($r))}finally{[Array]::Clear($r,0,$r.Length)}`;
const storeScript=(ctx,label,regex)=>`$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;$p=$env:TCL_VAULT_PATH;
if([IO.File]::Exists($p)){$a=Read-Host 'An encrypted key exists. Type REPLACE to overwrite';if($a -cne 'REPLACE'){Write-Host 'No change made.';exit 3}}
$s=Read-Host 'Paste ${label} (hidden)' -AsSecureString;$ptr=[IntPtr]::Zero;$b=$null;
try{$ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s);$plain=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr);
if($plain -cnotmatch '${regex}'){throw 'Invalid key format'};$b=[Text.Encoding]::UTF8.GetBytes($plain);$plain=$null;
$e=[Text.Encoding]::UTF8.GetBytes('${ctx}');$c=[Security.Cryptography.ProtectedData]::Protect($b,$e,[Security.Cryptography.DataProtectionScope]::CurrentUser);
$d=[IO.Path]::GetDirectoryName($p);[IO.Directory]::CreateDirectory($d)|Out-Null;$t=$p+'.tmp-'+[Guid]::NewGuid().ToString('N');
try{[IO.File]::WriteAllBytes($t,$c);if([IO.File]::Exists($p)){[IO.File]::Replace($t,$p,$null)}else{[IO.File]::Move($t,$p)}}finally{if([IO.File]::Exists($t)){[IO.File]::Delete($t)}}
Write-Host 'PASS: Encrypted CurrentUser key stored. No plaintext key file created.'}
finally{if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)};if($null -ne $b){[Array]::Clear($b,0,$b.Length)}}`;
// v0.198: shared with the deployment-token vault (phase187); constants only, never user input.
export {readScript as dpapiReadScript,storeScript as dpapiStoreScript};
const PS_REGEX={anthropic:'^sk-ant-[A-Za-z0-9_-]{20,}$',openai:'^sk-[A-Za-z0-9_-]{15,}$'};

export function openProviderVault(privateDir,{platform=process.platform,env=process.env,runner=spawnSync}={}){
 function getKey(provider){
  const p=PROVIDERS[provider];if(!p?.cloud)return '';
  const fromEnv=String(env[p.env]||'').trim();
  if(fromEnv)return p.keyPattern.test(fromEnv)?fromEnv:'';
  const file=vaultPath(privateDir,provider);
  if(platform!=='win32'||!fs.existsSync(file))return '';
  const r=runner('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-Command',readScript(p.vault.context)],
   {encoding:'utf8',timeout:12000,maxBuffer:8192,windowsHide:true,env:{...env,TCL_VAULT_PATH:file}});
  const out=String(r.stdout||'');
  if(r.error||r.status!==0||!p.keyPattern.test(out))throw hold('Windows DPAPI vault HOLD for '+provider+': unable to decrypt under this Windows account. No cloud request sent.');
  return out;
 }
 function status(){
  return Object.fromEntries(Object.entries(PROVIDERS).filter(([,p])=>p.cloud).map(([id,p])=>{
   let configured=false,error=null,file=null;
   // v0.222.1: a stored vault file counts as configured without decrypting it on every poll (one PowerShell start each on Windows).
   try{file=vaultPath(privateDir,id);const ev=String(env[p.env]||'').trim();configured=ev?p.keyPattern.test(ev):(platform==='win32'&&fs.existsSync(file))}catch(e){error=String(e.message).slice(0,160)}
   return [id,{configured,source:env[p.env]?'TEMPORARY_PROCESS_ENVIRONMENT':(file&&fs.existsSync(file))?'WINDOWS_CURRENT_USER_DPAPI':'NONE',error}];
  }));
 }
 return {getKey,status};
}
// v0.222.1: store a key pasted into the Workbench (localhost only). The key reaches PowerShell in its
// private process environment — never on the command line — and is written DPAPI-encrypted for this Windows account.
const stdinStoreScript=ctx=>`$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;$p=$env:TCL_VAULT_PATH;$b=$null;
try{$b=[Convert]::FromBase64String($env:TCL_KEY_IN);$e=[Text.Encoding]::UTF8.GetBytes('${ctx}');
$c=[Security.Cryptography.ProtectedData]::Protect($b,$e,[Security.Cryptography.DataProtectionScope]::CurrentUser);
$d=[IO.Path]::GetDirectoryName($p);[IO.Directory]::CreateDirectory($d)|Out-Null;$t=$p+'.tmp-'+[Guid]::NewGuid().ToString('N');
try{[IO.File]::WriteAllBytes($t,$c);if([IO.File]::Exists($p)){[IO.File]::Replace($t,$p,$null)}else{[IO.File]::Move($t,$p)}}finally{if([IO.File]::Exists($t)){[IO.File]::Delete($t)}}
[Console]::Out.Write('STORED')}finally{if($null -ne $b){[Array]::Clear($b,0,$b.Length)}}`;
export function storeProviderKey(privateDir,provider,key,{platform=process.platform,env=process.env,runner=spawnSync}={}){
 const p=PROVIDERS[provider];if(!p?.cloud)throw hold('Choose Anthropic or OpenAI.',400);
 const k=String(key||'').trim();
 if(!p.keyPattern.test(k))throw hold(provider==='anthropic'?'That does not look like an Anthropic API key (it starts with sk-ant-). Copy it again from the Claude Console.':'That does not look like an OpenAI API key (it starts with sk-).',400);
 if(platform!=='win32')throw hold('Saving keys from the Workbench needs Windows (the key is encrypted with Windows DPAPI). On other systems set '+p.env+' before starting.',400);
 const file=vaultPath(privateDir,provider);
 const r=runner('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-Command',stdinStoreScript(p.vault.context)],{encoding:'utf8',timeout:20000,maxBuffer:8192,windowsHide:true,env:{...env,TCL_VAULT_PATH:file,TCL_KEY_IN:Buffer.from(k).toString('base64')}});
 if(r.error||r.status!==0||!String(r.stdout||'').includes('STORED'))throw hold('Windows could not encrypt the key (DPAPI). Nothing was saved.');
 return {status:'STORED',provider,protection:'WINDOWS_CURRENT_USER_DPAPI'};
}
export function removeProviderKey(privateDir,provider){
 if(!PROVIDERS[provider]?.cloud)throw hold('Choose Anthropic or OpenAI.',400);
 const file=vaultPath(privateDir,provider);if(!fs.existsSync(file))return {status:'NOT_PRESENT'};fs.unlinkSync(file);
 return {status:'REMOVED',reminder:'If the key may have been exposed, also revoke it in the provider console.'};
}
/** Checks a key with a free, read-only call (list models). */
export async function testProviderKey(provider,key,{fetchFn=globalThis.fetch}={}){
 const p=PROVIDERS[provider];if(!p?.cloud)throw hold('Choose Anthropic or OpenAI.',400);if(!key)return {ok:false,detail:'No key is stored.'};
 let r;try{r=provider==='anthropic'
  ?await fetchFn('https://api.anthropic.com/v1/models?limit=20',{headers:{'x-api-key':key,'anthropic-version':'2023-06-01'},signal:AbortSignal.timeout(15000)})
  :await fetchFn('https://api.openai.com/v1/models',{headers:{authorization:'Bearer '+key},signal:AbortSignal.timeout(15000)})}
 catch{return {ok:false,detail:'Could not reach '+new URL(p.endpoint).host+' (check the internet connection or firewall).'}}
 if(r.status===401||r.status===403)return {ok:false,detail:'The provider rejected the key (HTTP '+r.status+'). Create a new key and save it again.'};
 if(!r.ok)return {ok:false,detail:'The provider answered HTTP '+r.status+'.'};
 let ids=[];try{const j=await r.json();ids=(j.data||[]).map(m=>m.id).filter(Boolean)}catch{}
 const missing=p.models.filter(m=>ids.length&&!ids.includes(m));
 return {ok:true,detail:'Key accepted by '+new URL(p.endpoint).host+'.'+(missing.length?' Not offered to this key: '+missing.join(', ')+'.':''),models:ids.slice(0,30)};
}
export function runProviderVaultCli(privateDir,provider,action,{platform=process.platform,env=process.env,runner=spawnSync}={}){
 if(!PROVIDERS[provider]?.cloud)throw Error('Select a cloud provider: anthropic or openai.');
 if(!['store','status','remove'].includes(action))throw Error('Select store, status or remove.');
 if(action==='status')return openProviderVault(privateDir,{platform,env,runner}).status()[provider];
 if(platform!=='win32')throw Error('The DPAPI credential vault requires Windows. Use a temporary '+PROVIDERS[provider].env+' variable instead.');
 const file=vaultPath(privateDir,provider);
 if(action==='remove'){if(!fs.existsSync(file))return {status:'NOT_PRESENT'};fs.unlinkSync(file);return {status:'ENCRYPTED_VAULT_REMOVED',reminder:'Revoke the key in the provider console if it may be compromised.'}}
 const p=PROVIDERS[provider];
 const r=runner('powershell.exe',['-NoLogo','-NoProfile','-Command',storeScript(p.vault.context,p.vault.label,PS_REGEX[provider])],{stdio:'inherit',env:{...env,TCL_VAULT_PATH:file},windowsHide:false});
 if(r.error||r.status!==0)throw Error('Vault setup not completed. Nothing changed.');
 return {status:'STORED',note:'Restart the Workbench to use the protected key.'};
}

// ---------------------------- Model invocation -------------------------------
/** v0.222.5: recovers the complete {"path","content"} objects from a JSON answer that was cut off. */
export function salvageFiles(text){
 const s=String(text||'');const files=[];const at=s.search(/"files"\s*:\s*\[/);if(at<0)return {files};
 let i=s.indexOf('[',at)+1;
 while(i<s.length){
  while(i<s.length&&/[\s,]/.test(s[i]))i++;if(s[i]!=='{')break;
  let depth=0,inStr=false,esc=false,j=i;
  for(;j<s.length;j++){const c=s[j];if(inStr){if(esc)esc=false;else if(c==='\\')esc=true;else if(c==='"')inStr=false;continue}
   if(c==='"')inStr=true;else if(c==='{')depth++;else if(c==='}'){depth--;if(depth===0)break}}
  if(j>=s.length)break;
  try{const o=JSON.parse(s.slice(i,j+1));if(typeof o?.path==='string'&&typeof o?.content==='string')files.push({path:o.path,content:o.content})}catch{}
  i=j+1;
 }
 return {files};
}
function extractJson(text){
 const s=String(text||'').trim();
 if(s.length>900_000)throw hold('Model output exceeds 900 KB. No files written.');
 try{return JSON.parse(s)}catch{}
 const fenced=s.match(/```(?:json)?\s*([\s\S]*?)```/);if(fenced){try{return JSON.parse(fenced[1])}catch{}}
 const first=s.indexOf('{'),last=s.lastIndexOf('}');
 if(first>=0&&last>first){try{return JSON.parse(s.slice(first,last+1))}catch{}}
 throw hold('The model did not return valid JSON. No files were written; retry or choose a stronger model.');
}

/** Returns the disclosure that the owner approves before a cloud call. */
export function describeDisclosure({provider,model,system,user}){
 const p=PROVIDERS[provider];if(!p)throw hold('Unknown AI provider.',400);
 const payload=String(system)+'\n'+String(user);
 return {provider,model,cloud:p.cloud,destination:p.cloud?new URL(p.endpoint).host:'127.0.0.1:11434',
  bytes:Buffer.byteLength(payload),payloadSha256:sha(payload),secretFindings:outboundSecretFindings(user),secretDetails:outboundSecretDetails(user)};
}

export function openAiGateway({vault,localModels,fetchFn=globalThis.fetch,ollamaPost=fetchFn===globalThis.fetch?ollamaChatHttp:null,usage={count:()=>0,record:()=>{}}}={}){
 async function availability(){
  let local=[];try{local=(await localModels()).filter(m=>!/:cloud$/i.test(m))}catch{}
  const cloud=vault?.status?.()||{};
  return {
   ollama:{label:PROVIDERS.ollama.label,configured:local.length>0,models:local,cloud:false},
   anthropic:{label:PROVIDERS.anthropic.label,configured:!!cloud.anthropic?.configured,models:PROVIDERS.anthropic.models,cloud:true,error:cloud.anthropic?.error||null},
   openai:{label:PROVIDERS.openai.label,configured:!!cloud.openai?.configured,models:PROVIDERS.openai.models,cloud:true,error:cloud.openai?.error||null},
   cloudCallsToday:usage.count(),cloudDailyLimit:CLOUD_DAILY_CALL_LIMIT
  };
 }
 async function validateChoice(provider,model){
  const p=PROVIDERS[provider];if(!p)throw hold('Unknown AI provider.',400);
  if(typeof model!=='string'||!/^[A-Za-z0-9_.:/-]{2,120}$/.test(model))throw hold('Invalid model name.',400);
  if(!p.cloud){
   if(/:cloud$/i.test(model))throw hold('Ollama :cloud models are remote. Choose a local model or an explicit cloud provider.',400);
   const installed=await localModels().catch(()=>[]);
   if(!installed.includes(model))throw hold('Local model '+model+' is not installed in Ollama. No cloud fallback is used.');
  }else{
   if(!p.models.includes(model))throw hold('Model is not on the approved list for '+provider+'.',400);
   if(!vault?.getKey(provider))throw hold(provider+' key is not configured. Open Build & Ship → Cloud AI keys and paste your key.');
  }
  return p;
 }
 async function generateJson({provider,model,system,user,signal,numCtx=16384,maxTokens=null,onProgress=null,task='generate'}){
  const p=await validateChoice(provider,model);
  {const deadline=AbortSignal.timeout(p.cloud?1_800_000:LOCAL_DEADLINE_MS); // streamed cloud calls may run up to 30 min
   signal=signal?AbortSignal.any([signal,deadline]):deadline} // v0.234.1: a Stop request aborts the call too
  if(p.cloud){
   const findings=outboundSecretFindings(user);
   if(findings.length)throw hold(secretHoldMessage(user,provider));
   if(usage.count()>=CLOUD_DAILY_CALL_LIMIT)throw hold('Daily cloud call limit reached ('+CLOUD_DAILY_CALL_LIMIT+'). Use local Ollama or try tomorrow.');
   const key=vault.getKey(provider);if(!key)throw hold(provider+' key is not configured. Open Build & Ship → Cloud AI keys and paste your key.');
   usage.record(provider);
   let response;
   try{
    // v0.222.4: Claude 5.x models reject sampling parameters (temperature/top_p/top_k → HTTP 400) and always
    // think, with thinking counted inside max_tokens. So: no temperature, a larger output cap, a stated effort,
    // and a streamed response (long generations stay alive and report progress).
    if(provider==='anthropic')response=await fetchFn(p.endpoint,{method:'POST',signal,headers:{'content-type':'application/json','x-api-key':key,'anthropic-version':'2023-06-01'},
     body:JSON.stringify({model,max_tokens:ANTHROPIC_MAX_TOKENS,stream:true,output_config:{effort:ANTHROPIC_EFFORT_BY_TASK[task]||'medium'},system,messages:[{role:'user',content:user}]})});
    else response=await fetchFn(p.endpoint,{method:'POST',signal,headers:{'content-type':'application/json',authorization:'Bearer '+key},
     body:JSON.stringify({model,max_output_tokens:MAX_OUTPUT_TOKENS,instructions:system,input:user,text:{format:{type:'json_object'}}})});
   }catch{throw hold(provider+' request failed or timed out. No files were written.')}
   if(!response.ok){
    const st=response.status;let why='';
    try{const t=await response.text();const j=JSON.parse(t);why=String(j?.error?.message||j?.message||'').replace(/sk-[A-Za-z0-9_-]{8,}/g,'[key]').slice(0,300)}catch{}
    throw hold(st===401?provider+' authentication failed; check the stored key.':st===429?provider+' rate or billing limit reached'+(why?': '+why:'.'):st===529||st===503?provider+' is temporarily overloaded (HTTP '+st+'). Resume the build in a few minutes.':provider+' API returned HTTP '+st+(why?': '+why:'.'));
   }
   let data;
   if(provider==='anthropic'&&/event-stream/i.test(response.headers?.get?.('content-type')||''))try{data=await readAnthropicStream(response,onProgress)}catch{throw hold(provider+' stream was interrupted before the answer finished. No files were written; Resume the build to try again.')}
   else{try{data=await response.json()}catch{throw hold(provider+' returned malformed JSON.')}}
   let text='';
   if(provider==='anthropic'){
    const billed={inputTokens:data.usage?.input_tokens??0,outputTokens:data.usage?.output_tokens??0};const hold=(m,c)=>Object.assign(holdBase(m,c),{usage:billed}); // v0.258: failed answers are still billed
    if(data.error)throw hold('Claude stopped with an error: '+String(data.error.message||data.error.type||'unknown').slice(0,300));
    if(data.stop_reason==='refusal')throw hold('Claude declined this request (stop_reason: refusal).');
    if(data.stop_reason==='max_tokens'){const t=(data.content||[]).filter(x=>x.type==='text').map(x=>x.text).join('');const partial=salvageFiles(t);
     throw Object.assign(hold('Claude output reached its length limit'+(partial.files.length?' after '+partial.files.length+' complete file(s)':'')+'.'),{truncated:true,partial})}
    text=(data.content||[]).filter(x=>x.type==='text').map(x=>x.text).join('');
   }else{
    if(data.status==='incomplete')throw hold('OpenAI output was truncated. Reduce scope or split the request.');
    text=(data.output||[]).flatMap(o=>o.content||[]).filter(c=>c.type==='output_text').map(c=>c.text).join('');
   }
   const u=data.usage||{};
   return {json:extractJson(text),provider,model,cloud:true,usage:{inputTokens:u.input_tokens??0,outputTokens:u.output_tokens??0}};
  }
  // v0.186.1: size the request to the work. A smaller context window and output cap make local models much faster.
  const predict=Math.max(512,Math.min(16000,Number(maxTokens)||12000));
  const ctx=localContext({system,user,predict,cap:numCtx});
  // v0.246: keep the model loaded between batches and repairs (reloading a 7B model on a CPU costs 20–60 s each time).
  const body={model,stream:true,format:'json',keep_alive:LOCAL_KEEP_ALIVE,messages:[{role:'system',content:system},{role:'user',content:user}],options:{temperature:0.15,num_predict:predict,num_ctx:ctx}};
  let data;
  try{
   if(ollamaPost)data=await ollamaPost(body,{signal,onProgress});
   else{ // injected fetch (tests / custom transports): accept NDJSON or a single JSON object
    const response=await fetchFn('http://127.0.0.1:11434/api/chat',{method:'POST',signal,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(!response.ok)throw tagged('HTTP '+response.status,{httpStatus:response.status});
    const reader=ollamaReader();for(const l of String(await response.text()).split('\n')){reader.line(l);if(reader.complete)break}data=reader.result();
   }
  }catch(e){throw hold(localFailure(e,model))}
  if(data.done_reason==='length'&&!data.early)throw hold('Local model output was truncated (limit '+predict+' tokens). Use the Template build, a model with a larger context, or route generation to Claude.');
  return {json:extractJson(data?.message?.content),provider,model,cloud:false,early:!!data.early,usage:{inputTokens:data.prompt_eval_count??estimateTokens(system+user),outputTokens:data.eval_count??0}};
 }
 /** Quick speed probe of a local model (≈ 40 output tokens): generation and prompt speed, load time. */
 async function probe(model,{signal=AbortSignal.timeout(180_000)}={}){
  await validateChoice('ollama',model);
  const body={model,stream:true,messages:[{role:'user',content:'Count from 1 to 30 separated by spaces. Output only the numbers.'}],options:{temperature:0,num_predict:48,num_ctx:2048}};
  const t0=Date.now();let d;
  try{if(ollamaPost)d=await ollamaPost(body,{signal,earlyStop:false});else{const r=await fetchFn('http://127.0.0.1:11434/api/chat',{method:'POST',signal,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
   const reader=ollamaReader({earlyStop:false});for(const l of String(await r.text()).split('\n'))reader.line(l);d=reader.result()}}catch(e){throw hold(localFailure(e,model))}
  const ns=x=>Number(x)||0;const gen=ns(d.eval_count)/Math.max(1e-9,ns(d.eval_duration)/1e9),prm=ns(d.prompt_eval_count)/Math.max(1e-9,ns(d.prompt_eval_duration)/1e9);
  return {model,genTps:Number.isFinite(gen)&&gen>0&&d.eval_duration?Math.round(gen*10)/10:null,promptTps:Number.isFinite(prm)&&prm>0&&d.prompt_eval_duration?Math.round(prm):null,
   loadMs:d.load_duration?Math.round(ns(d.load_duration)/1e6):null,wallMs:Date.now()-t0};
 }
 return {availability,validateChoice,generateJson,probe};
}
