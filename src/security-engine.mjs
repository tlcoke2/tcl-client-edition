/** Local-only defensive checks and HMAC-chained security event evidence.
 * No network scanning of external targets, no claim of comprehensive attack detection.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHmac, randomBytes, timingSafeEqual, createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import http from 'node:http';
import { isWithin } from './core.mjs';

const SKIP = new Set(['.git','node_modules','dist','build','coverage','.private','.next','.venv','vendor','uploads','patient-data','data','logs','backups','artifacts','evidence']);
const EXTS = new Set(['.js','.cjs','.mjs','.jsx','.ts','.tsx','.html','.json','.yaml','.yml','.css']);
const RULES = [
  {id:'EVAL_EXEC',level:'high',regex:/\b(?:eval\s*\(|new\s+Function\s*\()/g,description:'Dynamic code execution requires manual security review.'},
  {id:'INSECURE_TLS',level:'high',regex:/\b(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0)/g,description:'TLS validation appears disabled.'},
  {id:'DANGEROUS_HTML',level:'medium',regex:/\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=)/g,description:'HTML injection sink. Verify trustworthy sanitisation and escaping.'},
  {id:'WIDE_CORS',level:'medium',regex:/\b(?:Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*|cors\s*\(\s*\))/g,description:'Potential broad CORS policy. Confirm actual response policy.'},
  {id:'JWT_UNVERIFIED',level:'medium',regex:/\b(?:jwt\.decode\s*\(|jsonwebtoken\.decode\s*\()/g,description:'JWT decoded without verification at this call site; confirm no trust decisions use the decoded claims.'},
  {id:'COMMAND_EXEC',level:'medium',regex:/\b(?:execSync|execFileSync|child_process\.exec|spawnSync)\s*\(/g,description:'OS process execution needs strict argument validation and review.'},
  {id:'CLIENT_TOKEN_STORAGE',level:'medium',regex:/\b(?:localStorage\.setItem\s*\(\s*['"](?:token|jwt|access_token))/g,description:'Bearer-token storage in localStorage can increase exposure to XSS.'},
];
const MAX_FINDINGS=150;
export function staticSecurityReview(root) {
  root=fs.realpathSync.native(root);
  const findings=[];let inspected=0, skippedLarge=0, truncated=false;
  function add(x){if(findings.length<MAX_FINDINGS)findings.push(x);else truncated=true;}
  const list=spawnSync('git',['ls-files','--cached','-z'],{cwd:root,encoding:'utf8',timeout:8000,maxBuffer:3_000_000,windowsHide:true});
  if(list.status===0) {
    const names=list.stdout.split('\0').filter(Boolean);
    for(const name of names){
      if(/(^|\/)(?:\.env(?:\..+)?|id_rsa|.*\.(?:pem|p12|pfx|key))$/i.test(name.replace(/\\/g,'/'))){
        add({rule:'SENSITIVE_FILENAME_TRACKED',severity:'high',path:name.replace(/\\/g,'/'),line:0,message:'Git tracks a potentially sensitive file. Inspect without printing its contents; rotate if exposed.'});
      }
    }
  } else add({rule:'GIT_UNAVAILABLE',severity:'info',path:'',line:0,message:'Could not verify tracked sensitive filenames with git ls-files.'});
  let visited=0;
  function walk(dir,depth){
    if(depth>7||visited>2500){truncated=true;return;}
    for(const entry of fs.readdirSync(dir,{withFileTypes:true})) {
      if(++visited>2500){truncated=true;break;}
      if(entry.isSymbolicLink()||SKIP.has(entry.name.toLowerCase()))continue;
      const p=path.join(dir,entry.name);
      if(entry.isDirectory()){walk(p,depth+1);continue;}
      if(!entry.isFile()||!EXTS.has(path.extname(entry.name).toLowerCase())||entry.name.startsWith('.'))continue;
      const sz=fs.statSync(p).size;
      if(sz>250_000){skippedLarge++;continue;}
      const rel=path.relative(root,p).replace(/\\/g,'/');
      // Never open key files, .env, or other sensitive configuration.
      if(/(^|\/)(?:\.env|secrets?|private|keys?)(?:\/|\.|$)/i.test(rel))continue;
      inspected++;
      const data=fs.readFileSync(p,'utf8');
      for(const rule of RULES){
        rule.regex.lastIndex=0;
        let match,count=0;
        while((match=rule.regex.exec(data))&&count++<8){
          const line=1+data.slice(0,match.index).split('\n').length-1;
          add({rule:rule.id,severity:rule.level,path:rel,line,message:rule.description});
        }
      }
    }
  }
  walk(root,0);
  const counts={high:findings.filter(x=>x.severity==='high').length,medium:findings.filter(x=>x.severity==='medium').length,info:findings.filter(x=>x.severity==='info').length};
  return {kind:'TCL_LOCAL_SOURCE_SECURITY_REVIEW',scope:'heuristic source-only review; not a penetration test, SAST certification, or proof of secure production deployment',generatedAt:new Date().toISOString(),sourceRoot:root,filesInspected:inspected,skippedLarge,truncated,findings,counts,disposition:counts.high?'HOLD_REVIEW_HIGH':counts.medium?'REVIEW_REQUIRED':'NO_SIGNALS_DETECTED_NOT_SECURITY_CERTIFIED',recommendedNext:['Independent secret scanning and dependency analysis','ASVS 5.0.0 control mapping','Isolated role/facility/clinical synthetic UAT','Authenticated DAST on authorised non-production lab','Threat modelling and independent penetration testing']};
}
function stable(value){return JSON.stringify(value);}
function mac(key,record){return createHmac('sha256',key).update(stable(record)).digest('hex');}
export function makeAuditTrail(privateDir){
  fs.mkdirSync(privateDir,{recursive:true,mode:0o700});
  const keyPath=path.join(privateDir,'event-signing.key');
  const logPath=path.join(privateDir,'security-events.jsonl');
  if(!fs.existsSync(keyPath)) {
    if(fs.existsSync(logPath)&&fs.statSync(logPath).size>0)throw new Error('Security event signing key missing for an existing log: refusing to reset audit chain.');
    fs.writeFileSync(keyPath,randomBytes(32),{mode:0o600,flag:'wx'});
  }
  const key=fs.readFileSync(keyPath);
  if(key.length!==32)throw new Error('Invalid security event signing key.');
  function verify(){
    let prev='0'.repeat(64),count=0,lastEvent=null;
    if(!fs.existsSync(logPath))return {ok:true,count,head:prev};
    const content=fs.readFileSync(logPath,'utf8');
    if(content && !content.endsWith('\n'))return {ok:false,count,head:prev,reason:'Incomplete final log entry'};
    for(const line of content.split('\n').filter(Boolean)){
      let full;try{full=JSON.parse(line)}catch{return {ok:false,count,head:prev,reason:'Invalid JSON event'}};
      const {hmac,...record}=full;
      const expected=mac(key,record);
      const a=Buffer.from(String(hmac||'')),b=Buffer.from(expected);
      if(record.previous!==prev || a.length!==b.length || !timingSafeEqual(a,b))return {ok:false,count,head:prev,reason:`Broken HMAC chain at event ${count+1}`};
      prev=hmac;count++;lastEvent=record;
    }
    return {ok:true,count,head:prev,lastEventAt:lastEvent?.at||null};
  }
  // v0.210: the verified chain head is cached with the file's size, modification time and inode. Any change
  // not made by this process (edit, append, truncation, replacement) forces a full re-verification before the next write.
  let cache=null;
  const size=()=>{if(!fs.existsSync(logPath))return '0';const st=fs.statSync(logPath);return st.size+':'+st.mtimeMs+':'+st.ino};
  // v0.270.1: "racy" timestamps — a same-length edit made within the file system's timestamp resolution of
  // the last write leaves size, mtime and inode unchanged. As git does for its index, a file modified in the
  // last 2 seconds is never trusted from the cache: it is fully re-verified.
  const racy=()=>{try{return Date.now()-fs.statSync(logPath).mtimeMs<2000}catch{return false}};
  function head(){if(cache&&cache.size===size()&&!racy())return {ok:true,head:cache.head,count:cache.count};const v=verify();if(v.ok)cache={head:v.head,count:v.count,size:size()};return v}
  function record(type,detail={}){
    const v=head();if(!v.ok)throw new Error('Security event log integrity HOLD: '+v.reason);
    const event={at:new Date().toISOString(),id:randomBytes(12).toString('hex'),type:String(type).slice(0,70),detail:Object.fromEntries(Object.entries(detail).slice(0,12).map(([k,value])=>[k,String(value).slice(0,160)])),previous:v.head};
    const h=mac(key,event);
    fs.appendFileSync(logPath,JSON.stringify({...event,hmac:h})+'\n',{mode:0o600});
    cache={head:h,count:v.count+1,size:size()};
    return event;
  }
  function recent(limit=25){
    const integrity=verify();
    if(!integrity.ok)return {integrity,events:[]};
    const events=fs.existsSync(logPath)?fs.readFileSync(logPath,'utf8').trim().split('\n').filter(Boolean).slice(-Math.min(limit,100)).map(x=>JSON.parse(x)).map(({hmac,...ev})=>ev):[];
    return {integrity,events};
  }
  function hasAnchor(type, proposalId, reportSha256){
    if(!verify().ok || !fs.existsSync(logPath))return false;
    for(const line of fs.readFileSync(logPath,'utf8').split('\n')){
      if(!line)continue;
      const event=JSON.parse(line);
      if(event.type===type && event.detail?.proposalId===String(proposalId) && event.detail?.reportSha256===String(reportSha256))return true;
    }
    return false;
  }
  return {record,verify,recent,hasAnchor};
}

// Local simulator: benign defensive-control probes on this workbench ONLY.
// Never probes a customer app or any external website.
export async function simulateWorkbenchSecurity(port){
  const root=`http://127.0.0.1:${port}`;
  const probes=[];
  async function probe(id,target,init,expect,check=()=>true){
    try{
      const response=await fetch(root+target,{...init,signal:AbortSignal.timeout(3000),redirect:'manual'});
      probes.push({id,observedStatus:response.status,expectedStatus:expect,passed:response.status===expect&&check(response)});
    }catch(e){probes.push({id,passed:false,error:e.message.slice(0,120)});}
  }
  await probe('unauthorised-api-rejected','/api/projects',{},401);
  await probe('untrusted-origin-rejected','/api/scan',{method:'POST',headers:{Origin:'https://untrusted.invalid','X-TCL-Action':'1'}},403);
  // Fetch normalises Host automatically. Use the core HTTP client to exercise the actual Host validation.
  try {
    const status=await new Promise((resolve,reject)=>{
      const request=http.request({hostname:'127.0.0.1',port,path:'/',method:'GET',headers:{Host:'evil.invalid'},timeout:3000},response=>{
        response.resume();response.on('end',()=>resolve(response.statusCode));
      });
      request.on('error',reject);request.on('timeout',()=>request.destroy(new Error('Host probe timeout')));request.end();
    });
    probes.push({id:'unsafe-host-rejected',observedStatus:status,expectedStatus:403,passed:status===403});
  }catch(e){probes.push({id:'unsafe-host-rejected',passed:false,error:e.message.slice(0,120)});}
  await probe('missing-csrf-marker-rejected','/api/scan',{method:'POST'},403);
  await probe('clickjacking-defence','/',{},200,r=>r.headers.get('x-frame-options')==='DENY'&&Boolean(r.headers.get('content-security-policy')));
  await probe('mime-sniffing-defence','/',{},200,r=>r.headers.get('x-content-type-options')==='nosniff');
  await probe('authorisation-on-code-apply','/api/ai/apply',{method:'POST',headers:{'X-TCL-Action':'1','Content-Type':'application/json'},body:'{}'},401);
  return {kind:'TCL_DEFENSIVE_LOOPBACK_SIMULATION',target:root,scope:'Only seven harmless negative/response-header probes against the TCL Workbench itself. No external or TEC EPR targets, no attack exploitation.',checkedAt:new Date().toISOString(),passed:probes.filter(p=>p.passed).length,total:probes.length,probes,disposition:probes.every(p=>p.passed)?'SIMULATED_CONTROLS_PASS':'HOLD'};
}
