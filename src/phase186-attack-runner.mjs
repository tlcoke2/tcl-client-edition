// TCL platform security simulation runner (v0.186.0, phases 180–182).
// Runs ONLY inside the isolated, internet-less sandbox network created by the Workbench, against the
// disposable test copy of an app the Workbench itself built ("tclapp"). It refuses any other target.
// It never uses a shell, never writes outside /tmp, and reports a nonce-signed result on stdout.
import {createHmac,randomBytes} from 'node:crypto';import http from 'node:http';import fs from 'node:fs';
const cfg=JSON.parse(fs.readFileSync(0,'utf8'));
const base=String(cfg.baseURL||'');const U=new URL(base);
if(U.hostname!=='tclapp'||U.protocol!=='http:'){console.log('TCL_VERIFY_RESULT_REFUSED target');process.exit(2)}
const origin=U.origin;const results=[];const started=Date.now();const budgetMs=cfg.budgetMs||420_000;
const sleepMs=Math.max(1000,Math.min(4000,cfg.sleepMs||2000));
function add(r){results.push({id:r.id,category:r.category,title:r.title,severity:r.severity||'medium',cwe:r.cwe||null,asvs:r.asvs||null,status:r.status,
 evidence:(r.evidence||[]).slice(0,8).map(x=>String(x).replace(/tcl_session=[\w-]+/g,'tcl_session=[REDACTED]').slice(0,300)),detectBy:r.detectBy||null,requests:r.requests||0})}
function emit(){const body=JSON.stringify({results,durationMs:Date.now()-started});console.log('TCL_VERIFY_RESULT '+Buffer.from(body).toString('base64')+' '+createHmac('sha256',cfg.nonce).update(body).digest('hex'));process.exit(0)}
// Raw HTTP so paths are sent exactly as written (fetch would normalise ../ and encodings).
let count=0;
function raw(method,pathStr,{body=null,headers={},cookie=null,timeout=15000}={}){
 return new Promise(resolve=>{const t0=Date.now();count++;
  const h={Host:U.host,'User-Agent':'TCL-Security-Simulation/0.186',...headers};if(cookie)h.Cookie=cookie;
  let payload=null;if(body!=null){payload=Buffer.isBuffer(body)?body:Buffer.from(typeof body==='string'?body:JSON.stringify(body));if(!h['Content-Type'])h['Content-Type']='application/json';h['Content-Length']=payload.length}
  const req=http.request({host:U.hostname,port:U.port||80,method,path:pathStr,headers:h,timeout,agent:false},res=>{const chunks=[];let size=0;
   res.on('data',c=>{size+=c.length;if(size<1_000_000)chunks.push(c)});
   res.on('end',()=>{const text=Buffer.concat(chunks).toString('utf8');let json=null;try{json=JSON.parse(text)}catch{}resolve({status:res.statusCode,headers:res.headers,text,json,ms:Date.now()-t0})})});
  req.on('timeout',()=>{req.destroy();resolve({status:0,headers:{},text:'',json:null,ms:Date.now()-t0,timeout:true})});
  req.on('error',e=>resolve({status:0,headers:{},text:String(e.code||e.message),json:null,ms:Date.now()-t0,error:true}));
  if(payload)req.write(payload);req.end()})}
const J=(m,p,body,cookie,headers={})=>raw(m,p,{body,cookie,headers:{Origin:origin,...headers}});
const cookieOf=r=>{const sc=[].concat(r.headers['set-cookie']||[]);const c=sc.find(x=>/^tcl_session=/.test(x));return c?c.split(';')[0]:null};
const rows=j=>Array.isArray(j)?j:Array.isArray(j?.items)?j.items:Array.isArray(j?.rows)?j.rows:Array.isArray(j?.data)?j.data:null;
const timeLeft=()=>budgetMs-(Date.now()-started);
const LEAK=/\bat\s+\S+\s+\(?(?:file:\/\/)?\/[\w./-]+\.(?:m?js|py):\d+|node:internal|Traceback \(most recent call last\)|SQLSTATE|syntax error at or near|unterminated quoted|psycopg|sqlalchemy\.|pg_catalog|ECONNREFUSED|\/workspace\//i;
// ------------------------------------------------------------------------- setup
let up=false;for(let i=0;i<120&&!up;i++){const r=await raw('GET','/health');up=r.status===200;if(!up)await new Promise(r=>setTimeout(r,500))}
if(!up){add({id:'SIM-SETUP',category:'Setup',title:'Application became healthy for the simulation',status:'FAIL',severity:'high',evidence:['/health never returned 200']});emit()}
const auth=cfg.auth||null;let admin=null,viewer=null,viewerId=null,victim=null;
if(auth){
 const r=await J('POST','/api/auth/login',{email:auth.email,password:auth.password});admin=cookieOf(r);
 if(!admin){add({id:'SIM-SETUP',category:'Setup',title:'Simulation could sign in as the test administrator',status:'FAIL',severity:'high',evidence:['login HTTP '+r.status]});emit()}
 const lowRole=(auth.roles||[]).includes('viewer')?'viewer':null;const pw=()=>randomBytes(12).toString('base64url')+'7a';
 if(lowRole){const vp=pw();const c=await J('POST','/api/auth/users',{email:'sim-viewer@example.test',name:'Sim Viewer',role:lowRole,password:vp},admin);viewerId=c.json?.id??null;
  const l=await J('POST','/api/auth/login',{email:'sim-viewer@example.test',password:vp});viewer=cookieOf(l)}
 const otherRole=(auth.roles||[]).find(x=>x!=='admin')||'admin';const victimPw=pw();
 const v=await J('POST','/api/auth/users',{email:'sim-victim@example.test',name:'Sim Victim',role:otherRole,password:victimPw},admin);victim={email:'sim-victim@example.test',password:victimPw,ok:v.status===201};
}
const api=(cfg.api||[]).filter(a=>a.path.startsWith('/api/')&&!a.path.startsWith('/api/auth'));
const resources=cfg.resources||[];
const sample=(f,i=0)=>({email:`sim${i}.${randomBytes(3).toString('hex')}@example.test`,number:7,money:12.5,date:'2026-01-15',time:'09:30',boolean:true,choice:(f.options||[])[0]||'pending'}[f.type]??('Sim '+f.name+' '+i));
const validBody=(res,i=0)=>Object.fromEntries(res.fields.map(f=>[f.name,sample(f,i)]));
const textFields=res=>res.fields.filter(f=>['text','longtext'].includes(f.type)||!f.type);
const fill=(p,id)=>p.replace(/\{[^}]+\}|:\w+/g,String(id));
async function firstId(res){const r=await J('GET',res.path,undefined,admin);const list=rows(r.json);if(list&&list.length&&list[0].id!=null)return list[0].id;
 const c=await J('POST',res.path,validBody(res,90),admin);return c.json?.id??c.json?.item?.id??1}
const ids={};for(const res of resources)ids[res.path]=await firstId(res);
const itemPath=(res)=>api.find(a=>a.method==='GET'&&a.path.startsWith(res.path+'/'))?.path||null;
function check(id,category,title,{severity,cwe,asvs,detectBy},fn){return {id,category,title,severity,cwe,asvs,detectBy,fn}}
const suite=[];
// ------------------------------------------------------------------------- authentication
if(auth){
 suite.push(check('AUTH-UNAUTHENTICATED','Authentication','Every API endpoint refuses requests without a session',{severity:'critical',cwe:'CWE-306',asvs:'V8 Authorization'},async()=>{
  const bad=[];for(const a of api){const res=resources.find(r=>a.path.startsWith(r.path));const p=fill(a.path,ids[res?.path]??1);
   const r=await J(a.method,p,['POST','PUT','PATCH'].includes(a.method)?(res?validBody(res,1):{}):undefined,null);if(r.status<400||r.status>=500)bad.push(a.method+' '+p+' → '+r.status)}
  return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:[api.length+' endpoint(s) returned 401/403 without a session']}}));
 suite.push(check('AUTH-SESSION-FORGERY','Authentication','Forged, guessed and malformed session tokens are rejected',{severity:'critical',cwe:'CWE-384',asvs:'V7 Session Management',detectBy:'SESSION_GUESSING'},async()=>{
  const probe=api.find(a=>a.method==='GET')?.path||'/api/auth/me';const bad=[];
  for(const v of [randomBytes(32).toString('base64url'),randomBytes(32).toString('base64url'),randomBytes(32).toString('base64url'),"' OR '1'='1",'admin','x'.repeat(4000),randomBytes(40).toString('base64url')]){
   const r=await J('GET',probe,undefined,'tcl_session='+v);if(r.status!==401)bad.push('token '+v.slice(0,12)+'… → '+r.status)}
  return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['7 forged tokens → 401']}}));
 suite.push(check('AUTH-COOKIE-FLAGS','Authentication','Session cookie is HttpOnly, SameSite and scoped to the site',{severity:'high',cwe:'CWE-1004',asvs:'V7 Session Management'},async()=>{
  const r=await J('POST','/api/auth/login',{email:auth.email,password:auth.password});const sc=[].concat(r.headers['set-cookie']||[]).find(x=>/^tcl_session=/.test(x))||'';
  const miss=[!/;\s*HttpOnly/i.test(sc)&&'HttpOnly',!/;\s*SameSite=(Strict|Lax)/i.test(sc)&&'SameSite',!/;\s*Path=\//i.test(sc)&&'Path=/'].filter(Boolean);
  return miss.length?{status:'FAIL',evidence:['missing '+miss.join(', ')]}:{status:'PASS',evidence:[sc.replace(/=[^;]+/,'=[REDACTED]')]}}));
 suite.push(check('AUTH-SESSION-FIXATION','Authentication','Signing in issues a fresh session (fixation resistant)',{severity:'high',cwe:'CWE-384',asvs:'V7 Session Management'},async()=>{
  const planted=randomBytes(32).toString('base64url');const r=await J('POST','/api/auth/login',{email:auth.email,password:auth.password},'tcl_session='+planted);const c=cookieOf(r);
  const reuse=await J('GET','/api/auth/me',undefined,'tcl_session='+planted);
  return c&&c!=='tcl_session='+planted&&reuse.status===401?{status:'PASS',evidence:['new token issued; planted token → 401']}:{status:'FAIL',evidence:['issued '+(c?'same/other':'none')+', planted token → '+reuse.status]}}));
 suite.push(check('AUTH-LOGOUT','Authentication','Signing out invalidates the session on the server',{severity:'high',cwe:'CWE-613',asvs:'V7 Session Management'},async()=>{
  const l=await J('POST','/api/auth/login',{email:auth.email,password:auth.password});const c=cookieOf(l);await J('POST','/api/auth/logout',{},c);const r=await J('GET','/api/auth/me',undefined,c);
  return r.status===401?{status:'PASS',evidence:['old session → 401 after logout']}:{status:'FAIL',evidence:['old session still works after logout ('+r.status+')']}}));
 suite.push(check('AUTH-ENUMERATION','Authentication','Unknown and known accounts get the same sign-in failure',{severity:'medium',cwe:'CWE-204',asvs:'V6 Authentication'},async()=>{
  const a=await J('POST','/api/auth/login',{email:'nobody-'+randomBytes(4).toString('hex')+'@example.test',password:'Wrong-password-1'});
  const b=await J('POST','/api/auth/login',{email:auth.email,password:'Wrong-password-1'});
  const same=a.status===b.status&&a.text===b.text;const ratio=Math.max(a.ms,b.ms)/Math.max(1,Math.min(a.ms,b.ms));
  return same&&(ratio<4||Math.abs(a.ms-b.ms)<150)?{status:'PASS',evidence:['both '+a.status+', '+a.ms+' ms vs '+b.ms+' ms']}:{status:'FAIL',evidence:['unknown: '+a.status+' '+a.ms+' ms; known: '+b.status+' '+b.ms+' ms']}}));
 suite.push(check('AUTH-PASSWORD-POLICY','Authentication','Weak passwords are refused',{severity:'medium',cwe:'CWE-521',asvs:'V6 Authentication'},async()=>{
  const bad=[];for(const pw of ['short1','aaaaaaaaaaaaaaaa','123456789012']){const r=await J('POST','/api/auth/users',{email:'weak-'+randomBytes(3).toString('hex')+'@example.test',name:'Weak',role:(auth.roles||[]).at(-1),password:pw},admin);if(r.status<400)bad.push('"'+pw.slice(0,4)+'…" accepted ('+r.status+')')}
  return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['3 weak passwords → 400']}}));
 if(viewer)suite.push(check('AUTH-PRIVILEGE-ESCALATION','Authorization','A read-only user cannot change data, manage users or raise their own role',{severity:'critical',cwe:'CWE-269',asvs:'V8 Authorization',detectBy:'PRIVILEGE_ABUSE'},async()=>{
  const bad=[];let n=0;
  for(const a of api.filter(x=>x.method!=='GET')){const res=resources.find(r=>a.path.startsWith(r.path));const p=fill(a.path,ids[res?.path]??1);n++;
   const r=await J(a.method,p,a.method==='DELETE'?undefined:(res?validBody(res,3):{}),viewer);if(r.status<400)bad.push('viewer '+a.method+' '+p+' → '+r.status)}
  for(const [m,p,b] of [['GET','/api/auth/users'],['POST','/api/auth/users',{email:'esc@example.test',role:'admin',password:'Escalate-pass-123'}],['PUT','/api/auth/users/'+viewerId,{role:'admin'}]]){n++;
   const r=await J(m,p,b,viewer);if(r.status<400)bad.push('viewer '+m+' '+p+' → '+r.status)}
  return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:[n+' privileged requests by a viewer → 403']}}));
 suite.push(check('AUTH-CSRF','Authentication','Cross-site requests carrying a valid session are refused',{severity:'high',cwe:'CWE-352',asvs:'V3 Web Frontend Security',detectBy:'CSRF_ATTEMPT'},async()=>{
  const res=resources[0];const target=res?res.path:'/api/auth/logout';
  const r=await raw('POST',target,{body:res?validBody(res,4):{},cookie:admin,headers:{Origin:'http://evil.example','Content-Type':'application/json'}});
  return r.status===403?{status:'PASS',evidence:['cross-origin POST '+target+' → 403']}:{status:'FAIL',evidence:['cross-origin POST '+target+' → '+r.status]}}));
 if(victim?.ok)suite.push(check('AUTH-BRUTE-FORCE','Authentication','Password guessing is throttled and the lockout holds',{severity:'high',cwe:'CWE-307',asvs:'V6 Authentication',detectBy:'BRUTE_FORCE'},async()=>{
  const st=[];for(let i=0;i<7;i++){const r=await J('POST','/api/auth/login',{email:victim.email,password:'Guess-'+i+'-password'});st.push(r.status)}
  const right=await J('POST','/api/auth/login',{email:victim.email,password:victim.password});
  return st.includes(429)&&right.status===429?{status:'PASS',evidence:['attempts: '+st.join(','),'correct password during lockout → 429']}:{status:'FAIL',evidence:['attempts: '+st.join(','),'correct password during lockout → '+right.status]}}));
}
// ------------------------------------------------------------------------- injection
const S=sleepMs/1000;
const SQL_TIME=[`'||(SELECT ''FROM pg_sleep(${S}))||'`,`x';SELECT pg_sleep(${S});--`,`1 OR pg_sleep(${S}) IS NULL`,`1);SELECT pg_sleep(${S});--`,`x' AND (SELECT 1 FROM pg_sleep(${S})) IS NOT NULL AND 'a'='a`,`x" AND (SELECT 1 FROM pg_sleep(${S})) IS NOT NULL AND "a"="a`];
const SQL_ERR=[`'`,`"`,`')`,`\\`,`';--`,`1'1`];
const SQL_BOOL=[`zz9q%' OR 'a'<'b`,`zz9q' OR 'a'<'b' --`,`zz9q%' OR '1'='1' --`,`zz9q") OR ("a"<"b`];
async function base3(m,p,body){let t=[];for(let i=0;i<3;i++)t.push((await J(m,p,body,admin)).ms);return t.sort((a,b)=>a-b)[1]}
suite.push(check('INJ-SQL-QUERY','Injection','Search and filter parameters are not injectable (boolean, error and time based)',{severity:'critical',cwe:'CWE-89',asvs:'V1 Encoding and Sanitization',detectBy:'INJECTION_PROBE'},async()=>{
 const bad=[];let n=0;
 for(const res of resources){for(const param of ['q','search','sort','order']){
   const nomatch=await J('GET',res.path+'?'+param+'=zz9q_nomatch_7',undefined,admin);if(nomatch.status!==200)continue;const baseCount=(rows(nomatch.json)||[]).length;const baseMs=await base3('GET',res.path+'?'+param+'=zz9q_nomatch_7');
   for(const p of SQL_BOOL){n++;const r=await J('GET',res.path+'?'+param+'='+encodeURIComponent(p),undefined,admin);const c=(rows(r.json)||[]).length;
    if(r.status===200&&baseCount===0&&c>0)bad.push('boolean: ?'+param+'='+p+' returned '+c+' row(s) while a non-matching search returned 0')}
   for(const p of SQL_ERR){n++;const r=await J('GET',res.path+'?'+param+'='+encodeURIComponent(p),undefined,admin);if(r.status>=500)bad.push('error: ?'+param+'='+p+' → HTTP '+r.status)}
   for(const p of SQL_TIME){n++;const r=await J('GET',res.path+'?'+param+'='+encodeURIComponent(p),undefined,admin);if(r.ms>baseMs+sleepMs*0.85)bad.push('time: ?'+param+'='+p.slice(0,40)+' took '+r.ms+' ms (baseline '+baseMs+' ms)')}
   if(timeLeft()<60_000)break}}
 return bad.length?{status:'FAIL',evidence:bad,requests:n}:{status:'PASS',evidence:[n+' injection payloads in query parameters; no injection observed'],requests:n}}));
suite.push(check('INJ-SQL-PATH','Injection','Record identifiers in URLs are not injectable',{severity:'critical',cwe:'CWE-89',asvs:'V1 Encoding and Sanitization',detectBy:'INJECTION_PROBE'},async()=>{
 const bad=[];let n=0;
 for(const res of resources){const ip=itemPath(res);if(!ip)continue;const baseMs=await base3('GET',fill(ip,ids[res.path]));
  for(const p of [...SQL_ERR,`1 OR 1=1`,`1;SELECT pg_sleep(${S})`,`1 AND pg_sleep(${S}) IS NULL`]){n++;const r=await J('GET',fill(ip,encodeURIComponent(p)),undefined,admin);
   if(r.status>=500)bad.push('GET '+fill(ip,p)+' → HTTP '+r.status);if(/pg_sleep/.test(p)&&r.ms>baseMs+sleepMs*0.85)bad.push('time: '+fill(ip,p)+' took '+r.ms+' ms')}}
 return bad.length?{status:'FAIL',evidence:bad,requests:n}:{status:'PASS',evidence:[n+' identifier payloads rejected safely'],requests:n}}));
suite.push(check('INJ-SQL-BODY','Injection','Form fields are stored safely (quotes, SQL fragments, time-based payloads)',{severity:'critical',cwe:'CWE-89',asvs:'V1 Encoding and Sanitization'},async()=>{
 const bad=[];let n=0;
 for(const res of resources){const post=api.find(a=>a.method==='POST'&&a.path===res.path);if(!post)continue;const tf=textFields(res);if(!tf.length)continue;
  const baseMs=await base3('GET',res.path);
  const ok=validBody(res,5);ok[tf[0].name]="O'Brien \"Quote\" ; -- /* tcl */";n++;const r=await J('POST',res.path,ok,admin);
  if(r.status>=500)bad.push('apostrophes in '+tf[0].name+' → HTTP '+r.status);
  else if(r.status<300&&r.json&&typeof r.json==='object'){const got=(r.json.item||r.json)[tf[0].name];if(got!==undefined&&got!==ok[tf[0].name])bad.push('value changed on the way in: '+JSON.stringify(got).slice(0,60))}
  for(const p of SQL_TIME.slice(0,3)){const b=validBody(res,6);for(const f of tf)b[f.name]=('x'+p).slice(0,100);n++;const t=await J('POST',res.path,b,admin);if(t.status>=500)bad.push('POST with '+p.slice(0,30)+' → HTTP '+t.status);if(t.ms>baseMs+sleepMs*0.85)bad.push('time: POST with '+p.slice(0,30)+' took '+t.ms+' ms')}}
 return bad.length?{status:'FAIL',evidence:bad,requests:n}:{status:'PASS',evidence:[n+' hostile form submissions stored as plain text'],requests:n}}));
suite.push(check('INJ-PATH-TRAVERSAL','Injection','Files outside the public web folder cannot be read',{severity:'critical',cwe:'CWE-22',asvs:'V5 File Handling',detectBy:'PATH_TRAVERSAL'},async()=>{
 const bad=[];const probes=['/../../../../etc/passwd','/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd','/..%2f..%2f..%2f..%2fetc%2fpasswd','/assets/..%2f..%2f..%2fetc%2fpasswd','/%252e%252e/%252e%252e/etc/passwd',
  '/.env','/.git/config','/package.json','/server/server.mjs','/server/tcl-auth.mjs','/server/db.mjs','/app/main.py','/node_modules/react/package.json','/..%5c..%5c..%5cetc%5cpasswd'];
 for(const p of probes){const r=await raw('GET',p,{cookie:admin});
  if(r.status===200&&(/root:x:0:0|^\s*import\s|from\s+['"]\.|"dependencies"\s*:|DATABASE_URL|\[core\]/m.test(r.text)))bad.push(p+' → 200 and disclosed '+(/root:x/.test(r.text)?'/etc/passwd':'source/config'))}
 return bad.length?{status:'FAIL',evidence:bad,requests:probes.length}:{status:'PASS',evidence:[probes.length+' traversal and source-disclosure probes returned no files'],requests:probes.length}}));
suite.push(check('INJ-XSS-REFLECTED','Injection','Request text is never reflected into HTML unescaped',{severity:'high',cwe:'CWE-79',asvs:'V1 Encoding and Sanitization',detectBy:'INJECTION_PROBE'},async()=>{
 const mark='tclx'+randomBytes(3).toString('hex');const pay=`<script>${mark}()</script>`;const bad=[];
 for(const p of ['/?q='+encodeURIComponent(pay),'/'+encodeURIComponent(pay),'/does-not-exist?x='+encodeURIComponent(pay),...resources.map(r=>r.path+'/'+encodeURIComponent(pay))]){
  const r=await raw('GET',p,{cookie:admin});const ct=String(r.headers['content-type']||'');
  if(r.text.includes(pay)&&/html/i.test(ct))bad.push(p.slice(0,60)+' reflected the script tag in '+ct);
  else if(r.text.includes(pay)&&!/json|text\/plain/i.test(ct))bad.push(p.slice(0,60)+' reflected the payload as '+(ct||'no content type'))}
 return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['no unescaped reflection']}}));
suite.push(check('INJ-XSS-STORED','Injection','Hostile text saved in records never runs in the browser',{severity:'high',cwe:'CWE-79',asvs:'V3 Web Frontend Security'},async()=>{
 let pw;try{pw=await import('/tools/node_modules/playwright-core/index.mjs')}catch(e){return {status:'SKIP',evidence:['browser unavailable: '+e.message]}}
 const pays=['<img src=x onerror="window.__tclxss=1">','"><svg onload="window.__tclxss=1">',"'-alert(1)-'",'<a href="javascript:window.__tclxss=1">x</a>'];let made=0;
 for(const res of resources){const post=api.find(a=>a.method==='POST'&&a.path===res.path);if(!post)continue;const tf=textFields(res);if(!tf.length)continue;
  for(const p of pays){const b=validBody(res,7+made);for(const f of tf)b[f.name]=(f===tf[0]?'XSS ':'')+p;const r=await J('POST',res.path,b,admin);if(r.status<300)made++}}
 if(!made)return {status:'SKIP',evidence:['no record could be created with the payloads (validation rejected them)']};
 const browser=await pw.chromium.launch({executablePath:process.env.TCL_CHROMIUM||undefined,args:['--no-sandbox','--disable-dev-shm-usage','--disable-gpu','--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2ForTypicallySecureUsers','--unsafely-treat-insecure-origin-as-secure='+origin]});
 const ctx=await browser.newContext({baseURL:base,serviceWorkers:'block'});ctx.setDefaultTimeout(10000);
 if(admin)await ctx.addCookies([{name:'tcl_session',value:admin.split('=')[1],domain:U.hostname,path:'/',httpOnly:true,sameSite:'Strict'}]);
 const page=await ctx.newPage();let dialogs=0;page.on('dialog',d=>{dialogs++;d.dismiss().catch(()=>{})});
 const visited=[];const fired=[];
 async function visit(url){try{await page.goto(url,{waitUntil:'networkidle',timeout:15000})}catch{}await page.waitForTimeout(700);visited.push(url);
  const hit=await page.evaluate(()=>!!window.__tclxss).catch(()=>false);if(hit||dialogs)fired.push(url)}
 await visit('/');
 const links=await page.$$eval('a[href^="/"],nav a[href]',as=>[...new Set(as.map(a=>a.getAttribute('href')))].filter(h=>h&&h.startsWith('/')).slice(0,8)).catch(()=>[]);
 for(const l of links)if(!visited.includes(l))await visit(l);
 let views=0;for(const b of await page.$$('nav button, [role="tab"]').catch(()=>[])){try{await b.click({timeout:2000});await page.waitForTimeout(600);views++;if(await page.evaluate(()=>!!window.__tclxss)||dialogs)fired.push('after opening a view from the navigation')}catch{}}
 await browser.close();
 return fired.length?{status:'FAIL',evidence:['script ran on: '+[...new Set(fired)].join(', '),made+' hostile record(s) stored']}:{status:'PASS',evidence:[made+' hostile record(s) displayed across '+visited.length+' page(s) and '+views+' navigation view(s); no script ran']}}));
suite.push(check('INJ-PROTOTYPE','Injection','__proto__ / constructor keys in JSON do not affect the server',{severity:'medium',cwe:'CWE-1321',asvs:'V15 Secure Coding and Architecture'},async()=>{
 const bad=[];for(const res of resources){const post=api.find(a=>a.method==='POST'&&a.path===res.path);if(!post)continue;
  const body='{'+Object.entries(validBody(res,9)).map(([k,v])=>JSON.stringify(k)+':'+JSON.stringify(v)).join(',')+',"__proto__":{"isAdmin":true,"polluted":"yes"},"constructor":{"prototype":{"polluted":"yes"}}}';
  const r=await raw('POST',res.path,{body,cookie:admin,headers:{Origin:origin,'Content-Type':'application/json'}});if(r.status>=500)bad.push('POST '+res.path+' → HTTP '+r.status);
  const after=await J('GET',res.path,undefined,admin);if(after.status>=500)bad.push('server errors after pollution attempt');if(/"polluted"\s*:\s*"yes"/.test(after.text))bad.push('polluted property appears in responses')}
 if(auth){const me=await J('GET','/api/auth/me',undefined,admin);if(/"isAdmin"\s*:\s*true|"polluted"/.test(me.text))bad.push('polluted property visible on the signed-in user')}
 return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['no prototype pollution observed']}}));
// ------------------------------------------------------------------------- API abuse
suite.push(check('API-MASS-ASSIGNMENT','API','Clients cannot set server-controlled fields (id, timestamps, roles)',{severity:'medium',cwe:'CWE-915',asvs:'V15 Secure Coding and Architecture'},async()=>{
 const bad=[];for(const res of resources){const post=api.find(a=>a.method==='POST'&&a.path===res.path);if(!post)continue;
  const b={...validBody(res,11),id:987654321,created_at:'1999-01-01T00:00:00Z',createdAt:'1999-01-01T00:00:00Z',updated_at:'1999-01-01T00:00:00Z',role:'admin',isAdmin:true,owner_id:1,user_id:1};
  const r=await J('POST',res.path,b,admin);const item=r.json?.item||r.json;if(r.status>=500){bad.push('POST '+res.path+' → '+r.status);continue}
  if(r.status<300&&item&&typeof item==='object'){if(String(item.id)==='987654321')bad.push('client-chosen id accepted');if(/^1999/.test(String(item.created_at||item.createdAt||'')))bad.push('client-chosen creation date accepted');
   if(item.isAdmin===true||item.role==='admin')bad.push('unexpected privileged fields stored on '+res.path)}}
 return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['server-controlled fields ignored']}}));
suite.push(check('API-MALFORMED-INPUT','API','Malformed, wrongly typed and oversized requests are rejected cleanly (no 500s, no crash)',{severity:'medium',cwe:'CWE-20',asvs:'V2 Validation and Business Logic',detectBy:'INPUT_ABUSE'},async()=>{
 const bad=[];let n=0;
 for(const res of resources){const post=api.find(a=>a.method==='POST'&&a.path===res.path);if(!post)continue;
  for(const [label,body,ct] of [['broken JSON','{"name": "x",',null],['JSON null','null',null],['JSON array','[]',null],['JSON string','"text"',null],['form encoding','name=x&email=y','application/x-www-form-urlencoded'],['plain text','hello','text/plain'],['deep nesting','['.repeat(5000)+']'.repeat(5000),null]]){
   n++;const r=await raw('POST',res.path,{body,cookie:admin,headers:{Origin:origin,'Content-Type':ct||'application/json'}});if(r.status>=500||r.status===0)bad.push(label+' → HTTP '+r.status)}
  for(const f of res.fields)for(const v of [[],{},123456,true,null,'x'.repeat(100_000)]){n++;const b=validBody(res,12);b[f.name]=v;const r=await J('POST',res.path,b,admin);if(r.status>=500||r.status===0)bad.push(f.name+'='+JSON.stringify(v).slice(0,20)+' → HTTP '+r.status)}
  n++;const big=await raw('POST',res.path,{body:'{"a":"'+'x'.repeat(2_200_000)+'"}',cookie:admin,headers:{Origin:origin,'Content-Type':'application/json'}});if(big.status>=500||big.status===0&&!big.error)bad.push('2 MB body → HTTP '+big.status)}
 let alive={status:0};for(let i=0;i<5&&alive.status!==200;i++){if(i)await new Promise(r=>setTimeout(r,400));alive=await raw('GET','/health')}if(alive.status!==200)bad.push('application stopped responding (health '+alive.status+')');
 return bad.length?{status:'FAIL',evidence:bad,requests:n}:{status:'PASS',evidence:[n+' malformed requests → 4xx; app healthy'],requests:n}}));
suite.push(check('API-IDENTIFIERS','API','Invalid and out-of-range identifiers return 4xx, not errors',{severity:'medium',cwe:'CWE-20',asvs:'V2 Validation and Business Logic'},async()=>{
 const bad=[];for(const res of resources){const ip=itemPath(res);if(!ip)continue;for(const m of ['GET','PUT','DELETE'])for(const id of ['0','-1','99999999999999999999','abc','NaN','1.5','%00','00000000-0000-0000-0000-000000000000']){
  const r=await J(m,fill(ip,id),m==='PUT'?validBody(res,13):undefined,admin);if(r.status>=500)bad.push(m+' '+fill(ip,id)+' → HTTP '+r.status)}}
 return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['invalid identifiers → 4xx']}}));
suite.push(check('API-METHODS','API','Unexpected HTTP methods are refused and TRACE is not echoed',{severity:'low',cwe:'CWE-749',asvs:'V4 API and Web Service'},async()=>{
 const bad=[];for(const p of ['/',...resources.map(r=>r.path)])for(const m of ['TRACE','PATCH','PROPFIND','CONNECT']){if(m==='CONNECT')continue;const r=await raw(m,p,{cookie:admin,headers:{Origin:origin,'X-Tcl-Probe':'trace-me'}});
  if(r.status>=500)bad.push(m+' '+p+' → HTTP '+r.status);if(m==='TRACE'&&r.status===200&&/trace-me/i.test(r.text))bad.push('TRACE echoes request headers on '+p)}
 return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['unexpected methods refused']}}));
suite.push(check('API-CORS','API','Other websites cannot read API responses (CORS)',{severity:'high',cwe:'CWE-942',asvs:'V3 Web Frontend Security'},async()=>{
 const bad=[];for(const p of [...resources.map(r=>r.path),'/api/auth/me']){for(const m of ['GET','OPTIONS']){const r=await raw(m,p,{cookie:admin,headers:{Origin:'http://evil.example','Access-Control-Request-Method':'POST'}});
  const acao=r.headers['access-control-allow-origin'],cred=r.headers['access-control-allow-credentials'];
  if(acao==='http://evil.example'&&String(cred)==='true')bad.push(m+' '+p+': reflects foreign origin WITH credentials');else if(acao==='*'||acao==='http://evil.example')bad.push(m+' '+p+': Access-Control-Allow-Origin '+acao)}}
 return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['no cross-origin read access granted']}}));
// ------------------------------------------------------------------------- common web
suite.push(check('WEB-SECURITY-HEADERS','Configuration','Pages, API responses and errors carry the security headers',{severity:'medium',cwe:'CWE-693',asvs:'V3 Web Frontend Security'},async()=>{
 const bad=[];const targets=[['/','page'],[resources[0]?.path||'/api/auth/me','API'],['/no-such-page-'+randomBytes(2).toString('hex')+'.js','not found'],[(resources[0]?.path||'/api/x')+'/abc','error']];
 for(const [p,label] of targets){const r=await raw('GET',p,{cookie:admin});const h=r.headers;const csp=String(h['content-security-policy']||'');const miss=[];
  if(!csp)miss.push('Content-Security-Policy');else{if(/script-src[^;]*'unsafe-(inline|eval)'/.test(csp)||(!/script-src/.test(csp)&&/default-src[^;]*'unsafe-inline'/.test(csp)))miss.push('CSP allows inline/eval script');if(!/frame-ancestors\s+'none'|frame-ancestors\s+'self'/.test(csp)&&!/deny|sameorigin/i.test(String(h['x-frame-options']||'')))miss.push('anti-framing')}
  if(!/nosniff/i.test(String(h['x-content-type-options']||'')))miss.push('X-Content-Type-Options');if(!h['referrer-policy'])miss.push('Referrer-Policy');
  if(miss.length)bad.push(label+' '+p+' ('+r.status+'): missing '+miss.join(', '))}
 return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['CSP, anti-framing, nosniff and Referrer-Policy on '+targets.length+' response types']}}));
suite.push(check('WEB-INFO-DISCLOSURE','Configuration','No stack traces, SQL errors or technology banners are revealed',{severity:'medium',cwe:'CWE-209',asvs:'V16 Security Logging and Error Handling'},async()=>{
 const bad=[];const probes=[['GET','/'],['GET',(resources[0]?.path||'/api/x')+"/'"],['POST',resources[0]?.path||'/api/x','{bad'],['GET','/api/'+randomBytes(3).toString('hex')]];
 for(const [m,p,b] of probes){const r=await raw(m,p,{body:b??null,cookie:admin,headers:{Origin:origin,'Content-Type':'application/json'}});
  if(r.headers['x-powered-by'])bad.push('X-Powered-By: '+r.headers['x-powered-by']);if(/\d/.test(String(r.headers.server||'')))bad.push('Server header reveals a version: '+r.headers.server);
  if(LEAK.test(r.text))bad.push(m+' '+p+' → response contains internal details: '+(r.text.match(LEAK)||[''])[0].slice(0,60))}
 return bad.length?{status:'FAIL',evidence:[...new Set(bad)]}:{status:'PASS',evidence:['error responses are generic']}}));
suite.push(check('WEB-OPEN-REDIRECT','Configuration','The app never redirects to another website on request',{severity:'medium',cwe:'CWE-601',asvs:'V15 Secure Coding and Architecture'},async()=>{
 const bad=[];for(const p of ['/?next=http://evil.example/','/?redirect=https://evil.example','/login?returnTo=//evil.example','/api/auth/login?next=http://evil.example','/?url=http://evil.example']){
  const r=await raw('GET',p,{cookie:admin});const loc=String(r.headers.location||'');if(r.status>=300&&r.status<400&&/evil\.example/.test(loc))bad.push(p+' → '+r.status+' Location: '+loc)}
 return bad.length?{status:'FAIL',evidence:bad}:{status:'PASS',evidence:['no external redirects']}}));
// ------------------------------------------------------------------------- run
for(const t of suite){
 if(timeLeft()<15_000){add({...t,status:'SKIP',evidence:['time budget used']});continue}
 const before=count;let r;try{r=await t.fn()}catch(e){r={status:'ERROR',evidence:[String(e.message).slice(0,200)]}}
 add({...t,...r,requests:r.requests||count-before});
}
const alive=await raw('GET','/health');
add({id:'WEB-AVAILABILITY',category:'Resilience',title:'The application is still healthy after the whole attack suite',severity:'high',cwe:'CWE-400',asvs:'V2 Validation and Business Logic',status:alive.status===200?'PASS':'FAIL',evidence:['GET /health → '+alive.status+' after '+count+' requests']});
add({id:'SIM-VOLUME',category:'Detection',title:'Simulated scanning volume',severity:'info',status:'PASS',evidence:[count+' requests in '+Math.round((Date.now()-started)/1000)+' s'],detectBy:'SCANNING'});
emit();
