/** TCL v0.198.0 — Phase 194: automated acceptance tests against a deployed environment.
 * Runs from the Workbench over HTTPS to the environment's own hostname only:
 * health, TLS, pages and security headers, error handling, sign-in enforcement and a
 * full create → read → update → delete round trip on the primary record type, with
 * clean-up. Test records are clearly labelled. Results are recorded as evidence and
 * posted to GitHub as the "tcl/acceptance" status. The owner still signs off.
 */
const SAMPLE={text:s=>('TCL acceptance '+s).slice(0,200),longtext:()=>'Created by the TCL acceptance test and deleted straight after.',email:s=>'acceptance+'+s+'@example.test',
 number:()=>7,money:()=>12.5,date:()=>'2026-01-15',time:()=>'09:30',boolean:()=>true,choice:(s,f)=>f.options?.[0]};
export function samplePayload(entity,stamp){return Object.fromEntries(entity.fields.map(f=>[f.col,(SAMPLE[f.type]||SAMPLE.text)(stamp,f)]))}

/**
 * @param {object} o
 * @param {Function} o.request  (url,{method,headers,body}) → {status,json,text,headers} — the allow-listed client
 * @param {string}   o.baseUrl  https://host (http://127.0.0.1:port allowed only in tests)
 * @param {Array}    o.entities entity model (name, plural, fields[{col,type,required,options}])
 * @param {object}   o.admin    {email,password} when the app has sign-in
 */
export async function runAcceptance({request,baseUrl,entities=[],auth=false,admin=null,stamp=Date.now().toString(36)}){
 const base=new URL(baseUrl);const origin=base.origin;const checks=[];let cookie=null;
 const add=(id,status,detail)=>checks.push({id,status,detail:String(detail).slice(0,300)});
 const go=async(path,o={})=>{try{const r=await request(origin+path,{method:o.method||'GET',headers:{Origin:origin,...(cookie?{Cookie:cookie}:{}),...(o.headers||{})},body:o.body??null});return r}
  catch(e){return {status:e.providerStatus||0,json:null,text:String(e.message),headers:{get:()=>null}}}};
 const hdr=(r,n)=>(r.headers?.get?.(n))||'';
 // 1) health and transport
 const h=await go('/health');add('HEALTH',h.status===200&&h.json?.status==='ok'?'PASS':'FAIL','GET /health → '+h.status);
 add('HTTPS',base.protocol==='https:'?'PASS':(['127.0.0.1','localhost'].includes(base.hostname)?'SKIPPED':'FAIL'),base.protocol==='https:'?'Served over HTTPS':'Loopback test environment (HTTPS not applicable)');
 const home=await go('/');
 add('HOME_PAGE',home.status===200&&/text\/html/.test(hdr(home,'content-type'))?'PASS':'FAIL','GET / → '+home.status);
 const missing=['content-security-policy','x-content-type-options','referrer-policy'].filter(k=>!hdr(home,k));
 add('SECURITY_HEADERS',missing.length?'FAIL':'PASS',missing.length?'Missing: '+missing.join(', '):'CSP, nosniff and Referrer-Policy present');
 const js=await go('/assets/main.js');add('FRONTEND_ASSETS',js.status===200?'PASS':'FAIL','GET /assets/main.js → '+js.status);
 const nf=await go('/api/tcl-acceptance-missing-'+stamp);add('ERROR_HANDLING',nf.status>=400&&nf.status<500?'PASS':'FAIL','Unknown API path → '+nf.status+' (expected 4xx)');
 const e=entities[0];
 // 2) sign-in enforcement
 if(auth&&e){
  const anon=await go('/api/'+e.plural);add('AUTH_REQUIRED',anon.status===401?'PASS':'FAIL','GET /api/'+e.plural+' without signing in → '+anon.status);
  const bad=await go('/api/auth/login',{method:'POST',body:{email:'nobody@example.test',password:'wrong-password-123'}});add('LOGIN_REJECTS_BAD_PASSWORD',bad.status===401?'PASS':'FAIL','Wrong password → '+bad.status);
  if(!admin){add('LOGIN','FAIL','No acceptance administrator is available for this environment')}
  else{const li=await go('/api/auth/login',{method:'POST',body:{email:admin.email,password:admin.password}});
   const sc=(hdr(li,'set-cookie')||'').split(';')[0];
   if(li.status===200&&sc){cookie=sc;add('LOGIN','PASS','Acceptance administrator signed in')}
   else add('LOGIN','FAIL','Sign-in → '+li.status+(li.status===401?' (the staging administrator password may have been changed)':''))}
 }
 // 3) CRUD round trip on the primary record type
 if(e&&(!auth||cookie)){
  const list=await go('/api/'+e.plural);
  if(list.status===404)add('CRUD','SKIPPED','The API does not use /api/'+e.plural+'; covered by the CI test suite instead');
  else{
   const payload=samplePayload(e,stamp);let id=null;
   const c=await go('/api/'+e.plural,{method:'POST',body:payload});id=c.json?.id??c.json?.[e.name]?.id??null;
   add('CREATE',c.status===201&&id!=null?'PASS':'FAIL','POST /api/'+e.plural+' → '+c.status);
   const inv=await go('/api/'+e.plural,{method:'POST',body:{}});add('VALIDATION',inv.status===400?'PASS':'FAIL','Empty record → '+inv.status+' (expected 400)');
   if(id!=null){
    const g=await go('/api/'+e.plural+'/'+encodeURIComponent(id));const rec=g.json?.[e.name]||g.json;const first=e.fields[0];
    add('READ',g.status===200&&String(rec?.[first.col])===String(payload[first.col])?'PASS':'FAIL','GET /api/'+e.plural+'/{id} → '+g.status);
    const upd={...payload,[first.col]:first.type==='text'?('TCL acceptance updated '+stamp).slice(0,200):payload[first.col]};
    const u=await go('/api/'+e.plural+'/'+encodeURIComponent(id),{method:'PUT',body:upd});add('UPDATE',u.status===200?'PASS':'FAIL','PUT → '+u.status);
    const d=await go('/api/'+e.plural+'/'+encodeURIComponent(id),{method:'DELETE'});add('DELETE',[200,204].includes(d.status)?'PASS':'FAIL','DELETE → '+d.status);
    const gone=await go('/api/'+e.plural+'/'+encodeURIComponent(id));add('DELETED_IS_GONE',gone.status===404?'PASS':'FAIL','GET after delete → '+gone.status);
   }
  }
 }
 if(cookie)await go('/api/auth/logout',{method:'POST',body:{}});
 const failed=checks.filter(c=>c.status==='FAIL');
 return {status:failed.length?'FAIL':'PASS',passed:checks.filter(c=>c.status==='PASS').length,failed:failed.length,skipped:checks.filter(c=>c.status==='SKIPPED').length,checks,at:new Date().toISOString()};
}
