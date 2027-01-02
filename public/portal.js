/* TCL v0.534.0 — client portal (read-only). Self-contained: its own minimal auth bootstrap, no console code.
   Everything shown is scoped server-side to the signed-in client's own workspace. */
(function(){
 const $=id=>document.getElementById(id);
 let portalData=null; // v0.762: current workspace info, for branding the downloadable report
 async function login(token){try{await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token})});}catch{}}
 async function get(path){const r=await fetch(path,{headers:{'X-TCL-Action':'1'}});if(r.status===401)throw {code:401};if(!r.ok){let j={};try{j=await r.json();}catch{} throw j;}return r.json();}
 function chip(text,kind){const s=document.createElement('span');s.className='ship-gate-status';s.setAttribute('data-status',kind||'');s.textContent=text;return s;}
 function appKind(status){return status==='live'?'PASS':status==='failed'?'FAIL':status==='building'?'RUN':'WARN';}

 function show(id,on){const e=$(id);if(e)e.hidden=!on;}
 const VIEWS=['portalLanding','portalSignup','portalLogin','portalChpw','portalAuthed'];
 function only(id){for(const v of VIEWS)show(v,v===id);}
 function showLanding(){only('portalLanding');}
 function showSignup(){only('portalSignup');}
 function showLogin(msg){only('portalLogin');if(msg!=null)$('loginMsg').textContent=msg;}
 function showChpw(){only('portalChpw');}
 async function boot(){
  let data;
  try{data=await get('/api/portal');}
  catch(e){ if(e&&e.code===401){showLanding();return;} $('portalMsg').textContent='Could not load your workspace. Please sign in again.'; return; }
  only('portalAuthed');
  portalData=data; // v0.762: kept for branding the downloadable scan report
  $('portalOrg').textContent=(data.displayName?data.displayName+' · ':'')+((data.org&&data.org.name)||'');
  const box=$('portalApps');box.replaceChildren();
  if(!data.apps||!data.apps.length){ $('portalMsg').textContent='No applications are shared with your workspace yet.'; }
  else{
   $('portalMsg').textContent='';
   const ul=document.createElement('ul');ul.className='portal-apps';
   for(const a of data.apps){
    const li=document.createElement('li');
    li.appendChild(chip(a.grade||a.status,appKind(a.status)));
    const t=document.createElement('strong');t.textContent=' '+a.title;li.appendChild(t);
    const s=document.createElement('span');s.className='tcl-small-note';s.textContent=' — '+a.status;li.appendChild(s);
    ul.appendChild(li);
   }
   box.appendChild(ul);
  }
  if(data.reportAvailable){const b=$('portalReport');b.hidden=false;b.addEventListener('click',()=>{window.location.href='/api/portal/report';});}
  const sel=$('reqApp');if(sel&&data.apps)for(const a of data.apps){const o=document.createElement('option');o.value=a.title;o.textContent=a.title;sel.appendChild(o);}
  const asel=$('actApp');if(asel&&data.apps)for(const a of data.apps){const o=document.createElement('option');o.value=a.title;o.textContent=a.title;asel.appendChild(o);}
  show('portalScan',!!data.scanEnabled); // v0.642: scanning appears only when the client's plan includes it
  await loadRequests();
  await loadActions();
  await loadTeam();
  await loadPlans();
  await loadAlerts();
 }
 function actKind(s){return s==='approved'||s==='done'?'PASS':s==='rejected'?'FAIL':'WARN';}
 function renderActions(list){
  const ul=$('actList');if(!ul)return;ul.replaceChildren();
  for(const r of list){const li=document.createElement('li');
   li.appendChild(chip(r.status,actKind(r.status)));
   const t=document.createElement('strong');t.textContent=' '+r.action+' — '+r.appTitle;li.appendChild(t);
   const s=document.createElement('span');s.className='tcl-small-note';
   s.textContent=' '+new Date(r.createdAt).toLocaleDateString();li.appendChild(s);
   ul.appendChild(li);}
 }
 async function loadActions(){try{renderActions((await get('/api/portal/actions')).actions||[]);}catch{}}
 function wireActions(){
  const form=$('portalActForm');if(!form)return;
  form.addEventListener('submit',async e=>{e.preventDefault();
   const appTitle=$('actApp').value,action=$('actType').value,note=$('actNote').value||undefined;
   if(!appTitle){$('actMsg').textContent='Pick an app first.';return;}
   $('actMsg').textContent='Requesting…';
   try{const r=await fetch('/api/portal/actions',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({appTitle,action,note})});
    const j=await r.json().catch(()=>({}));
    if(!r.ok){$('actMsg').textContent=j.error||'Could not request.';return;}
    $('actMsg').textContent='Requested — queued for approval.';$('actNote').value='';
    await loadActions();}
   catch{$('actMsg').textContent='Could not request right now.';}});
 }
 function renderTeam(list){
  const ul=$('teamList');if(!ul)return;ul.replaceChildren();
  for(const m of list){
   const li=document.createElement('li');
   const t=document.createElement('strong');t.textContent=m.displayName||m.username;li.appendChild(t);
   const u=document.createElement('span');u.className='tcl-small-note';u.textContent=' @'+m.username;li.appendChild(u);
   const rm=document.createElement('button');rm.type='button';rm.className='btn ghost portal-rm';rm.textContent='Remove';
   rm.addEventListener('click',async()=>{rm.disabled=true;
    try{const r=await fetch('/api/portal/team/remove',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({userId:m.id})});
     if(!r.ok){rm.disabled=false;return;}await loadTeam();}catch{rm.disabled=false;}});
   li.appendChild(rm);ul.appendChild(li);
  }
 }
 async function loadTeam(){try{renderTeam((await get('/api/portal/team')).members||[]);}catch{}}
 function wireTeam(){
  const form=$('portalTeamForm');if(!form)return;
  form.addEventListener('submit',async e=>{e.preventDefault();
   const username=$('teamUser').value,displayName=$('teamName').value;
   $('teamMsg').textContent='Inviting…';
   try{const r=await fetch('/api/portal/team/invite',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({username,displayName})});
    const j=await r.json().catch(()=>({}));
    if(!r.ok){$('teamMsg').textContent=j.error||'Could not invite.';return;}
    $('teamMsg').textContent='Invited '+(j.member&&j.member.username)+' — one-time password: '+(j.temporaryPassword||'(set)')+' (copy it now)';
    $('teamUser').value='';$('teamName').value='';await loadTeam();}
   catch{$('teamMsg').textContent='Could not invite right now.';}});
 }
 function reqKind(s){return s==='closed'?'PASS':s==='in_progress'?'RUN':s==='acknowledged'?'WARN':'';}
 function renderRequests(list){
  const ul=$('reqList');if(!ul)return;ul.replaceChildren();
  for(const r of list){const li=document.createElement('li');
   li.appendChild(chip(String(r.status).replace('_',' '),reqKind(r.status)));
   const t=document.createElement('strong');t.textContent=' '+r.subject;li.appendChild(t);
   const s=document.createElement('span');s.className='tcl-small-note';
   s.textContent=(r.appTitle?r.appTitle+' · ':'')+new Date(r.createdAt).toLocaleDateString();li.appendChild(s);
   ul.appendChild(li);}
 }
 async function loadRequests(){try{renderRequests((await get('/api/portal/requests')).requests||[]);}catch{}}
 function wireForm(){
  const form=$('portalReqForm');if(!form)return;
  form.addEventListener('submit',async e=>{e.preventDefault();
   const subject=$('reqSubject').value,body=$('reqBody').value,appTitle=$('reqApp').value||undefined;
   $('reqMsg').textContent='Submitting…';
   try{const r=await fetch('/api/portal/requests',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({subject,body,appTitle})});
    const j=await r.json().catch(()=>({}));
    if(!r.ok){$('reqMsg').textContent=j.error||'Could not submit.';return;}
    $('reqMsg').textContent='Submitted — thank you.';$('reqSubject').value='';$('reqBody').value='';
    await loadRequests();}
   catch{$('reqMsg').textContent='Could not submit right now.';}});
 }

 const out=$('portalSignout');if(out)out.addEventListener('click',async()=>{try{await fetch('/api/auth/logout',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'}});}catch{} $('loginUser').value='';$('loginPass').value='';showLanding();});
 // ---- v0.654 landing + self-service signup ----
 $('landingSignup')&&$('landingSignup').addEventListener('click',()=>{$('suMsg').textContent='';showSignup();});
 $('landingSignin')&&$('landingSignin').addEventListener('click',()=>showLogin(''));
 $('suBack')&&$('suBack').addEventListener('click',()=>showLanding());
 $('portalSignupForm')&&$('portalSignupForm').addEventListener('submit',async e=>{e.preventDefault();
  const name=$('suName').value.trim(),workspace=$('suWorkspace').value.trim(),username=$('suUser').value.trim(),email=$('suEmail').value.trim(),password=$('suPass').value;
  $('suMsg').textContent='Creating…';
  try{const r=await fetch('/api/portal/signup',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({name,workspace,username,email,password})});
   const j=await r.json().catch(()=>({}));
   if(!r.ok){$('suMsg').textContent=j.error||'Could not create the account.';return;}
   for(const id of ['suName','suWorkspace','suUser','suEmail','suPass'])$(id).value='';
   $('suMsg').textContent='Account created for "'+(j.username||username)+'". We\u2019ll activate it shortly — you can sign in once it\u2019s approved.';
  }catch{$('suMsg').textContent='Could not sign up right now.';}});
 wireForm();
 wireActions();
 wireTeam();
 // ---- v0.642 security scanning ----
 function scanSev(s){return s==='critical'||s==='high'?'FAIL':s==='medium'?'WARN':'';}
 function scanChecks(checks){
  const ul=document.createElement('ul');ul.className='portal-apps';
  for(const c of checks){const li=document.createElement('li');
   li.appendChild(chip(c.status==='ok'?'ok':c.severity,c.status==='ok'?'PASS':scanSev(c.severity)));
   const t=document.createElement('strong');t.textContent=' '+c.title;li.appendChild(t);
   const s=document.createElement('span');s.className='tcl-small-note';s.textContent=' — '+(c.status==='ok'?c.plain:(c.fix||c.plain));li.appendChild(s);
   ul.appendChild(li);}
  return ul;
 }
 function renderDelta(box,d){ // v0.738: what changed since the last scan of this target
  if(!d)return;const p=document.createElement('p');p.className='tcl-small-note';
  if(d.first)p.textContent='First scan recorded — re-scan after you make changes to see what improved.';
  else{const bits=[];if(d.resolved.length)bits.push(d.resolved.length+' fixed');if(d.added.length)bits.push(d.added.length+' new');
   if(d.gradeDropped)bits.push('grade '+d.prevGrade+'→'+d.grade);
   p.textContent='Since your last scan: '+(bits.length?bits.join(' · '):'no change')+'.';
   p.appendChild(document.createTextNode(''));if(d.regressed)p.className='tcl-small-note tcl-alert';}
  box.appendChild(p);
 }
 // v0.762: build a branded, printable HTML report from the scan the client just ran (print → Save as PDF).
 function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
 function buildReportHtml(r){
  const org=(portalData&&portalData.org&&portalData.org.name)||'Your organisation';
  const when=new Date().toLocaleString();
  const sections=r.sections||[{name:'Findings',checks:r.checks||[]}];
  const row=c=>`<tr class="${c.status==='ok'?'ok':'bad'}"><td>${c.status==='ok'?'PASS':esc(c.severity||'issue').toUpperCase()}</td><td><strong>${esc(c.title)}</strong><div class="m">${esc(c.status==='ok'?c.plain:(c.fix||c.plain))}</div></td></tr>`;
  const secs=sections.map(s=>`<h2>${esc(s.name)}</h2><table>${(s.checks||[]).map(row).join('')||'<tr><td colspan=2 class="m">No checks.</td></tr>'}</table>`).join('');
  const grade=r.grade?`<div class="grade g${esc(r.grade)}">${esc(r.grade)}</div>`:'';
  const exposed=r.exposed&&r.exposed.length?`<p class="m">Exposed paths: ${r.exposed.map(esc).join(', ')}</p>`:'';
  return `<!doctype html><html><head><meta charset="utf-8"><title>Security report — ${esc(org)}</title>
<style>body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#1a1a2e;max-width:820px;margin:32px auto;padding:0 20px}
h1{font-size:22px;margin:0}h2{font-size:15px;margin:22px 0 6px;border-bottom:2px solid #eee;padding-bottom:4px}
.head{display:flex;justify-content:space-between;align-items:center;border-bottom:3px solid #1a1a2e;padding-bottom:12px}
.m{color:#666;font-size:12px}table{width:100%;border-collapse:collapse;margin:0}td{padding:7px 8px;border-bottom:1px solid #f0f0f0;vertical-align:top}
td:first-child{white-space:nowrap;font-size:11px;font-weight:700;width:70px}tr.ok td:first-child{color:#0a7a3b}tr.bad td:first-child{color:#c0392b}
.grade{font-size:34px;font-weight:800;border:3px solid;border-radius:10px;width:58px;height:58px;display:flex;align-items:center;justify-content:center}
.gA{color:#0a7a3b;border-color:#0a7a3b}.gB{color:#2d7a2d;border-color:#2d7a2d}.gC{color:#b8860b;border-color:#b8860b}.gD,.gF{color:#c0392b;border-color:#c0392b}
.foot{margin-top:28px;border-top:1px solid #eee;padding-top:10px;color:#888;font-size:11px}@media print{body{margin:0}}</style></head>
<body><div class="head"><div><h1>Security Assessment Report</h1><div class="m">${esc(org)} · ${esc(r.url||'')} · ${esc(when)}</div></div>${grade}</div>
${exposed}${secs}
<div class="foot">Generated by TCL Security. Non-intrusive assessment; findings reflect the target's state at scan time. Apply fixes at your web server, CDN or DNS provider.</div>
<script>window.onload=function(){setTimeout(function(){window.print()},400)}<\/script></body></html>`;
 }
 function downloadReport(r){const w=window.open('','_blank');if(!w){$('scanMsg').textContent='Allow pop-ups to open the printable report.';return;}w.document.write(buildReportHtml(r));w.document.close();}
 function renderSiteScan(r){
  const box=$('scanResult');box.replaceChildren();$('scanMsg').textContent='';
  const h=document.createElement('p');h.appendChild(chip('Headers grade '+r.grade,r.grade==='A'?'PASS':r.grade==='B'?'WARN':'FAIL'));
  const sub=document.createElement('span');sub.className='tcl-small-note';sub.textContent=' '+r.url;h.appendChild(sub);box.appendChild(h);
  if(r.sections&&r.sections.length){
   for(const sec of r.sections){
    const hd=document.createElement('h3');hd.className='portal-h2';hd.style.fontSize='15px';hd.textContent=sec.name;box.appendChild(hd);
    box.appendChild(scanChecks(sec.checks||[]));
    if(sec.certificate&&sec.certificate.issuer){const p=document.createElement('p');p.className='tcl-small-note';p.textContent='Issuer: '+sec.certificate.issuer+' · '+(sec.certificate.daysRemaining!=null?(sec.certificate.daysRemaining+' days left'):'')+(sec.certificate.keyBits?(' · '+sec.certificate.keyBits+'-bit'):'');box.appendChild(p);}
    if(sec.records){const p=document.createElement('p');p.className='tcl-small-note';p.textContent='MX: '+((sec.records.mx||[]).join(', ')||'—')+' · SPF: '+(sec.records.spf?'yes':'no')+' · DMARC: '+(sec.records.dmarc?'yes':'no');box.appendChild(p);}
   }
  }else{box.appendChild(scanChecks(r.checks||[]));}
  if(r.remediationPlan){const b=document.createElement('button');b.className='btn secondary';b.textContent='Download remediation plan';
   b.addEventListener('click',()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([r.remediationPlan],{type:'text/markdown'}));a.download='remediation-plan.md';a.click();});
   box.appendChild(b);}
  renderDelta(box,r.sinceLast);
  addReportButton(box,r);
 }
 function addReportButton(box,r){const b=document.createElement('button');b.className='btn secondary';b.textContent='Download report (PDF)';
  b.addEventListener('click',()=>downloadReport(r));box.appendChild(b);}
 function renderCodeScan(r){
  const box=$('scanResult');box.replaceChildren();$('scanMsg').textContent='';
  const h=document.createElement('p');h.appendChild(chip((r.summary.count||0)+' finding'+(r.summary.count===1?'':'s'),r.summary.count?'FAIL':'PASS'));
  const sub=document.createElement('span');sub.className='tcl-small-note';sub.textContent=' across '+r.files+' file'+(r.files===1?'':'s');h.appendChild(sub);box.appendChild(h);
  if(!r.findings.length){box.appendChild(Object.assign(document.createElement('p'),{className:'tcl-small-note',textContent:'No common vulnerabilities found in the submitted code.'}));return;}
  const ul=document.createElement('ul');ul.className='portal-apps';
  for(const f of r.findings.slice(0,100)){const li=document.createElement('li');
   li.appendChild(chip(f.severity,scanSev(f.severity)));
   const t=document.createElement('strong');t.textContent=' '+f.title;li.appendChild(t);
   const s=document.createElement('span');s.className='tcl-small-note';s.textContent=' — '+(f.file||'')+(f.line?(':'+f.line):'')+(f.fix?(' · '+f.fix):'');li.appendChild(s);
   ul.appendChild(li);}
  box.appendChild(ul);
 }
 const scanForm=$('portalScanForm');if(scanForm)scanForm.addEventListener('submit',async e=>{e.preventDefault();
  const url=$('scanUrl').value.trim();if(!url){$('scanMsg').textContent='Enter a web address.';return;}
  $('scanMsg').textContent='Scanning…';$('scanResult').replaceChildren();
  try{const r=await fetch('/api/portal/scan/site',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({url})});
   const j=await r.json().catch(()=>({}));if(j&&j.ok)renderSiteScan(j);else $('scanMsg').textContent=(j&&j.error)||'Scan failed.';
  }catch{$('scanMsg').textContent='Could not scan right now.';}});
 const scanCode=$('scanCodeBtn');if(scanCode)scanCode.addEventListener('click',async()=>{
  const name=$('scanCodeName').value.trim()||'input.js',body=$('scanCodeBody').value;if(!body){$('scanMsg').textContent='Paste some code first.';return;}
  $('scanMsg').textContent='Scanning code…';$('scanResult').replaceChildren();
  try{const r=await fetch('/api/portal/scan/code',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({files:{[name]:body}})});
   const j=await r.json().catch(()=>({}));if(j&&j.ok)renderCodeScan(j);else $('scanMsg').textContent=(j&&j.error)||'Scan failed.';
  }catch{$('scanMsg').textContent='Could not scan right now.';}});
 // ---- v0.738 security alerts from scheduled re-scans ----
 async function loadAlerts(){
  try{const d=await (await fetch('/api/portal/alerts')).json();const list=$('alertList');if(!list)return;
   const alerts=d.alerts||[];show('portalAlerts',alerts.length>0);list.replaceChildren();
   for(const a of alerts){const row=document.createElement('div');row.className='portal-app-row';
    row.appendChild(chip(a.gradeDropped?'grade drop':'new issue','FAIL'));
    const t=document.createElement('strong');t.textContent=' '+a.target;row.appendChild(t);
    const s=document.createElement('span');s.className='tcl-small-note';s.textContent=' — '+a.summary+' ('+new Date(a.at).toLocaleDateString()+')';row.appendChild(s);
    list.appendChild(row);}
   if(d.unread>0){try{await fetch('/api/portal/alerts/read',{method:'POST',headers:{'X-TCL-Action':'1'}});}catch{}}
  }catch{}
 }
 // ---- v0.702 plans + paywall ----
 async function loadPlans(){
  try{const d=await (await fetch('/api/portal/plans')).json();renderPlans(d);}catch{}
 }
 function renderPlans(d){
  const cur=$('planCurrent'),list=$('planList');if(!cur||!list)return;
  const sub=d.subscription||{},names={free:'Free',starter:'Starter',pro:'Pro'};
  let line='You\u2019re on the '+(names[d.current]||d.current)+' plan.';
  if(sub.status==='pending')line+=' An upgrade to '+(names[sub.requestedPlan]||sub.requestedPlan)+' is pending payment confirmation.';
  if(d.usage&&d.usage.limit!=null)line+=' Scans this month: '+d.usage.used+' of '+d.usage.limit+'.';
  else if(d.current!=='free')line+=' Unlimited scans.';
  cur.textContent=line;
  list.replaceChildren();
  for(const p of (d.plans||[])){
   const li=document.createElement('div');li.className='portal-app-row';
   const t=document.createElement('strong');t.textContent=p.name+(p.priceUSD>0?(' — $'+p.priceUSD+'/mo'):' — free');li.appendChild(t);
   const s=document.createElement('span');s.className='tcl-small-note';s.textContent=' '+p.blurb;li.appendChild(s);
   if(p.priceUSD>0&&d.current!==p.id){
    const pending=sub.status==='pending'&&sub.requestedPlan===p.id;
    const b=document.createElement('button');b.className='btn primary';b.textContent=pending?'Awaiting payment':'Upgrade — pay online';
    b.addEventListener('click',()=>upgrade(p.id,{}));li.appendChild(b);
    const b2=document.createElement('button');b2.className='btn secondary';b2.textContent='Request a payment link / other method';
    b2.addEventListener('click',()=>requestPayment(p.id,p.name));li.appendChild(b2);
   }
   list.appendChild(li);
  }
  if(d.supportContact){const p=document.createElement('p');p.className='tcl-small-note';p.textContent='Prefer another payment method, or need help? Contact us: '+d.supportContact;list.appendChild(p);}
 }
 async function upgrade(planId,{note='',contact=''}={}){
  $('planMsg').textContent=note?'Sending your request…':'Setting up checkout…';
  try{const r=await fetch('/api/portal/billing/upgrade',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({planId,note,contact})});
   const j=await r.json().catch(()=>({}));
   if(j&&j.ok){
    if(j.checkoutUrl&&!note){window.open(j.checkoutUrl,'_blank','noopener');$('planMsg').textContent='Opened PayPal checkout (ref '+j.orderRef+'). After you pay, we\u2019ll confirm and switch your plan on — usually within a day.';}
    else $('planMsg').textContent='Request sent (ref '+j.orderRef+'). The site administrator will send you a payment link or details'+(contact?' at '+contact:'')+' shortly.';
    loadPlans();
   }else $('planMsg').textContent=(j&&j.error)||'Could not start the upgrade.';
  }catch{$('planMsg').textContent='Could not do that right now.';}
 }
 function requestPayment(planId,planName){
  const method=prompt('How would you like to pay for the '+planName+' plan? (e.g. PayPal, bank transfer, card) — and where should we send the payment details? Enter an email or phone:');
  if(method===null)return; // cancelled
  upgrade(planId,{note:'Payment request for '+planName+'. Preferred method/notes: '+(method||'(not specified)'),contact:method||''});
 }
 // ---- v0.690 domain-ownership verification + exposure scan ----
 function renderExposure(r){
  const box=$('scanResult');box.replaceChildren();$('ownMsg').textContent='';
  const h=document.createElement('p');h.appendChild(chip(r.exposed.length?(r.exposed.length+' exposed'):'None exposed',r.exposed.length?'FAIL':'PASS'));
  const sub=document.createElement('span');sub.className='tcl-small-note';sub.textContent=' '+r.url+' — '+r.checked+' sensitive paths checked';h.appendChild(sub);box.appendChild(h);
  box.appendChild(scanChecks(r.checks||[]));
  renderDelta(box,r.sinceLast);
  addReportButton(box,r);
 }
 const asUrl=d=>/^https?:\/\//i.test(d)?d:('https://'+d);
 $('ownStartBtn')&&$('ownStartBtn').addEventListener('click',async()=>{
  const domain=$('ownDomain').value.trim();if(!domain){$('ownMsg').textContent='Enter your domain.';return;}
  $('ownMsg').textContent='…';
  try{const r=await fetch('/api/portal/ownership/start',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({domain})});
   const j=await r.json().catch(()=>({}));
   if(j&&j.ok){$('ownRecord').textContent='Add this DNS TXT record, then click Verify: '+j.record+'  →  '+j.value;$('ownMsg').textContent=j.verified?'Already verified.':'Waiting for the TXT record.';}
   else $('ownMsg').textContent=(j&&j.error)||'Could not start verification.';
  }catch{$('ownMsg').textContent='Could not start verification.';}});
 $('ownVerifyBtn')&&$('ownVerifyBtn').addEventListener('click',async()=>{
  const domain=$('ownDomain').value.trim();if(!domain){$('ownMsg').textContent='Enter your domain.';return;}
  $('ownMsg').textContent='Checking DNS…';
  try{const r=await fetch('/api/portal/ownership/verify',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({domain})});
   const j=await r.json().catch(()=>({}));$('ownMsg').textContent=j&&j.verified?'Verified — you can now run an exposure scan on '+domain+'.':((j&&j.error)||'Not verified yet.');
  }catch{$('ownMsg').textContent='Could not check right now.';}});
 $('exposureBtn')&&$('exposureBtn').addEventListener('click',async()=>{
  const domain=$('ownDomain').value.trim();if(!domain){$('ownMsg').textContent='Enter your domain.';return;}
  $('ownMsg').textContent='Scanning for exposed files…';$('scanResult').replaceChildren();
  try{const r=await fetch('/api/portal/scan/exposure',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({url:asUrl(domain)})});
   const j=await r.json().catch(()=>({}));if(j&&j.ok)renderExposure(j);else $('ownMsg').textContent=(j&&j.error)||'Scan failed.';
  }catch{$('ownMsg').textContent='Could not scan right now.';}});
 // ---- sign-in + first-time password change (hosted portal has no owner console) ----
 let currentPass='';
 $('portalLoginForm')&&$('portalLoginForm').addEventListener('submit',async e=>{e.preventDefault();
  const username=$('loginUser').value.trim(),password=$('loginPass').value;
  if(!username||!password){$('loginMsg').textContent='Enter your username and password.';return;}
  $('loginMsg').textContent='Signing in…';
  try{const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({username,password})});
   const j=await r.json().catch(()=>({}));
   if(!r.ok){$('loginMsg').textContent=j.error||'Sign-in failed.';return;}
   currentPass=password;
   if(j.restricted==='password'){$('chpwMsg').textContent='';showChpw();return;}
   if(j.restricted==='mfa'){$('loginMsg').textContent='This account needs multi-factor set-up, which the portal does not support yet.';return;}
   $('loginPass').value='';$('loginMsg').textContent='';await boot();
  }catch{$('loginMsg').textContent='Could not sign in right now.';}});
 $('portalChpwForm')&&$('portalChpwForm').addEventListener('submit',async e=>{e.preventDefault();
  const next=$('chpwNew').value,confirm=$('chpwConfirm').value;
  if(next!==confirm){$('chpwMsg').textContent='The two passwords do not match.';return;}
  $('chpwMsg').textContent='Saving…';
  try{const r=await fetch('/api/me/password',{method:'POST',headers:{'Content-Type':'application/json','X-TCL-Action':'1'},body:JSON.stringify({current:currentPass,next})});
   const j=await r.json().catch(()=>({}));
   if(!r.ok){$('chpwMsg').textContent=j.error||'Could not set your password.';return;}
   currentPass='';$('chpwNew').value='';$('chpwConfirm').value='';$('loginPass').value='';await boot();
  }catch{$('chpwMsg').textContent='Could not save right now.';}});
 // start: honor an owner access token in the URL, then load (shows sign-in if not authenticated)
 (async()=>{const m=location.hash.match(/access=([A-Za-z0-9._-]+)/);if(m){await login(m[1]);history.replaceState(null,'',location.pathname);}await boot();})();
})();
