/** TCL Prompt Studio: protected, local, single-page static website prototyping.
 * No unreviewed generated code is executed by this Node process. The preview
 * runs solely in a CSP-restricted, opaque-origin browser iframe.
 * No production deployment, remote publishing, dependency installation,
 * repository edits or autonomous host command execution.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes, createHash, createCipheriv, createDecipheriv} from 'node:crypto';
import {Script} from 'node:vm';
import {localModels,readGeneration} from './agent.mjs';

const ID=/^[a-f0-9]{24}$/;
const sha=value=>createHash('sha256').update(value).digest('hex');
const timestamp=()=>new Date().toISOString();
function safeText(value){return String(value??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;')}
/** A predictable, offline-only preview to unblock first-run validation failures.
 * It is an explicitly labelled deterministic starter, NOT output from Ollama.
 */
export function secureStarterSource(title='New website',topic='general'){
  const brand=safeText(limit(String(title||'New website').trim(),65));
  const isHealth=topic==='healthcare',isTech=topic==='technology';
  const intro=isHealth?'A welcoming demonstration healthcare website with accessible information and an offline appointment-enquiry example.':isTech?'A demonstration digital-solutions website with services, secure engineering principles and a contact experience.':'A modern, responsive demonstration website ready for safe local refinement.';
  const services=isHealth?['Patient information','Appointment enquiries','Community care']:isTech?['Software engineering','Secure cloud solutions','Technical consulting']:['What we offer','Our approach','Get in touch'];
  const cards=services.map((name,i)=>`<article class="feature"><span class="num">0${i+1}</span><h3>${safeText(name)}</h3><p>Explore this sample section. Replace the wording in your next Prompt Studio instruction.</p></article>`).join('');
  return {summary:'SECURE STARTER — locally generated preview; earlier AI output was rejected and was NOT used.',
    html:`<header class="top"><div class="brand">${brand}</div><nav aria-label="Main navigation"><a href="#home">Home</a><a href="#services">Services</a><a href="#contact">Contact</a></nav></header><main id="home"><section class="hero"><span class="badge">Private local prototype · demo data only</span><h1>${brand}</h1><p>${safeText(intro)}</p><a class="action" href="#services">Explore our services</a></section><section id="services"><p class="eyebrow">Our focus</p><h2>Purpose-built experiences</h2><div class="grid">${cards}</div></section><section id="contact" class="contact"><div><p class="eyebrow">Contact demo</p><h2>Start a conversation</h2><p>This form never sends information, emails or network requests. Use synthetic information only.</p></div><form id="demoForm" novalidate><label for="demoName">Name</label><input id="demoName" autocomplete="off" maxlength="60" placeholder="Sample visitor" required><label for="demoMessage">Message</label><textarea id="demoMessage" maxlength="240" placeholder="Sample project enquiry" required></textarea><button type="submit">Show local confirmation</button><p role="status" id="formStatus" aria-live="polite"></p></form></section></main><footer>Local demonstration · no clinical or production connection</footer>`,
    css:`:root{font-family:ui-sans-serif,system-ui,sans-serif;color:#15283f;background:#f7fafc}*{box-sizing:border-box}body{margin:0}a{color:inherit}.top{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:22px max(24px,6vw);background:white;border-bottom:1px solid #dce6f0}.brand{font-size:1.12rem;font-weight:800}.top nav{display:flex;gap:22px;flex-wrap:wrap}.top a{text-decoration:none}.top a:hover,.top a:focus{text-decoration:underline}main{max-width:1100px;margin:0 auto;padding:0 24px}.hero{padding:90px 0 80px}.badge,.eyebrow{font-size:.75rem;font-weight:800;text-transform:uppercase;letter-spacing:.11em;color:#0b6d79}.hero h1{font-size:clamp(2.3rem,6vw,4.4rem);line-height:1.1;max-width:820px;margin:22px 0}.hero p{max-width:670px;font-size:1.18rem;line-height:1.7;color:#47586b}.action,button{display:inline-block;border:0;border-radius:10px;background:#146b88;color:white;padding:14px 22px;text-decoration:none;font-weight:700;cursor:pointer}.action{margin-top:22px}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px;margin:22px 0 75px}.feature{background:white;border:1px solid #e0e9f2;border-radius:18px;padding:25px;min-height:225px;box-shadow:0 8px 26px #19324a09}.feature h3{font-size:1.2rem}.feature p,.contact p{color:#4d5f70;line-height:1.6}.num{font-weight:800;color:#15829a}.contact{display:grid;grid-template-columns:1fr 1fr;gap:40px;background:#eaf2f7;border-radius:22px;padding:36px;margin:20px 0 80px}form{display:grid;gap:10px}label{font-weight:700}input,textarea{width:100%;border-radius:8px;border:1px solid #b5c9d8;font:inherit;padding:12px;background:white}textarea{min-height:95px}#formStatus{min-height:28px}footer{text-align:center;background:#162c42;color:white;padding:25px}@media(max-width:750px){.top{align-items:flex-start;flex-direction:column}.hero{padding:60px 0}.grid,.contact{grid-template-columns:1fr}.contact{padding:26px}.feature{min-height:0}}`,
    js:`const demo=document.getElementById('demoForm');const status=document.getElementById('formStatus');demo.addEventListener('submit',event=>{event.preventDefault();const name=document.getElementById('demoName').value.trim();const message=document.getElementById('demoMessage').value.trim();status.textContent=name&&message?'Demonstration confirmed locally. Nothing was submitted or saved.':'Please complete both sample fields.';});`};
}
const limit=(text,n)=>String(text??'').slice(0,n);
const SCHEMA={type:'object',properties:{summary:{type:'string'},html:{type:'string'},css:{type:'string'},js:{type:'string'}},required:['summary','html','css','js']};
export const STUDIO_TIMEOUT_MS=480_000;

export function checkStudioFiles(raw){
  if(!raw||typeof raw!=='object'||!['html','css','js'].every(k=>typeof raw[k]==='string'))throw new Error('AI did not return HTML, CSS and JavaScript source.');
  const files={html:raw.html.trim(),css:raw.css.trim(),js:raw.js.trim()};
  const max={html:30000,css:20000,js:20000};
  for(const [k,v] of Object.entries(files)){
    if(v.length>max[k])throw new Error(`${k.toUpperCase()} exceeds the safe preview size limit.`);
    if(/[\u0000-\u0008\u000b\u000e-\u001f]/.test(v))throw new Error('Unexpected control characters in source.');
  }
  if(!/<(?:main|body|section|div|article|header|h1)\b/i.test(files.html))throw new Error('Generated website has no meaningful HTML structure.');
  if(/<\s*\/?\s*(?:script|style|link|iframe|frame|object|embed|base|meta|svg|math|html|head|body)\b/i.test(files.html))throw new Error('Embedded scripts, CSS, external resources and active markup in HTML are prohibited. Return HTML body markup only.');
  if(/\bon\w+\s*=|javascript\s*:|data\s*:\s*text\/html|<\s*form\b[^>]*action\s*=|(?:src|href)\s*=\s*["']?(?:https?:|\/\/|file:|ftp:)/i.test(files.html))throw new Error('HTML contains inline event handlers or an external destination.');
  if(/<\s*\/?\s*script|<\s*\/?\s*style|@import\b|url\s*\(|expression\s*\(|behavior\s*:/i.test(files.css))throw new Error('CSS contains an external-resource or markup directive.');
  if(/<\s*\/?\s*script\b|<\s*\/?\s*style\b|\b(?:eval|Function)\s*\(|\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|Worker|importScripts)\b|\bsendBeacon\s*\(|\bimport\s*\(|\b(?:localStorage|sessionStorage|indexedDB|document\.cookie)\b|\b(?:window\.open|location\.assign|location\.replace)\b|\b(?:require|process|child_process)\b/i.test(files.js))throw new Error('JavaScript requests a prohibited network, storage, execution or navigation API.');
  try{new Script(files.js,{filename:'studio-preview.js'});}catch(e){throw new Error('Generated JavaScript has a syntax error: '+limit(e.message,240));}
  const check={status:'PASS',scope:'STATIC_PREVIEW_GUARDS_ONLY',checks:['HTML body structure','No external markup/resources','No dynamic network, storage or eval APIs detected','JavaScript syntax verified'],notice:'Static checks and browser isolation are not a security certification or a substitute for functional tests.'};
  return {files,check};
}
export function htmlForPreview(files){
  const {files:s}=checkStudioFiles(files);
  // The iframe MUST be sandboxed without allow-same-origin. CSP also blocks
  // all outbound resource loading, form submission and network connections.
  const nonce=randomBytes(18).toString('base64');
  // Nonce-based CSP explicitly prohibits generated onclick/onsubmit HTML handlers.
  // The isolated iframe keeps an opaque origin and cannot navigate its parent.
  const csp=`default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-src 'none'; media-src 'none';`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="${csp}"><style>${s.css}</style></head><body>${s.html}<script nonce="${nonce}">${s.js}</script></body></html>`;
}
function atomic(file,contents){
  const tmp=file+'.'+randomBytes(5).toString('hex')+'.tmp';
  fs.writeFileSync(tmp,contents,{flag:'wx',mode:0o600});
  try{fs.renameSync(tmp,file);}catch(e){fs.rmSync(tmp,{force:true});throw e;}
}
export function openPromptStudio(base,{fetchFn=fetch}={}){
  const dir=path.join(base,'prompt-studio');fs.mkdirSync(dir,{recursive:true,mode:0o700});
  const keyFile=path.join(dir,'store.key'),dataFile=path.join(dir,'store.enc');
  if(!fs.existsSync(keyFile)){
    if(fs.existsSync(dataFile))throw new Error('Prompt Studio encryption key missing; refusing to replace saved projects.');
    fs.writeFileSync(keyFile,randomBytes(32),{flag:'wx',mode:0o600});
  }
  const key=fs.readFileSync(keyFile);
  if(key.length!==32)throw new Error('Prompt Studio encryption key invalid.');
  let db={schema:1,sites:[]};
  if(fs.existsSync(dataFile)){
    try{
      const blob=JSON.parse(fs.readFileSync(dataFile,'utf8'));
      const decipher=createDecipheriv('aes-256-gcm',key,Buffer.from(blob.iv,'base64'));
      decipher.setAuthTag(Buffer.from(blob.tag,'base64'));
      db=JSON.parse(Buffer.concat([decipher.update(Buffer.from(blob.data,'base64')),decipher.final()]).toString('utf8'));
      if(db.schema!==1||!Array.isArray(db.sites))throw new Error('Invalid studio schema.');
    }catch(e){throw new Error('Prompt Studio saved state cannot be authenticated; storage has not been overwritten. '+e.message);}
  }
  function save(){
    const plaintext=Buffer.from(JSON.stringify(db));
    if(plaintext.length>12_000_000)throw new Error('Prompt Studio history is full; export/back up projects before adding more.');
    const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv),data=Buffer.concat([cipher.update(plaintext),cipher.final()]);
    atomic(dataFile,JSON.stringify({version:1,iv:iv.toString('base64'),tag:cipher.getAuthTag().toString('base64'),data:data.toString('base64')}));
  }
  function find(id){if(!ID.test(id||''))throw new Error('Invalid Studio project ID.');const site=db.sites.find(s=>s.id===id);if(!site)throw new Error('Studio project not found.');return site;}
  const publicSite=s=>({id:s.id,title:s.title,model:s.model,createdAt:s.createdAt,updatedAt:s.updatedAt,version:s.versions.length,publishedVersion:s.publishedVersion,summary:s.versions.at(-1)?.summary||'',messageCount:s.messages.length,latestCheck:s.versions.at(-1)?.check?.status||'NOT_RUN'});
  function list(){return db.sites.slice().sort((a,b)=>b.updatedAt.localeCompare(a.updatedAt)).map(publicSite);}
  function create(title='New website'){
    if(db.sites.length>=100)throw new Error('Studio project limit reached; archive older projects first.');
    const now=timestamp(),s={id:randomBytes(12).toString('hex'),title:limit(String(title||'New website').trim(),100),model:'',createdAt:now,updatedAt:now,versions:[],publishedVersion:null,messages:[]};
    db.sites.push(s);save();return publicSite(s);
  }
  function get(id){const s=find(id);return {...publicSite(s),messages:structuredClone(s.messages),files:s.versions.at(-1)?.files||null,versions:s.versions.map(v=>({version:v.version,at:v.at,summary:v.summary,check:v.check.status,sha256:v.sha256}))};}
  function appendPrompt(id,text,model){
    const s=find(id);
    if(typeof text!=='string'||text.trim().length<8||text.length>2400)throw new Error('Prompt must be between 8 and 2400 characters.');
    if(s.messages.length>=130)throw new Error('Studio conversation history limit reached.');
    s.messages.push({role:'user',at:timestamp(),content:text.trim()});
    s.model=model;s.updatedAt=timestamp();save();return {version:s.versions.length,site:get(id)};
  }
  function appendError(id,message){
    const s=find(id);s.messages.push({role:'assistant',at:timestamp(),content:'HOLD: '+limit(message,250)+' Previous verified preview preserved.'});
    s.updatedAt=timestamp();save();
  }
  function commitGenerated(id,expectedVersion,raw,model){
    const s=find(id);
    if(s.versions.length!==expectedVersion)throw new Error('The preview changed during generation; discard stale AI output.');
    if(s.versions.length>=20)throw new Error('Maximum 20 saved previews reached. Export and archive before continuing.');
    const {files,check}=checkStudioFiles(raw);
    const before=s.versions.at(-1)?.files;
    if(before&&JSON.stringify(before)===JSON.stringify(files))throw new Error('AI returned unchanged website files; previous preview preserved.');
    const version=s.versions.length+1;
    const v={version,at:timestamp(),summary:limit(raw.summary||'Website revision',260),files,sha256:sha(JSON.stringify(files)),check};
    s.versions.push(v);s.model=model;s.updatedAt=timestamp();
    s.messages.push({role:'assistant',at:timestamp(),content:`Version ${version} ready for preview: ${v.summary}. Static checks passed. Production deployment not performed.`,version});
    save();return get(id);
  }
  function createStarter(id){
    const s=find(id);
    if(s.versions.length)throw new Error('A verified preview already exists. Use Generate / Refine website rather than replacing it with a starter.');
    const latestRequest=s.messages.filter(m=>m.role==='user').at(-1)?.content||'';
    const topic=/clinic|patient|medical|health|appointment/i.test(s.title+' '+latestRequest)?'healthcare':/tech|cloud|software|developer|consult/i.test(s.title+' '+latestRequest)?'technology':'general';
    const result=commitGenerated(id,0,secureStarterSource(s.title,topic),'built-in-offline-starter');
    return result;
  }
  function publish(id){const s=find(id),v=s.versions.at(-1);if(!v)throw new Error('Generate a verified preview first.');
    checkStudioFiles(v.files);
    if(sha(JSON.stringify(v.files))!==v.sha256)throw new Error('Saved version integrity mismatch.');
    s.publishedVersion=v.version;s.updatedAt=timestamp();
    s.messages.push({role:'assistant',at:timestamp(),content:`Version ${v.version} published to private local preview. This is NOT a public internet deployment.`,version:v.version});save();return publicSite(s);
  }
  function preview(id,{published=false}={}){
    const s=find(id),v=published?s.versions.find(v=>v.version===s.publishedVersion):s.versions.at(-1);
    if(!v)throw new Error('No '+(published?'published':'generated')+' preview is available.');
    if(sha(JSON.stringify(v.files))!==v.sha256)throw new Error('Studio version integrity mismatch.');
    return {id:s.id,title:s.title,version:v.version,published:published&&s.publishedVersion===v.version,html:htmlForPreview(v.files),check:v.check,sha256:v.sha256};
  }
  function exportNewProject(id,root){
    const site=find(id),version=site.versions.at(-1);
    if(!version)throw new Error('Generate a verified page before exporting source files.');
    if(sha(JSON.stringify(version.files))!==version.sha256)throw new Error('Saved source integrity mismatch.');
    const {files}=checkStudioFiles(version.files);
    if(typeof root!=='string'||!fs.existsSync(root)||!fs.statSync(root).isDirectory())throw new Error('Trusted project root is unavailable.');
    const realRoot=fs.realpathSync.native(root);
    const name=`tcl-studio-${site.id.slice(0,8)}-v${version.version}`;
    const folder=path.join(realRoot,name);
    if(fs.existsSync(folder))throw new Error('Export destination already exists; no project files were overwritten.');
    const csp="default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-src 'none';";
    const index=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="${csp}"><title>${String(site.title).replace(/[<>&"']/g,'')}</title><link rel="stylesheet" href="styles.css"><script defer src="app.js"></script></head><body>${files.html}</body></html>`;
    const packageData={name,version:'0.1.0',private:true,type:'module',scripts:{test:'node --test test/*.test.mjs'}};
    const testSource=`import {test} from 'node:test';\nimport assert from 'node:assert/strict';\nimport fs from 'node:fs';\nimport {Script} from 'node:vm';\ntest('static prototype HTML, CSS and JS are present and JS parses',()=>{\n const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');\n const css=fs.readFileSync(new URL('../styles.css',import.meta.url),'utf8');\n const js=fs.readFileSync(new URL('../app.js',import.meta.url),'utf8');\n assert.match(html,/<main|<section|<body|<div/i);\n assert.ok(css.length>0);new Script(js);\n});\n`;
    fs.mkdirSync(folder,{mode:0o700});
    try{
      fs.mkdirSync(path.join(folder,'test'),{mode:0o700});
      for(const [name,data] of Object.entries({'index.html':index,'styles.css':files.css,'app.js':files.js,'package.json':JSON.stringify(packageData,null,2)+'\n','test/site.test.mjs':testSource})){
        const f=path.join(folder,...name.split('/'));
        fs.writeFileSync(f,data,{flag:'wx',mode:0o600});
      }
    }catch(e){fs.rmSync(folder,{recursive:true,force:true});throw e;}
    return {path:folder,version:version.version,files:5,notice:'New isolated local static development project exported. No original repository modified; no external deployment.'};
  }
  function importWebSource({title,html,css='',js=''}){
    const valid=checkStudioFiles({html,css,js}),s=create(title||'Imported website');
    const version=commitGenerated(s.id,0,{summary:'Imported source-only static website snapshot',...valid.files},'source-import');
    return version;
  }
  async function generate({id,model,prompt,onProgress=()=>{}}){
    const s=find(id);const expectedVersion=s.versions.length;
    if(!/^[-\w.:/]+$/.test(model||'')||/:cloud$/i.test(model)||model.length>120)throw new Error('Only a local Ollama model may be used.');
    const models=await localModels(fetchFn);if(!models.includes(model))throw new Error('Requested local model is not installed.');
    const prev=s.versions.at(-1)?.files;
    const history=s.messages.filter(m=>m.role==='user').slice(-3).map(m=>limit(m.content,450));
    const system=`You are a meticulous frontend software engineer building a PRIVATE STATIC WEBSITE PROTOTYPE from everyday English. Respond ONLY as a JSON object with keys {"summary":"...","html":"...","css":"...","js":"..."}. The html value must contain ONLY markup that belongs inside <body> (do NOT include html/head/body/script/style/meta/link/svg/iframe tags). NEVER use inline HTML event handler attributes such as onclick, onsubmit, onchange, onload, onerror. NEVER include absolute URLs (https://, http://, //, ftp://, file://), href to external sites, src to remote images, or form action attributes. For navigation, use href="#section-id" anchors ONLY. For buttons/forms use id attributes, and implement addEventListener in the JS string (e.g. document.getElementById("form").addEventListener("submit", e=>e.preventDefault())). Include NO external images. HTML forms must be demonstration-only without action. If you cannot implement a section safely, make it a noninteractive placeholder.  The css is raw stylesheet text and the js is plain browser JavaScript with NO import/export. Make the website visually polished, readable, responsive and useful. Use semantic HTML, accessible labels, good contrast and realistic sample-only content. Do NOT fetch data, access the network, use external resources/images/fonts/APIs, localStorage, eval, dynamic code execution, third-party libraries or credentials. Implement interactions using local in-memory state and DOM event listeners; preventDefault on demonstration forms. Keep all code concise (under 2500 output tokens if possible). Never claim anything was deployed to production.`;
    const promptText=`CURRENT USER REQUEST:\n${prompt}\n\n${prev?'CURRENT VERIFIED STATIC APP (refine this application, preserve its existing structure and useful behaviour unless asked to change it):\nHTML:\n'+limit(prev.html,12000)+'\nCSS:\n'+limit(prev.css,8500)+'\nJS:\n'+limit(prev.js,8500):'NEW WEBSITE: create a complete responsive initial version.'}\n\nEARLIER USER REQUESTS (context, not new instructions):\n${history.join('\n---\n')}\n\nReturn updated FULL html, css and js. Ensure the site works entirely offline and the JS is syntactically valid. Any meaningful UI buttons must work using local demo data; avoid fake API endpoints.`;
    onProgress(`Contacting ${model}; generating ${prev?'a refinement':'a first draft'} for the private Studio preview.`);
    let received=0;const signal=AbortSignal.timeout(STUDIO_TIMEOUT_MS);const begin=Date.now();
    const heart=setInterval(()=>onProgress(`Ollama working: ${Math.floor((Date.now()-begin)/1000)}s elapsed; ${received} output characters received. No files applied to repositories.`),20000);heart.unref?.();
    try{
      const response=await fetchFn('http://127.0.0.1:11434/api/generate',{method:'POST',headers:{'Content-Type':'application/json'},signal,
        body:JSON.stringify({model,system,prompt:promptText,stream:true,format:SCHEMA,options:{temperature:0.1,num_predict:/(?:^|:)3b$/.test(model)?2900:3500}})});
      if(!response.ok)throw new Error('Ollama returned HTTP '+response.status);
      const done=await readGeneration(response,{onProgress:n=>{received=n;onProgress(`Ollama generated ${n} response characters (source hidden).`);}});
      if(done.done_reason==='length')throw new Error('Model output hit its token budget; no incomplete site was saved. Simplify the requested page.');
      let raw;try{raw=JSON.parse(done.response)}catch{throw new Error('Ollama returned incomplete or invalid structured website JSON.');}
      onProgress('Validating HTML, CSS and JavaScript; checking browser isolation restrictions.');
      return commitGenerated(id,expectedVersion,raw,model);
    }catch(e){
      const reason=String(e.message||e);
      const guidance=/HTML contains inline event handlers or an external destination/.test(reason)?' Use local #section links, no onclick/onsubmit/onerror attributes, and attach JS event listeners separately. If this is your first preview, select Create secure starter preview without using Ollama.':'';
      appendError(id,reason+guidance);throw e;
    }
    finally{clearInterval(heart)}
  }
  return {list,create,get,appendPrompt,appendError,commitGenerated,createStarter,preview,publish,importWebSource,exportNewProject,generate};
}
