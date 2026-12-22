/** Phases 37–39: consent-gated, deterministic multi-file website starter derived
 * from an existing encrypted Co-Designer conversation. No user source is run,
 * original project is not written, and no online build/publishing takes place.
 */
import {createHash} from 'node:crypto';
import {zipWebsite} from './phase26-web-platform.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
const slug = value => String(value).toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,38)||'tcl-website';
const plain = (value,max) => String(value??'').replace(/[\u0000-\u001f\u007f]/g,' ').replace(/\s+/g,' ').trim().slice(0,max);
const escapeHtml = value => String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
const unsafe = /-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE |CERTIFICATE|PGP PRIVATE)|\b(?:sk_(?:live|test)|gh[pousr]_|github_pat_|AKIA[0-9A-Z]{16}|xox[baprs]-)|(?:password|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*['"]?[^\s'";,]{8,}/i;
const validPath = name => typeof name==='string' && /^(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/.test(name) && !name.includes('..') && (name==='.gitignore'||!name.startsWith('.'));

function copyFromContext(thread,website){
 if(!thread||typeof thread.title!=='string'||!Array.isArray(thread.turns))throw Error('Select an existing encrypted Co-Designer conversation.');
 if(thread.turns.length===0&&!website)throw Error('Provide at least one conversational design instruction or link a saved website before creating the starter.');
 const site=website?.revision?.brief||null;
 const last=thread.turns.filter(t=>t&&typeof t.user==='string').slice(-4);
 const original=last.map(t=>plain(t.user,500)).filter(Boolean);
 if(original.some(x=>unsafe.test(x)))throw Error('Potential secret detected in conversation history. Remove secrets from the source and retry.');
 const description=plain(site?.brief||original.join(' · ')||thread.title,850);
 const name=plain(site?.name||thread.title,65);
 if(!name||description.length<12)throw Error('Design context is too short to prepare a starter.');
 if(unsafe.test(name)||unsafe.test(description))throw Error('Potential secret detected in design brief. Remove secrets and retry.');
 let services=Array.isArray(site?.focusAreas)?site.focusAreas.filter(x=>typeof x==='string').slice(0,5).map(x=>plain(x,80)):[];
 if(services.length===0){
  const text=(name+' '+original.join(' ')).toLowerCase();
  services=[['Software engineering','software'],['AI and automation','ai'],['Cybersecurity','security'],['Cloud infrastructure','cloud'],['Design and experience','design'],['Consulting','consult']].filter(([,term])=>text.includes(term)).map(([label])=>label).slice(0,5);
 }
 if(!services.length)services=['Services','Approach','Contact'];
 if(services.some(x=>unsafe.test(x)))throw Error('A service label looks like a secret.');
 const style=['midnight','ocean','emerald','sunset'].includes(site?.theme)?site.theme:'midnight';
 return {name,description,services,style,history:original,source:site?'SAVED_WEBSITE_AND_CONVERSATION':'CONVERSATION_ONLY'};
}
const colors={midnight:{bg:'#091426',surface:'#102440',ink:'#ecf4ff',muted:'#a5b8cc',accent:'#88d5ff',glow:'#756ad5'},ocean:{bg:'#081e30',surface:'#102e43',ink:'#f0fbff',muted:'#b6cad8',accent:'#61dcdd',glow:'#3669c7'},emerald:{bg:'#09241d',surface:'#123a2d',ink:'#effff6',muted:'#b3d3c5',accent:'#a0efbd',glow:'#2a9f7d'},sunset:{bg:'#291727',surface:'#44253b',ink:'#fff4f6',muted:'#e2bfc9',accent:'#ffd49e',glow:'#c55b7c'}};
function baseCSS(color){const c=colors[color];return `:root{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif;background:${c.bg};color:${c.ink};font-synthesis:none}*{box-sizing:border-box}body{margin:0;min-width:320px}a{color:inherit;text-decoration:none}button{font:inherit;cursor:pointer}button:focus-visible,a:focus-visible{outline:3px solid ${c.accent};outline-offset:3px}.page{max-width:1180px;margin:auto;padding:0 26px}.top{display:flex;align-items:center;justify-content:space-between;gap:24px;padding:25px 0}.brand{font-size:20px;font-weight:850;letter-spacing:-.7px}.brand i{color:${c.accent};font-style:normal}.links{display:flex;gap:27px;color:${c.muted};font-size:14px}.hero{min-height:510px;display:grid;align-content:center;position:relative;padding:62px 0 90px}.hero:before{content:'';position:absolute;inset:14% 0 auto auto;width:60%;height:68%;background:radial-gradient(circle,${c.glow}50,transparent 65%);pointer-events:none;filter:blur(35px)}.eyebrow{position:relative;text-transform:uppercase;letter-spacing:2px;font-size:12px;color:${c.accent};font-weight:700}h1{position:relative;max-width:900px;letter-spacing:-3.5px;font-size:clamp(43px,7vw,84px);line-height:1.06;margin:18px 0 20px}h2{letter-spacing:-1.5px;font-size:clamp(30px,4vw,46px)}p{line-height:1.7}.lead{max-width:700px;color:${c.muted};font-size:18px;position:relative}.button{display:inline-block;border:1px solid ${c.accent};background:${c.accent};color:${c.bg};padding:14px 23px;border-radius:10px;font-weight:750;margin-top:26px}.button:hover{filter:brightness(1.13)}.section{padding:72px 0;border-top:1px solid #ffffff24}.cards{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:17px;margin-top:34px}.card{background:${c.surface};padding:30px;border-radius:17px;border:1px solid #ffffff1c;min-height:180px}.card small{color:${c.accent}}.card h3{font-size:22px;margin:18px 0 8px}.muted{color:${c.muted}}.contact{background:${c.surface};border-radius:22px;padding:34px;margin:25px 0 80px}.contact p{color:${c.muted}}footer{padding:32px 0 60px;border-top:1px solid #ffffff24;color:${c.muted};font-size:13px}@media(max-width:720px){.top{align-items:flex-start;flex-direction:column}.links{gap:16px;flex-wrap:wrap}.hero{min-height:430px}.cards{grid-template-columns:1fr}h1{letter-spacing:-2px}.section{padding:48px 0}.page{padding:0 20px}}@media(prefers-reduced-motion:reduce){*{animation:none!important;scroll-behavior:auto!important}}`}
export function getPreviewCSS(theme){ return baseCSS(['midnight','ocean','emerald','sunset'].includes(theme)?theme:'midnight'); }
function staticPreview(data){const cards=data.services.map((s,i)=>`<article class="card"><small>0${i+1} / FOCUS</small><h3>${escapeHtml(s)}</h3><p class="muted">Discuss requirements and confirm the final deliverables during your project review.</p></article>`).join('');const css=baseCSS(data.style);return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><meta name="referrer" content="no-referrer"><title>${escapeHtml(data.name)} — local concept preview</title><style>${css}</style></head><body><div class="page"><header class="top"><a class="brand" href="#home">${escapeHtml(data.name)} <i>✦</i></a><nav class="links" aria-label="Main navigation"><a href="#services">Services</a><a href="#about">Approach</a><a href="#contact">Contact</a></nav></header><main id="home"><section class="hero"><span class="eyebrow">DIGITAL EXPERIENCES · LOCAL CONCEPT</span><h1>${escapeHtml(data.name)}</h1><p class="lead">${escapeHtml(data.description)}</p><div><a class="button" href="#services">Explore the concept ↗</a></div></section><section class="section" id="services"><span class="eyebrow">WHAT WE CAN BUILD</span><h2>Services shaped around your brief.</h2><div class="cards">${cards}</div></section><section class="section" id="about"><span class="eyebrow">OUR APPROACH</span><h2>Designed for clarity and performance.</h2><p class="lead">A responsive presentation prototype with accessible navigation and clearly marked placeholders. Confirm wording and business claims before publication.</p></section><section class="contact" id="contact"><span class="eyebrow">NEXT STEPS</span><h2>Turn the concept into a working service.</h2><p>This is a local visual preview. Contact forms, authentication, payments and deployments require separate verified implementation.</p></section></main><footer>Local concept preview · ${escapeHtml(data.name)} · Not published or tested as a live React build</footer></div></body></html>`}
function reactSource(){return `import { useState } from 'react';
import { content } from './content';
import './App.css';
function App() {
 const [menuOpen, setMenuOpen] = useState(false);
 return <div className="page" id="home">
  <header className="top"><a className="brand" href="#home">{content.name} <i>✦</i></a><button className="menu" type="button" aria-expanded={menuOpen} aria-controls="site-navigation" onClick={() => setMenuOpen(v => !v)}>Menu</button>
   <nav className={'links ' + (menuOpen ? 'is-open' : '')} id="site-navigation" aria-label="Main navigation"><a href="#services" onClick={()=>setMenuOpen(false)}>Services</a><a href="#about" onClick={()=>setMenuOpen(false)}>Approach</a><a href="#contact" onClick={()=>setMenuOpen(false)}>Contact</a></nav>
  </header><main><section className="hero" aria-labelledby="hero-title"><span className="eyebrow">DIGITAL EXPERIENCES · CONCEPT</span><h1 id="hero-title">{content.name}</h1><p className="lead">{content.description}</p><a className="button" href="#services">Explore our work ↗</a></section>
   <section className="section" id="services"><span className="eyebrow">WHAT WE DO</span><h2>Designed around your requirements.</h2><div className="cards">{content.services.map((service,i)=><article className="card" key={service}><small>{String(i+1).padStart(2,'0')} / FOCUS</small><h3>{service}</h3><p className="muted">Confirm the scope and final deliverables during project review.</p></article>)}</div></section>
   <section className="section" id="about"><span className="eyebrow">OUR APPROACH</span><h2>Clear, accessible, responsive.</h2><p className="lead">This is a starter website created from reviewed conversational requirements, not a deployed service.</p></section>
   <section className="contact" id="contact"><span className="eyebrow">GET STARTED</span><h2>Ready for the next stage?</h2><p>Contact details and form delivery require owner-provided information and a separately tested backend.</p><a className="button" href="#home">Back to top ↑</a></section></main>
  <footer>Concept starter · {content.name} · Review before publishing</footer>
 </div>;
}
export default App;
`}
function readme(data){return `# ${data.name} — TCL conversational React + TypeScript starter\n\nThis is a **source scaffold** assembled from a local design conversation and/or saved website. It was not created by unrestricted AI code generation. It does **not** contain a deployed backend, payment processing, working contact form, patient data handling or validated production security.\n\n## Review the original design request\n\n${data.history.map((x,i)=>`${i+1}. ${x.replaceAll('\n',' ')}`).join('\n')||'Saved Website Studio design context'}\n\n## Immediate preview\n\nOpen **preview.html**. This is a static, scriptless rendering of the concept. It is **not** a compiled React build.\n\n## Windows 11 React development\n\n1. Install a supported current Node.js LTS release.\n2. Open a terminal in this extracted folder. Review package.json and its dependencies before installing.\n3. Run node verify.mjs (or Verify-TCL-Starter.cmd) to check the downloaded project files. Then run npm install to create a local package-lock.json. This step downloads dependencies unless an approved offline cache is available. No dependency install was carried out in TCL.\n4. Run npm run typecheck, then npm run build; resolve failures before proceeding.\n5. Run npm run dev and review the responsive site locally.\n6. Run manual keyboard, accessibility and security assessments; add a real backend and form delivery only after specifying requirements.\n7. Review the resulting files and approve a staging deployment separately. A build PASS is not a penetration-test PASS.\n\n## Project boundaries\n\n- No source has been applied to your original website or repository.\n- No GitHub, Railway or Cloudflare deployment is performed by this ZIP.\n- The static preview deliberately does not load remote scripts, fonts or images.\n- The package has no lockfile until dependencies have been resolved and approved. For repeatable CI deployments, use audited lockfiles and npm ci.\n- Check the companion SECURITY.md and TCL-MANIFEST.json before development handoff.\n`}
const security= `# Engineering and security review checklist\n\nGenerated in a local, non-deploying workflow. Review against NIST CSF 2.0, NIST SSDF SP 800-218 (final 1.1), OWASP ASVS 5.0 and OWASP Top 10:2025 as applicable. These references are guidance, not a compliance claim.\n\n- [ ] Confirm business claims, branding and all third-party media rights.\n- [ ] Run npm audit and review transitive dependencies and installation scripts.\n- [ ] Produce and approve a lockfile; use least-privilege CI credentials and immutable build inputs.\n- [ ] Add CSP, HSTS, Permissions-Policy and Referrer-Policy on the real hosting service.\n- [ ] Design authentication, authorised sessions, CSRF protection, input validation and audit events for any backend.\n- [ ] Do not process medical data or payments with this presentation-only prototype.\n- [ ] Perform authorised dynamic testing and a separate production deployment review.\n- [ ] Monitor known exploited vulnerabilities for components actually installed.\n`;
const verificationScript = `// Portable integrity-only verification; no internet access or project code executed.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
const base=path.dirname(fileURLToPath(import.meta.url));
const hash=x=>createHash('sha256').update(x).digest('hex');
try{
 const manifest=JSON.parse(fs.readFileSync(path.join(base,'TCL-MANIFEST.json'),'utf8'));
 if(manifest.format!=='TCL_LOCAL_REACT_STARTER'||!manifest.files||Object.keys(manifest.files).length<10)throw Error('Invalid manifest');
 for(const [name,expected] of Object.entries(manifest.files)){
  if(typeof name!=='string'||name.includes('..')||name.startsWith('/')||name.includes(String.fromCharCode(92))||name.split('/').some(part=>!part||!/^[A-Za-z0-9_.-]+$/.test(part))||!(/^[a-f0-9]{64}$/).test(expected))throw Error('Unsafe manifest record');
  const filename=path.join(base,name);let part=base;
  for(const segment of name.split('/')){part=path.join(part,segment);if(fs.lstatSync(part).isSymbolicLink())throw Error('Symlink not permitted: '+name)}
  if(!fs.statSync(filename).isFile()||hash(fs.readFileSync(filename))!==expected)throw Error('Integrity HOLD: '+name);
 }
 console.log('PASS: '+Object.keys(manifest.files).length+' project files match SHA-256. Static checks only; React build NOT run.');
}catch(e){console.error('HOLD: '+e.message);process.exitCode=1;}
`;
export function auditConversationStarter(files){
 const problems=[];
 if(!files||typeof files!=='object'||Array.isArray(files))throw Error('Invalid starter file set.');
 const entries=Object.entries(files);
 if(entries.length<10||entries.length>25)problems.push('Unexpected file count.');
 for(const [p,s] of entries){if(!validPath(p)||p.length>115)problems.push('Unsafe path.');if(typeof s!=='string'||Buffer.byteLength(s)>120_000)problems.push('Invalid content: '+p);}
 for(const required of ['package.json','index.html','preview.html','src/main.tsx','src/App.tsx','src/App.css','src/content.ts','tsconfig.json','README.md','SECURITY.md'])if(typeof files[required]!=='string')problems.push('Missing '+required);
 if(/<script\b|<iframe\b|onerror\s*=|javascript\s*:/i.test(files['preview.html']||''))problems.push('Preview must remain scriptless.');
 if(/https?:\/\//i.test(files['preview.html']||''))problems.push('Preview cannot load remote resources.');
 if(/dangerouslySetInnerHTML|\beval\s*\(|\bnew Function\s*\(/.test(files['src/App.tsx']||''))problems.push('Unsafe React expression.');
 if(!/"build"\s*:\s*"tsc\s+--noEmit\s*&&\s*vite\s+build"/.test(files['package.json']||''))problems.push('Build does not include static type-checking.');
 return {status:problems.length?'HOLD':'PASS',checks:['path validation','bounded package','preview scriptless','React source safe patterns','TypeScript build gate'],problems};
}
export function buildConversationStarter({thread,website=null}={}){
 const data=copyFromContext(thread,website),packageName=slug(data.name),css=baseCSS(data.style);
 const pkg={name:packageName,version:'0.1.0',private:true,type:'module',engines:{node:'>=22.12.0'},scripts:{dev:'vite --host 127.0.0.1',typecheck:'tsc --noEmit',build:'tsc --noEmit && vite build',preview:'vite preview --host 127.0.0.1'},dependencies:{react:'19.3.1','react-dom':'19.3.1'},devDependencies:{'@types/react':'19.3.0','@types/react-dom':'19.3.0','@vitejs/plugin-react':'6.3.0',typescript:'~5.9.3',vite:'8.3.8'}};
 const files={
  'package.json':JSON.stringify(pkg,null,2)+'\n',
  'index.html':`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><title>${escapeHtml(data.name)}</title></head><body><div id="root"></div><script type="module" src="/src/main.tsx"></script></body></html>`,
  'tsconfig.json':JSON.stringify({compilerOptions:{target:'ES2022',useDefineForClassFields:true,lib:['ES2022','DOM','DOM.Iterable'],module:'ESNext',skipLibCheck:true,moduleResolution:'Bundler',allowImportingTsExtensions:true,resolveJsonModule:true,isolatedModules:true,noEmit:true,jsx:'react-jsx',strict:true,noFallthroughCasesInSwitch:true},include:['src']},null,2)+'\n',
  'vite.config.ts':"import { defineConfig } from 'vite';\nimport react from '@vitejs/plugin-react';\nexport default defineConfig({ base: './', plugins: [react()], server: { host: '127.0.0.1' } });\n",
  'src/main.tsx':"import { StrictMode } from 'react';\nimport { createRoot } from 'react-dom/client';\nimport App from './App';\nconst el = document.getElementById('root');\nif (!el) throw new Error('Missing root element');\ncreateRoot(el).render(<StrictMode><App /></StrictMode>);\n",
  'src/App.tsx':reactSource(),
  'src/App.css':css+'\n.menu{display:none;background:transparent;color:inherit;border:1px solid #ffffff55;padding:8px 12px;border-radius:8px}@media(max-width:720px){.menu{display:inline-block}.top{position:relative}.links{display:none}.links.is-open{display:flex;flex-direction:column}}\n',
  'src/content.ts':'// Conversation-derived data only. Review wording and claims before publishing.\nexport const content = '+JSON.stringify({name:data.name,description:data.description,services:data.services},null,2)+' as const;\n',
  'preview.html':staticPreview(data),
  'README.md':readme(data),
  'SECURITY.md':security,
  '.gitignore':'node_modules/\ndist/\n.env\n.env.*\n!.env.example\n',
  'verify.mjs':verificationScript,
  'Verify-TCL-Starter.cmd':'@echo off\r\nnode "%~dp0verify.mjs"\r\nif errorlevel 1 (echo Verification HOLD & exit /b 1)\r\necho Verification PASS\r\n',
 };
 const audit=auditConversationStarter(files);
 if(audit.status!=='PASS')throw Error('Starter quality HOLD: '+audit.problems.join('; '));
 const hashes=Object.fromEntries(Object.entries(files).sort(([a],[b])=>a.localeCompare(b)).map(([k,v])=>[k,sha(Buffer.from(v))]));
 const manifest={release:'0.45.0',format:'TCL_LOCAL_REACT_STARTER',projectName:data.name,source:data.source,sourceThread:thread.id,createdAt:new Date().toISOString(),files:hashes,verification:'STATIC_SOURCE_AND_PREVIEW_ONLY_NOT_REACT_BUILD',qa:audit.status};
 files['TCL-MANIFEST.json']=JSON.stringify(manifest,null,2)+'\n';
 const zip=zipWebsite(files), digest=sha(zip);
 const starter={theme:data.style,filename:`TCL-${packageName}-react-ts-starter.zip`,sha256:digest,zipBase64:zip.toString('base64'),manifest,qa:audit,preview:files['preview.html'],sizeBytes:zip.length,
   notice:'Static scaffold checks PASS. Actual npm install, TypeScript compilation, React browser tests and production security/deployment were NOT run. Original site and source unchanged.'};
 Object.defineProperty(starter,'sourceFiles',{value:Object.freeze({...files}),enumerable:false});
 return starter;
}
