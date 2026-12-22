/** TCL v0.150.0 — Phase 145 (Spec) and Phase 146 (Design system).
 * Deterministic, offline conversion of a plain-English brief into an editable,
 * digest-bound product specification and an accessible design system.
 * No model call is required; the owner reviews and edits before any code exists.
 */
import {createHash,randomBytes} from 'node:crypto';

const sha=t=>createHash('sha256').update(t).digest('hex');
const hold=(message,statusCode=400)=>Object.assign(new Error(message),{statusCode});
const clean=(v,max)=>String(v??'').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,' ').replace(/\s+/g,' ').trim().slice(0,max);
const esc=t=>String(t).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
const titleCase=s=>s.replace(/(^|[\s-])([a-z])/g,(m,a,b)=>a+b.toUpperCase());
export const PROFILES=Object.freeze({
 'static-web':{label:'Website · static HTML/CSS/JS',runtime:'Platform static server (Node 22, zero dependencies)'},
 'node-web-app':{label:'Web application · Node.js API + frontend',runtime:'Node 22 standard library only (no npm dependencies)'},
 'react-node-postgres':{label:'Full-stack · React + Node.js API + PostgreSQL',runtime:'Node 22 + vetted npm packages + PostgreSQL 17',data:true},
 'python-fastapi':{label:'API · Python FastAPI + SQLite',runtime:'Python 3.13 + vetted PyPI wheels',data:true}
});
const hasData=p=>p==='node-web-app'||!!PROFILES[p]?.data;

const PAGE_RULES=[
 [/\babout\b|\bteam\b|\bstory\b/,'About','/about.html','Who we are and why it matters'],
 [/\bservices?\b|\bwhat we do\b/,'Services','/services.html','What is offered'],
 [/\bpric(e|ing)\b|\bplans?\b|\bsubscription/,'Pricing','/pricing.html','Plans and prices'],
 [/\bcontact\b|\benquir|\bget in touch\b/,'Contact','/contact.html','How to reach the business'],
 [/\bblog\b|\bnews\b|\barticles?\b/,'Blog','/blog.html','Articles and updates'],
 [/\bportfolio\b|\bgallery\b|\bour work\b|\bcase stud/,'Portfolio','/portfolio.html','Showcase of work'],
 [/\bproducts?\b|\bshop\b|\bstore\b|\bcatalog/,'Products','/products.html','Browse products'],
 [/\bfaq\b|\bquestions\b/,'FAQ','/faq.html','Frequently asked questions'],
 [/\bmenu\b|\brestaurant\b|\bcaf[eé]\b/,'Menu','/menu.html','Food and drinks'],
 [/\bevents?\b|\bschedule\b/,'Events','/events.html','Upcoming events']
];
const BACKEND=/\b(log ?in|sign ?up|accounts?|users?|database|save|store data|persist|crud|records?|track(ing)?|manage|booking|book an?|appointments?|reservations?|orders?|inventory|stock|admin|dashboard|crm|api|todo|to-do|tasks?|tickets?|invoices?|submissions?|forms? that|leads?)\b/;
const ENTITY_FIELDS={
 customer:['name:text','email:email','phone:text','notes:longtext'],client:['name:text','email:email','company:text','notes:longtext'],
 contact:['name:text','email:email','message:longtext'],lead:['name:text','email:email','source:text','status:choice'],
 order:['customer:text','item:text','quantity:number','status:choice'],product:['name:text','price:money','stock:number','description:longtext'],
 booking:['name:text','email:email','date:date','time:time','notes:longtext'],appointment:['name:text','date:date','time:time','reason:text'],
 reservation:['name:text','date:date','guests:number','notes:longtext'],task:['title:text','status:choice','due:date','owner:text'],
 ticket:['subject:text','priority:choice','status:choice','description:longtext'],invoice:['client:text','amount:money','due:date','status:choice'],
 post:['title:text','body:longtext','published:date'],event:['title:text','date:date','location:text','capacity:number'],
 employee:['name:text','role:text','email:email','start:date'],patient:['name:text','dob:date','phone:text','notes:longtext'],
 student:['name:text','email:email','course:text','status:choice'],item:['name:text','quantity:number','location:text'],
 project:['name:text','status:choice','due:date','owner:text'],quote:['customer:text','amount:money','valid_until:date','status:choice'],doctor:['name:text','specialty:text','email:email','phone:text'],expense:['description:text','amount:money','date:date','category:choice']
};
const ENTITY_ALIASES={customers:'customer',clients:'client',contacts:'contact',leads:'lead',orders:'order',products:'product',bookings:'booking',
 appointments:'appointment',reservations:'reservation',tasks:'task',todos:'task',todo:'task','to-dos':'task',tickets:'ticket',invoices:'invoice',
 posts:'post',articles:'post',events:'event',employees:'employee',patients:'patient',students:'student',items:'item',
 inventory:'item',stock:'item',projects:'project',expenses:'expense',quotes:'quote',quotations:'quote',quotation:'quote',doctors:'doctor',invoicing:'invoice',billing:'invoice',scheduling:'appointment'};
const MOODS=[
 ['luxury',/\b(luxury|premium|elegant|boutique|high-end)\b/],['playful',/\b(playful|fun|kids|colou?rful|vibrant|bright)\b/],
 ['calm',/\b(health|clinic|medical|wellness|spa|calm|care)\b/],['eco',/\b(eco|green|nature|organic|sustainab|garden|farm)\b/],
 ['bold',/\b(bold|startup|tech|saas|futuristic|ai)\b/],['corporate',/\b(corporate|professional|business|finance|law|consult|enterprise)\b/]
];
const PALETTES={ // hue/sat seeds; lightness is solved for WCAG contrast below
 modern:{primary:[221,83],accent:[262,83],neutral:[220,14]},bold:{primary:[252,90],accent:[188,90],neutral:[230,20]},
 corporate:{primary:[213,72],accent:[170,60],neutral:[215,16]},calm:{primary:[186,62],accent:[152,50],neutral:[200,14]},
 eco:{primary:[146,55],accent:[38,85],neutral:[120,8]},playful:{primary:[330,82],accent:[45,95],neutral:[260,12]},
 luxury:{primary:[38,62],accent:[350,45],neutral:[30,10]}
};

// v0.270: font styles a person can ask for in plain words. System fonts only — no downloads, no trackers.
export const FONT_STYLES=Object.freeze({
 modern:{label:'Modern',heading:"system-ui,-apple-system,'Segoe UI',Roboto,sans-serif",body:"system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif"},
 classic:{label:'Classic (serif)',heading:"'Iowan Old Style','Palatino Linotype',Palatino,Georgia,serif",body:"Georgia,'Iowan Old Style','Times New Roman',serif"},
 friendly:{label:'Friendly (rounded)',heading:"'Nunito','Segoe UI Rounded','Arial Rounded MT Bold','Trebuchet MS',system-ui,sans-serif",body:"'Nunito','Segoe UI',system-ui,-apple-system,sans-serif"},
 technical:{label:'Technical',heading:"'Cascadia Code','Segoe UI Mono',ui-monospace,Consolas,monospace",body:"system-ui,-apple-system,'Segoe UI',Roboto,sans-serif"}
});
export const MOOD_LABELS=Object.freeze({modern:'Modern',bold:'Bold',corporate:'Professional',calm:'Calm',eco:'Natural',playful:'Playful',luxury:'Elegant'});
/** Hue and saturation of a #rrggbb colour (lightness is solved later for contrast). */
export function hueSat(hexColor){const [r,g,b]=[1,3,5].map(i=>parseInt(hexColor.slice(i,i+2),16)/255);const mx=Math.max(r,g,b),mn=Math.min(r,g,b),l=(mx+mn)/2,d=mx-mn;
 if(!d)return [0,0];const s=d/(1-Math.abs(2*l-1));let h=mx===r?((g-b)/d)%6:mx===g?(b-r)/d+2:(r-g)/d+4;h=Math.round(h*60);if(h<0)h+=360;return [h,Math.round(Math.min(1,s)*100)]}
function audienceOf(b){
 const m=b.match(/\b(?:for|used by|aimed at|targeting)\s+(?:an?\s+|the\s+|my\s+|our\s+)?([^.;]{3,120})/i);
 if(!m)return 'General public';
 const phrase=m[1].split(/\s+(?:to|that|who|which|with|where|so|and\s+(?:a|an|the)\s)\s*/i)[0].replace(/^(?:(?:modern|calm|bold|small|simple|new|beautiful|clean|professional|elegant|fun|playful),?\s+)+/i,'').trim();
 return clean(phrase||'General public',90);
}
export function buildSpec({title,brief,profile=null}){
 const t=clean(title,70),b=clean(brief,4000);
 if(t.length<3)throw hold('Give the project a short title (3–70 characters).');
 if(b.length<25)throw hold('Describe what to build in at least 25 characters of plain English.');
 const lower=b.toLowerCase();
 const chosen=profile&&PROFILES[profile]?profile:/\b(react|postgres(?:ql)?|full[- ]?stack)\b/.test(lower)?'react-node-postgres':/\b(python|fastapi|flask|django)\b/.test(lower)?'python-fastapi':(BACKEND.test(lower)?'node-web-app':'static-web');
 const pages=[{name:'Home',path:'/index.html',purpose:'First impression, value proposition and primary call to action'}];
 for(const [re,name,p,purpose] of PAGE_RULES)if(re.test(lower)&&!pages.some(x=>x.name===name))pages.push({name,path:p,purpose});
 if(chosen==='static-web'&&pages.length===1)pages.push({name:'About',path:'/about.html',purpose:'Who we are'},{name:'Contact',path:'/contact.html',purpose:'How to get in touch'});
 const entities=[];
 if(hasData(chosen)){
  const words=lower.match(/[a-z-]+|[,.;:/()]/g)||[];
  const entityOf=w=>ENTITY_ALIASES[w]||(ENTITY_FIELDS[w]?w:null);
  for(let i=0;i<words.length;i++){const k=entityOf(words[i]);
   // "patient bookings": a noun used as a modifier of another entity is not an entity.
   if(k&&entityOf(words[i+1]||''))continue;
   if(k&&!entities.some(e=>e.name===k)&&entities.length<(chosen==='node-web-app'?5:8))entities.push({name:k,fields:ENTITY_FIELDS[k].map(f=>{const [n,type]=f.split(':');return {name:n,type}})});}
  if(!entities.length)entities.push({name:'item',fields:ENTITY_FIELDS.item.map(f=>{const [n,type]=f.split(':');return {name:n,type}})});
  if(!pages.some(p=>p.name==='Dashboard'))pages.splice(1,0,{name:'Dashboard',path:'/index.html#dashboard',purpose:'Create, list, edit and delete '+entities.map(e=>e.name+'s').join(', ')});
 }
 const features=[];
 if(/\bsearch|filter\b/.test(lower))features.push('Search and filter');
 if(/\bdark ?mode\b/.test(lower))features.push('Light and dark mode toggle');
 if(/\bcontact form|enquiry form|form\b/.test(lower))features.push(hasData(chosen)?'Validated form submissions stored on the server':'Contact details with mailto link (static sites cannot store submissions)');
 features.push('Responsive layout for mobile, tablet and desktop');
 if(hasData(chosen))features.push('JSON REST API with input validation',chosen==='react-node-postgres'?'PostgreSQL database with versioned SQL migrations':'Persistent storage in the protected /data volume','Health endpoint for deployment checks');
 const wantsAuth=/\b(log ?in|sign ?in|sign ?up|accounts?|password|authentication|authenticated|secure login|roles?|permissions?|admin(?:istrator)?s?|user management)\b/.test(lower);
 let auth={enabled:false,roles:[]};
 if(wantsAuth&&chosen==='react-node-postgres'){
  const named=['manager','staff','agent','sales','accountant','doctor','nurse','receptionist','teacher','student','editor','support','viewer'].filter(r=>new RegExp('\\b'+r+'s?\\b').test(lower));
  auth={enabled:true,roles:[...new Set(['admin',...(named.length?named:['staff']),'viewer'])].slice(0,8)};
  features.push('Secure sign-in with platform-provided authentication (scrypt passwords, HttpOnly sessions, brute-force lockout) and roles: '+auth.roles.join(', '));
 }else if(wantsAuth)features.push('NOTE: user authentication requested — generated auth must be reviewed by a person before real users or real data (platform-provided sign-in is available with the React + Node + PostgreSQL profile)');
 const moodHit=MOODS.find(([,re])=>re.test(lower));
 const mode=/\bdark\b/.test(lower)?'dark':/\blight\b/.test(lower)?'light':'auto';
 const spec={
  schema:'TCL_SHIP_SPEC_V1',title:t,brief:b,profile:chosen,profileLabel:PROFILES[chosen].label,
  audience:audienceOf(b),
  pages,entities,features,
  design:{mood:moodHit?moodHit[0]:'modern',mode,density:/\bcompact|dense\b/.test(lower)?'compact':'comfortable',radius:/\bsharp|square\b/.test(lower)?'sharp':'rounded'},
  nonFunctional:['Accessible: semantic HTML, keyboard navigation, visible focus, WCAG AA colour contrast',
   'Secure: strict Content-Security-Policy, no inline scripts, no third-party scripts, fonts or trackers',
   'Private: no external network calls at runtime','Fast: no build step, no frameworks, no dependencies'],
  acceptance:[]
 };
 spec.auth=auth;
 spec.acceptance=acceptanceFor(spec);
 return finalizeSpec(spec);
}
function acceptanceFor(spec){
 const a=['Every page listed in the spec loads with HTTP 200 and shared navigation',
  'Security headers present on every response (CSP, nosniff, frame protection, referrer policy)',
  'No inline scripts, inline event handlers or external resources'];
 if(hasData(spec.profile)){a.push('GET /health returns HTTP 200 with {"status":"ok"}');
  for(const e of spec.entities)a.push('API supports create, list, update and delete of '+e.name+' records with server-side validation');
  if(spec.auth?.enabled)a.push('Every API endpoint except sign-in and /health returns 401 without a session; viewers cannot create, edit or delete (403); admins manage users');
  if(spec.profile==='react-node-postgres'||spec.profile==='python-fastapi')a.push('Browser user flows pass at desktop, and pages have no horizontal overflow at mobile (390px) and tablet (820px) widths','No serious accessibility violations in the automated WCAG 2.2 AA checks');
  a.push(spec.profile==='python-fastapi'?'pytest suite passes inside the isolated container':spec.profile==='react-node-postgres'?'Automated API tests pass inside the isolated container against a real PostgreSQL database':'Automated unit tests in tests/*.test.mjs pass inside the isolated container');}
 return a;
}
function normalizeRoleList(list){const r=[...new Set((Array.isArray(list)?list:[]).map(x=>String(x).toLowerCase().replace(/[^a-z0-9_]/g,'').slice(0,24)).filter(Boolean))].slice(0,8);
 if(!r.includes('admin'))r.unshift('admin');if(!r.includes('viewer'))r.push('viewer');return r}
export function finalizeSpec(spec){
 const s=normalizeSpec(spec);
 s.specSha256=sha(JSON.stringify({...s,specSha256:undefined}));
 return s;
}
/** Owner edits are re-validated; unknown keys are dropped. */
export function normalizeSpec(input){
 if(!input||typeof input!=='object')throw hold('Invalid specification.');
 const profile=PROFILES[input.profile]?input.profile:'static-web';
 const pages=(Array.isArray(input.pages)?input.pages:[]).slice(0,12).map(p=>({name:clean(p?.name,40),path:clean(p?.path,60),purpose:clean(p?.purpose,160)}))
  .filter(p=>p.name&&/^\/[a-z0-9_./#-]*$/i.test(p.path)&&!p.path.includes('..'));
 if(!pages.length)throw hold('At least one page is required.');
 const entities=(Array.isArray(input.entities)?input.entities:[]).slice(0,6).map(e=>({name:clean(e?.name,30).toLowerCase().replace(/[^a-z0-9_]/g,''),
  fields:(Array.isArray(e?.fields)?e.fields:[]).slice(0,12).map(f=>({name:clean(f?.name,30).replace(/[^A-Za-z0-9_]/g,''),type:['text','longtext','email','number','money','date','time','choice','boolean'].includes(f?.type)?f.type:'text'})).filter(f=>f.name)})).filter(e=>e.name);
 const list=(v,n,m)=>(Array.isArray(v)?v:[]).slice(0,n).map(x=>clean(x,m)).filter(Boolean);
 const d=input.design||{};
 return {schema:'TCL_SHIP_SPEC_V1',title:clean(input.title,70)||'Untitled',brief:clean(input.brief,4000),profile,profileLabel:PROFILES[profile].label,
  audience:clean(input.audience,90),pages,entities:hasData(profile)?entities:[],features:list(input.features,16,200),
  design:{mood:PALETTES[d.mood]?d.mood:'modern',mode:['light','dark','auto'].includes(d.mode)?d.mode:'auto',density:d.density==='compact'?'compact':'comfortable',radius:['sharp','pill'].includes(d.radius)?d.radius:'rounded',
   // v0.270: optional style choices — stored only when set, so existing specifications keep their fingerprints.
   ...(/^#[0-9a-f]{6}$/i.test(d.brand||'')?{brand:d.brand.toLowerCase()}:{}),...(FONT_STYLES[d.font]?{font:d.font}:{}),...(d.textSize==='large'?{textSize:'large'}:{})},
  nonFunctional:list(input.nonFunctional,10,200),acceptance:list(input.acceptance,20,220),
  auth:profile==='react-node-postgres'&&input.auth?.enabled?{enabled:true,roles:normalizeRoleList(input.auth.roles)}:{enabled:false,roles:[]}};
}

// ------------------------------ Design system -------------------------------
function hsl2rgb(h,s,l){s/=100;l/=100;const k=n=>(n+h/30)%12,a=s*Math.min(l,1-l),f=n=>l-a*Math.max(-1,Math.min(k(n)-3,Math.min(9-k(n),1)));return [f(0),f(8),f(4)].map(x=>Math.round(x*255));}
const hex=rgb=>'#'+rgb.map(x=>x.toString(16).padStart(2,'0')).join('');
function lum(rgb){const c=rgb.map(v=>{v/=255;return v<=0.03928?v/12.92:((v+0.055)/1.055)**2.4});return 0.2126*c[0]+0.7152*c[1]+0.0722*c[2];}
export function contrast(a,b){const parse=h=>[1,3,5].map(i=>parseInt(h.slice(i,i+2),16));const x=lum(parse(a)),y=lum(parse(b));return (Math.max(x,y)+0.05)/(Math.min(x,y)+0.05);}
// Darken (or lighten) a hue until it meets the required contrast against bg.
function solve(h,s,bg,target,dark){for(let l=dark?72:48;dark?l<=96:l>=6;l+=dark?2:-2){const c=hex(hsl2rgb(h,s,l));if(contrast(c,bg)>=target)return c;}return dark?'#ffffff':'#000000';}
export function designSystem(spec){
 const d=spec.design,base=PALETTES[d.mood]||PALETTES.modern;
 // v0.270: a brand colour keeps its hue and saturation; lightness is still solved for WCAG AA contrast.
 const p=d.brand?{...base,primary:hueSat(d.brand)}:base;
 const scheme=dark=>{
  const bg=dark?hex(hsl2rgb(p.neutral[0],p.neutral[1]+6,8)):hex(hsl2rgb(p.neutral[0],p.neutral[1],98));
  const surface=dark?hex(hsl2rgb(p.neutral[0],p.neutral[1]+6,13)):'#ffffff';
  const text=dark?hex(hsl2rgb(p.neutral[0],p.neutral[1],94)):hex(hsl2rgb(p.neutral[0],p.neutral[1]+10,12));
  const primary=solve(p.primary[0],p.primary[1],dark?bg:'#ffffff',4.5,dark);
  return {bg,surface,text,muted:solve(p.neutral[0],p.neutral[1],bg,4.6,dark),border:dark?hex(hsl2rgb(p.neutral[0],p.neutral[1],22)):hex(hsl2rgb(p.neutral[0],p.neutral[1],88)),
   primary,onPrimary:contrast(primary,'#ffffff')>=4.5?'#ffffff':'#0b0b0f',accent:solve(p.accent[0],p.accent[1],bg,3,dark),
   success:solve(145,63,bg,4.5,dark),danger:solve(0,72,bg,4.5,dark),focus:solve(p.accent[0],90,bg,3,dark)};
 };
 const light=scheme(false),dark=scheme(true);
 const radius=d.radius==='sharp'?{sm:'2px',md:'4px',lg:'6px'}:d.radius==='pill'?{sm:'10px',md:'999px',lg:'28px'}:{sm:'6px',md:'12px',lg:'20px'};
 const space=d.density==='compact'?[4,6,10,14,20,28,40]:[4,8,12,16,24,32,48];
 const fonts={luxury:"'Iowan Old Style','Palatino Linotype',Palatino,Georgia,serif",corporate:"'Segoe UI',Inter,system-ui,-apple-system,Roboto,sans-serif"};
 const tokens={mode:d.mode,light,dark,radius,space,
  font:d.font?{body:FONT_STYLES[d.font].body,heading:FONT_STYLES[d.font].heading,mono:"ui-monospace,'Cascadia Code',Consolas,monospace"}:{body:"system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif",heading:fonts[d.mood]||"system-ui,-apple-system,'Segoe UI',Roboto,sans-serif",mono:"ui-monospace,'Cascadia Code',Consolas,monospace"},
  scale:d.textSize==='large'?{xs:'0.9rem',sm:'1rem',base:'1.125rem',lg:'1.4rem',xl:'1.8rem','2xl':'2.45rem','3xl':'clamp(2.4rem,5.5vw,3.8rem)'}:{xs:'0.8rem',sm:'0.9rem',base:'1rem',lg:'1.25rem',xl:'1.6rem','2xl':'2.2rem','3xl':'clamp(2.2rem,5vw,3.4rem)'},
  shadow:{sm:'0 1px 2px rgb(0 0 0 / .06)',md:'0 8px 24px -12px rgb(0 0 0 / .25)'},
  contrast:{lightText:+contrast(light.text,light.bg).toFixed(2),lightPrimary:+contrast(light.primary,'#ffffff').toFixed(2),darkText:+contrast(dark.text,dark.bg).toFixed(2)}};
 const vars=c=>Object.entries(c).map(([k,v])=>`  --color-${k.replace(/[A-Z]/g,m=>'-'+m.toLowerCase())}: ${v};`).join('\n');
 const css=`/* tokens.css — generated by TCL Build & Ship Studio. Platform-owned: do not edit. */
:root{
${vars(light)}
  --radius-sm: ${radius.sm}; --radius-md: ${radius.md}; --radius-lg: ${radius.lg};
${space.map((v,i)=>`  --space-${i+1}: ${v}px;`).join('\n')}
  --font-body: ${tokens.font.body};
  --font-heading: ${tokens.font.heading};
  --font-mono: ${tokens.font.mono};
${Object.entries(tokens.scale).map(([k,v])=>`  --text-${k}: ${v};`).join('\n')}
  --shadow-sm: ${tokens.shadow.sm}; --shadow-md: ${tokens.shadow.md};
  color-scheme: ${d.mode==='dark'?'dark':d.mode==='light'?'light':'light dark'};
}
${d.mode==='dark'?`:root{\n${vars(dark)}\n}`:d.mode==='auto'?`@media (prefers-color-scheme: dark){:root{\n${vars(dark)}\n}}`:''}
[data-theme="dark"]{
${vars(dark)}
}
[data-theme="light"]{
${vars(light)}
}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;font-family:var(--font-body);font-size:var(--text-base);line-height:1.6;color:var(--color-text);background:var(--color-bg)}
h1,h2,h3,h4{font-family:var(--font-heading);line-height:1.2;margin:0 0 var(--space-3)}
a{color:var(--color-primary)}
:focus-visible{outline:3px solid var(--color-focus);outline-offset:2px}
img{max-width:100%;height:auto}
@media (prefers-reduced-motion: reduce){*{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
`;
 return {schema:'TCL_SHIP_DESIGN_V1',tokens,css,designSha256:sha(css)};
}

/** Platform-generated wireframe; every spec string is HTML-escaped. */
export function designPreviewHtml(spec,design){
 const nonce=randomBytes(16).toString('base64');
 const nav=spec.pages.filter(p=>!p.path.includes('#')).map(p=>`<a href="#" aria-current="${p.name==='Home'?'page':'false'}">${esc(p.name)}</a>`).join('');
 const features=spec.features.slice(0,6).map(f=>`<article class="card"><h3>${esc(f.replace(/^NOTE:\s*/,''))}</h3><p class="muted">Included in the generated build.</p></article>`).join('');
 const e=spec.entities[0];
 const table=e?`<section class="panel"><div class="row"><h2>${esc(titleCase(e.name))}s</h2><button class="btn">＋ Add ${esc(e.name)}</button></div>
<table><thead><tr>${e.fields.slice(0,5).map(f=>`<th>${esc(titleCase(f.name))}</th>`).join('')}</tr></thead><tbody>${[1,2,3].map(()=>`<tr>${e.fields.slice(0,5).map(f=>`<td><span class="skel ${f.type}"></span></td>`).join('')}</tr>`).join('')}</tbody></table></section>`:'';
 const swatches=['primary','accent','text','muted','surface','success','danger'].map(k=>`<div class="sw"><i class="c-${k}"></i><small>${k}<br>${esc(design.tokens.light[k])}</small></div>`).join('');
 const swatchCss=['primary','accent','text','muted','surface','success','danger'].map(k=>`.c-${k}{background:var(--color-${k})}`).join('');
 const html=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(spec.title)} — design preview</title>
<style nonce="${nonce}">${design.css}
.wrap{max-width:1080px;margin:0 auto;padding:var(--space-5)}header.top{display:flex;justify-content:space-between;align-items:center;padding:var(--space-4) var(--space-5);border-bottom:1px solid var(--color-border);background:var(--color-surface)}
nav a{margin-left:var(--space-4);text-decoration:none;color:var(--color-muted);font-weight:600}nav a[aria-current=page]{color:var(--color-primary)}
.hero{padding:var(--space-7) 0;display:grid;gap:var(--space-4)}.hero h1{font-size:var(--text-3xl);max-width:20ch}.muted{color:var(--color-muted)}
.btn{display:inline-block;background:var(--color-primary);color:var(--color-on-primary);border:0;border-radius:var(--radius-md);padding:var(--space-3) var(--space-5);font-weight:700;font:inherit}
.btn.ghost{background:transparent;color:var(--color-primary);border:1px solid var(--color-border)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:var(--space-4);margin:var(--space-5) 0}
.card,.panel{background:var(--color-surface);border:1px solid var(--color-border);border-radius:var(--radius-lg);padding:var(--space-5);box-shadow:var(--shadow-sm)}
.row{display:flex;justify-content:space-between;align-items:center;gap:var(--space-3)}table{width:100%;border-collapse:collapse;margin-top:var(--space-3)}
th{text-align:left;font-size:var(--text-sm);color:var(--color-muted);border-bottom:1px solid var(--color-border);padding:var(--space-2)}td{padding:var(--space-3) var(--space-2);border-bottom:1px solid var(--color-border)}
.skel{display:block;height:10px;border-radius:5px;background:var(--color-border);width:70%}.skel.number,.skel.money{width:40%}
.sws{display:flex;flex-wrap:wrap;gap:var(--space-3);margin-top:var(--space-5)}.sw{display:grid;gap:4px;font-size:var(--text-xs);color:var(--color-muted)}.sw i{display:block;width:64px;height:40px;border-radius:var(--radius-sm);border:1px solid var(--color-border)}
${swatchCss}footer{margin-top:var(--space-7);padding:var(--space-5) 0;color:var(--color-muted);border-top:1px solid var(--color-border)}
</style></head><body>
<header class="top"><strong>${esc(spec.title)}</strong><nav aria-label="Primary">${nav}</nav></header>
<main class="wrap"><section class="hero"><p class="muted">${esc(spec.profileLabel)} · for ${esc(spec.audience)}</p><h1>${esc(spec.title)}</h1>
<p class="muted">${esc(spec.brief.slice(0,240))}${spec.brief.length>240?'…':''}</p><div><span class="btn">Get started</span> <span class="btn ghost">Learn more</span></div></section>
${table}<section class="grid">${features}</section><section><h2>Design tokens</h2><p class="muted">Mood: ${esc(spec.design.mood)} · mode: ${esc(spec.design.mode)} · text contrast ${design.tokens.contrast.lightText}:1 (WCAG AA ≥ 4.5)</p><div class="sws">${swatches}</div></section>
<footer>Wireframe preview generated from the approved spec. Final pages are produced by the code generation stage.</footer></main></body></html>`;
 return {html,nonce};
}

/** v0.270: the specification without its look, so a style-only change can be recognised. */
export function specCoreSha(spec){const {design,specSha256,...core}=spec||{};return sha(JSON.stringify(core))}
