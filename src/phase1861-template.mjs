/** TCL v0.186.1 — Template build: instant, AI-free generation of the standard application.
 *
 * For the React + Node.js + PostgreSQL profile, every file of the approved architecture is produced
 * deterministically from the specification (entities, typed fields, sign-in and roles). The output
 * follows the same patterns as the reference application that passes every gate in Docker
 * (parameterised SQL, platform auth, validation, accessible forms, unit tests, browser flows, seeds),
 * and it is still put through ALL gates — static analysis, container tests, browser tests and the
 * attack simulation — exactly like model-written code. Nothing is trusted because it is a template.
 *
 * The AI is then used only where it adds value: revisions and custom features ("Change the app").
 */
const plural=n=>/(s|x|ch|sh)$/.test(n)?n+'es':/[^aeiou]y$/.test(n)?n.slice(0,-1)+'ies':n+'s';
const pascal=s=>String(s).replace(/(^|[_\s-]+)([a-z0-9])/gi,(_,a,b)=>b.toUpperCase());
const camel=s=>{const p=pascal(s);return p.charAt(0).toLowerCase()+p.slice(1)};
const human=s=>{const t=String(s).replace(/_/g,' ').trim();return t.charAt(0).toUpperCase()+t.slice(1)};
const q=s=>JSON.stringify(String(s));                  // JS string literal
const sqlStr=s=>"'"+String(s).replace(/'/g,"''")+"'";  // SQL string literal
export const TEMPLATE_PROFILES=Object.freeze(['react-node-postgres']);
export const TEMPLATE_VERSION='1.0.0';
const DEFAULT_CHOICES={status:['new','in_progress','done'],priority:['low','medium','high'],source:['website','referral','other'],stage:['lead','qualified','won','lost'],category:['general','important','other'],type:['standard','premium','other']};
/** Choice options: from the brief ("status (pending, confirmed, cancelled)"), else sensible defaults. */
export function choiceOptions(field,brief=''){
 if(Array.isArray(field.options)&&field.options.length>=2)return field.options.map(o=>String(o).toLowerCase().replace(/[^a-z0-9_ -]/g,'').trim().replace(/\s+/g,'_')).filter(Boolean).slice(0,12);
 const m=String(brief).match(new RegExp('\\b'+field.name.replace(/_/g,'[ _]')+'\\s*\\(([^)]{3,200})\\)','i'));
 if(m){const opts=m[1].split(/,|\bor\b|\//).map(x=>x.trim().toLowerCase().replace(/[^a-z0-9 _-]/g,'').trim().replace(/\s+/g,'_')).filter(x=>x&&x.length<=30);if(opts.length>=2)return [...new Set(opts)].slice(0,12)}
 return DEFAULT_CHOICES[field.name.toLowerCase()]||['option_a','option_b','option_c'];
}
const MAX={text:200,longtext:5000,email:200};
const SQLT={text:'text',longtext:'text',email:'text',number:'integer',money:'numeric(12,2)',date:'date',time:'time',choice:'text',boolean:'boolean'};
function model(spec){
 const brief=spec.brief||spec.summary||'';
 return (spec.entities||[]).map(e=>{const name=String(e.name).toLowerCase().replace(/[^a-z0-9_]/g,'_');
  const fields=(e.fields||[]).map((f,i)=>{const col=String(f.name).toLowerCase().replace(/[^a-z0-9_]/g,'');const type=SQLT[f.type]?f.type:'text';
   return {col,type,label:human(col),required:i===0,options:type==='choice'?choiceOptions({...f,name:col},brief):null}}).filter(f=>f.col&&!['id','created_at','updated_at'].includes(f.col));
  if(!fields.length)fields.push({col:'name',type:'text',label:'Name',required:true,options:null});
  return {name,plural:plural(name),Pascal:pascal(name),Plural:pascal(plural(name)),label:human(name),labelPlural:human(plural(name)),fields};
 });
}
// ------------------------------- SQL ------------------------------------------------------
function columnSql(f){
 const c=f.col;
 switch(f.type){
  case 'text':case 'email':return f.required?`${c} text NOT NULL CHECK (char_length(${c}) BETWEEN 1 AND ${MAX[f.type]})`:`${c} text NOT NULL DEFAULT '' CHECK (char_length(${c}) <= ${MAX[f.type]})`;
  case 'longtext':return f.required?`${c} text NOT NULL CHECK (char_length(${c}) BETWEEN 1 AND 5000)`:`${c} text NOT NULL DEFAULT '' CHECK (char_length(${c}) <= 5000)`;
  case 'number':return `${c} integer${f.required?' NOT NULL':''}`;
  case 'money':return `${c} numeric(12,2)${f.required?' NOT NULL':''} CHECK (${c} IS NULL OR ${c} >= 0)`;
  case 'date':return `${c} date${f.required?' NOT NULL':''}`;
  case 'time':return `${c} time${f.required?' NOT NULL':''}`;
  case 'boolean':return `${c} boolean NOT NULL DEFAULT false`;
  case 'choice':return `${c} text NOT NULL DEFAULT ${sqlStr(f.options[0])} CHECK (${c} IN (${f.options.map(sqlStr).join(', ')}))`;
 }
}
const selectExpr=f=>f.type==='date'?`to_char(${f.col},'YYYY-MM-DD') AS ${f.col}`:f.type==='money'?`${f.col}::float8 AS ${f.col}`:f.type==='time'?`to_char(${f.col},'HH24:MI') AS ${f.col}`:f.col;
function migration(ents){
 return ents.map(e=>`CREATE TABLE IF NOT EXISTS ${e.plural} (\n  id bigserial PRIMARY KEY,\n${e.fields.map(f=>'  '+columnSql(f)+',').join('\n')}\n  created_at timestamptz NOT NULL DEFAULT now(),\n  updated_at timestamptz NOT NULL DEFAULT now()\n);\n`+
  (['text','email','longtext'].includes(e.fields[0].type)?`CREATE INDEX IF NOT EXISTS ${e.plural}_${e.fields[0].col}_idx ON ${e.plural} (lower(${e.fields[0].col}));\n`:'')).join('\n');
}
const SAMPLE_TEXT=['Thueman Coke Ltd','Andes Logistics','Café Bogotá'];
function sampleSql(f,i,e){
 switch(f.type){case 'email':return sqlStr(['accounts@tcl.example','ops@andes.example','hola@cafe.example'][i]);case 'number':return String([12,5,30][i]);case 'money':return ['1250.00','89.90','430.50'][i];
  case 'date':return sqlStr(['2026-01-15','2026-02-03','2026-03-21'][i]);case 'time':return sqlStr(['09:30','14:00','16:45'][i]);case 'boolean':return ['true','false','true'][i];case 'choice':return sqlStr(f.options[i%f.options.length]);
  case 'longtext':return sqlStr(['First demo record.','Imported from the previous system.',''][i]);default:return sqlStr(f.required?SAMPLE_TEXT[i]:['Main office','Warehouse','Online'][i])}
}
function seeds(ents){return ents.map(e=>`INSERT INTO ${e.plural} (${e.fields.map(f=>f.col).join(',')}) VALUES\n${[0,1,2].map(i=>' ('+e.fields.map(f=>sampleSql(f,i,e)).join(',')+')').join(',\n')};`).join('\n')+'\n'}
// ------------------------------- Server ---------------------------------------------------
function validation(ents){
 const lines=["import {HttpError} from '../tcl-http.mjs';","const EMAIL=/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/;","const DATE=/^\\d{4}-\\d{2}-\\d{2}$/,TIME=/^([01]\\d|2[0-3]):[0-5]\\d(:[0-5]\\d)?$/;",
  "function text(v,label,max,required){const s=String(v??'').trim();if(required&&!s)throw new HttpError(400,label+' is required');if(s.length>max)throw new HttpError(400,label+' must be at most '+max+' characters');return s}",
  "function email(v,label,required){const s=text(v,label,200,required).toLowerCase();if(s&&!EMAIL.test(s))throw new HttpError(400,'A valid '+label.toLowerCase()+' is required');return s}",
  "function int(v,label,required){if(v===''||v==null){if(required)throw new HttpError(400,label+' is required');return null}const n=typeof v==='number'?v:Number(String(v).trim());if(!Number.isInteger(n)||Math.abs(n)>1e9)throw new HttpError(400,label+' must be a whole number');return n}",
  "function money(v,label,required){if(v===''||v==null){if(required)throw new HttpError(400,label+' is required');return null}const n=typeof v==='number'?v:Number(String(v).trim());if(!Number.isFinite(n)||n<0||n>9999999999)throw new HttpError(400,label+' must be a positive amount');return Math.round(n*100)/100}",
  "function date(v,label,required){if(v===''||v==null){if(required)throw new HttpError(400,label+' is required');return null}const s=String(v).trim();if(!DATE.test(s)||Number.isNaN(Date.parse(s+'T00:00:00Z'))||new Date(s+'T00:00:00Z').toISOString().slice(0,10)!==s)throw new HttpError(400,label+' must be a valid date (YYYY-MM-DD)');return s}",
  "function time(v,label,required){if(v===''||v==null){if(required)throw new HttpError(400,label+' is required');return null}const s=String(v).trim();if(!TIME.test(s))throw new HttpError(400,label+' must be a time (HH:MM)');return s}",
  "function bool(v){return v===true||v==='true'||v==='on'||v===1||v==='1'}",
  "function choice(v,label,options){const s=v==null||v===''?options[0]:String(v);if(!options.includes(s))throw new HttpError(400,label+' must be one of: '+options.join(', '));return s}",
  "export function parseId(raw,label='Record'){const s=String(raw);if(!/^\\d{1,15}$/.test(s))throw new HttpError(404,label+' not found');const id=Number(s);if(!Number.isSafeInteger(id)||id<1)throw new HttpError(404,label+' not found');return id}"];
 for(const e of ents){
  const body=e.fields.map(f=>{const L=q(f.label);switch(f.type){
   case 'text':return `${f.col}:text(body.${f.col},${L},200,${f.required})`;case 'longtext':return `${f.col}:text(body.${f.col},${L},5000,${f.required})`;case 'email':return `${f.col}:email(body.${f.col},${L},${f.required})`;
   case 'number':return `${f.col}:int(body.${f.col},${L},${f.required})`;case 'money':return `${f.col}:money(body.${f.col},${L},${f.required})`;case 'date':return `${f.col}:date(body.${f.col},${L},${f.required})`;
   case 'time':return `${f.col}:time(body.${f.col},${L},${f.required})`;case 'boolean':return `${f.col}:bool(body.${f.col})`;case 'choice':return `${f.col}:choice(body.${f.col},${L},${JSON.stringify(f.options)})`}}).join(',\n  ');
  lines.push(`/** Validates and returns ONLY the allowed ${e.label.toLowerCase()} fields (no mass assignment). */\nexport function validate${e.Pascal}(body){\n if(!body||typeof body!=='object'||Array.isArray(body))throw new HttpError(400,'Request body must be a JSON object');\n return {\n  ${body}\n };\n}`);
 }
 return lines.join('\n')+'\n';
}
function route(e,auth){
 const cols=['id',...e.fields.map(f=>f.col),'created_at','updated_at'];
 const sel=['id',...e.fields.map(selectExpr),'created_at','updated_at'].join(',');
 const searchable=e.fields.filter(f=>['text','email','longtext'].includes(f.type)).slice(0,3);
 const where=searchable.length?"WHERE ($1 = '' OR "+searchable.map(f=>`lower(${f.col}) LIKE '%' || $1 || '%'`).join(' OR ')+')':"WHERE ($1 = '' OR $1 = $1)";
 const names=e.fields.map(f=>f.col);const ph=names.map((_,i)=>'$'+(i+1));
 const vals=names.map(n=>'c.'+n).join(',');
 const N=q(e.label+' not found');
 return [
  "import {sendJson,readJson,HttpError} from '../tcl-http.mjs';",
  "import {query} from '../db.mjs';",
  `import {validate${e.Pascal},parseId} from '../lib/validation.mjs';`,
  ...(auth?["import {canWrite} from '../tcl-auth.mjs';"]:[]),
  `const SELECT=${q('SELECT '+sel+' FROM '+e.plural)};`,
  `const RETURNING=${q(' RETURNING '+sel)};`,
  `export async function handle${e.Plural}(req,res,url,user){`,
  ` if(!url.pathname.startsWith('/api/${e.plural}'))return false;`,
  ...(auth?[" if(req.method!=='GET'&&!canWrite(user))throw new HttpError(403,'Your role is read-only');"]:[]),
  ` if(url.pathname==='/api/${e.plural}'){`,
  "  if(req.method==='GET'){const term=String(url.searchParams.get('q')||'').slice(0,100).toLowerCase();",
  `   const r=await query(SELECT+${q(' '+where+' ORDER BY id DESC LIMIT 500')},[term]);sendJson(res,200,r.rows);return true}`,
  `  if(req.method==='POST'){const c=validate${e.Pascal}(await readJson(req));`,
  `   const r=await query(${q('INSERT INTO '+e.plural+' ('+names.join(',')+') VALUES ('+ph.join(',')+')')}+RETURNING,[${vals}]);sendJson(res,201,r.rows[0]);return true}`,
  "  throw new HttpError(405,'Method not allowed');"," }",
  ` const m=url.pathname.match(/^\\/api\\/${e.plural}\\/([^/]+)$/);if(!m)return false;`,
  ` const id=parseId(m[1],${q(e.label)});`,
  ` if(req.method==='GET'){const r=await query(SELECT+' WHERE id=$1',[id]);if(!r.rows[0])throw new HttpError(404,${N});sendJson(res,200,r.rows[0]);return true}`,
  ` if(req.method==='PUT'){const c=validate${e.Pascal}(await readJson(req));`,
  `  const r=await query(${q('UPDATE '+e.plural+' SET '+names.map((n,i)=>n+'=$'+(i+1)).join(',')+',updated_at=now() WHERE id=$'+(names.length+1))}+RETURNING,[${vals},id]);`,
  `  if(!r.rows[0])throw new HttpError(404,${N});sendJson(res,200,r.rows[0]);return true}`,
  ` if(req.method==='DELETE'){const r=await query(${q('DELETE FROM '+e.plural+' WHERE id=$1')},[id]);if(!r.rowCount)throw new HttpError(404,${N});sendJson(res,200,{deleted:true});return true}`,
  " throw new HttpError(405,'Method not allowed');","}",""].join('\n');
}
function server(ents,auth){
 return ["import http from 'node:http';import fs from 'node:fs';import {pathToFileURL,fileURLToPath} from 'node:url';",
  "import {sendJson,send,serveStatic,HttpError,handleError} from './tcl-http.mjs';","import {query} from './db.mjs';",
  ...ents.map(e=>`import {handle${e.Plural}} from './routes/${e.plural}.mjs';`),
  ...(auth?["import {handleAuth,requireUser} from './tcl-auth.mjs';"]:[]),
  "const PUBLIC=new URL('../public/',import.meta.url);",
  "export function createServer(){"," return http.createServer(async(req,res)=>{","  try{","   const url=new URL(req.url,'http://local');",
  "   if(url.pathname==='/health'){try{await query('SELECT 1');return sendJson(res,200,{status:'ok'})}catch{return sendJson(res,503,{status:'database unavailable'})}}",
  "   if(url.pathname.startsWith('/api/')){"+(auth?"if(await handleAuth(req,res,url))return;const user=await requireUser(req);":"const user=null;")+ents.map(e=>`if(await handle${e.Plural}(req,res,url,user))return;`).join('')+"throw new HttpError(404,'Not found')}",
  "   if(serveStatic(req,res,PUBLIC))return;",
  "   if(req.method==='GET'&&!url.pathname.includes('.')){return send(res,200,fs.readFileSync(fileURLToPath(new URL('index.html',PUBLIC))),'text/html; charset=utf-8')}",
  "   sendJson(res,404,{error:'Not found'});","  }catch(e){handleError(res,e)}"," });","}",
  "if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)createServer().listen(Number(process.env.PORT||8080),'0.0.0.0');",""].join('\n');
}
// ------------------------------- Web ------------------------------------------------------
function apiJs(ents,auth){
 const parts=ents.map(e=>`${camel(e.plural)}:{list:t=>call('/api/${e.plural}?q='+encodeURIComponent(t||'')),create:x=>call('/api/${e.plural}',{method:'POST',body:JSON.stringify(x)}),update:(id,x)=>call('/api/${e.plural}/'+id,{method:'PUT',body:JSON.stringify(x)}),remove:id=>call('/api/${e.plural}/'+id,{method:'DELETE'})}`);
 if(auth)parts.push("me:()=>call('/api/auth/me')","login:(email,password)=>call('/api/auth/login',{method:'POST',body:JSON.stringify({email,password})})","logout:()=>call('/api/auth/logout',{method:'POST'})",
  "changePassword:(currentPassword,newPassword)=>call('/api/auth/password',{method:'POST',body:JSON.stringify({currentPassword,newPassword})})","users:()=>call('/api/auth/users')",
  "createUser:u=>call('/api/auth/users',{method:'POST',body:JSON.stringify(u)})","updateUser:(id,u)=>call('/api/auth/users/'+id,{method:'PUT',body:JSON.stringify(u)})");
 return "async function call(path,opts={}){const r=await fetch(path,{headers:{'Content-Type':'application/json'},...opts});const data=await r.json().catch(()=>({}));if(!r.ok){const e=new Error(data.error||'Request failed ('+r.status+')');e.status=r.status;throw e}return data}\nexport const api={\n "+parts.join(',\n ')+"\n};\n";
}
const emptyVal=f=>f.type==='boolean'?'false':f.type==='choice'?q(f.options[0]):"''";
const inputFor=f=>{
 const set=`e=>setForm({...form,${f.col}:e.target.${f.type==='boolean'?'checked':'value'}})`;
 const req=f.required?' required':'';
 switch(f.type){
  case 'longtext':return `<label className="wide">${f.label}<textarea rows={3} maxLength={5000} value={form.${f.col}} onChange={${set}}${req}/></label>`;
  case 'boolean':return `<label className="check"><input type="checkbox" checked={!!form.${f.col}} onChange={${set}}/> ${f.label}</label>`;
  case 'choice':return `<label>${f.label}<select aria-label=${q(f.label)} value={form.${f.col}} onChange={${set}}>${f.options.map(o=>`<option value=${q(o)}>${human(o)}</option>`).join('')}</select></label>`;
  case 'number':return `<label>${f.label}<input type="number" step="1" inputMode="numeric" value={form.${f.col}??''} onChange={${set}}${req}/></label>`;
  case 'money':return `<label>${f.label}<input type="number" step="0.01" min="0" inputMode="decimal" value={form.${f.col}??''} onChange={${set}}${req}/></label>`;
  case 'date':return `<label>${f.label}<input type="date" value={form.${f.col}??''} onChange={${set}}${req}/></label>`;
  case 'time':return `<label>${f.label}<input type="time" value={form.${f.col}??''} onChange={${set}}${req}/></label>`;
  case 'email':return `<label>${f.label}<input type="email" maxLength={200} autoComplete="email" value={form.${f.col}} onChange={${set}}${req}/></label>`;
  default:return `<label>${f.label}<input maxLength={200} value={form.${f.col}} onChange={${set}}${req}/></label>`;
 }};
const cellFor=f=>f.type==='boolean'?`{r.${f.col}?'Yes':'No'}`:f.type==='money'?`{r.${f.col}==null?'':Number(r.${f.col}).toFixed(2)}`:f.type==='choice'?`{String(r.${f.col}||'').replace(/_/g,' ')}`:`{r.${f.col}}`;
function page(e,auth){
 const shown=e.fields.filter(f=>f.type!=='longtext').slice(0,5);const cols=shown.length?shown:[e.fields[0]];
 const empty='{'+e.fields.map(f=>f.col+':'+emptyVal(f)).join(',')+'}';
 const toForm='{'+e.fields.map(f=>`${f.col}:r.${f.col}??${emptyVal(f)}`).join(',')+'}';
 const A=`api.${camel(e.plural)}`;const w=auth?'canWrite':'true';
 return [`import {useEffect,useState} from 'react';import {api} from '../api.js';`,`const empty=${empty};`,
  `export default function ${e.Pascal}Page(${auth?'{canWrite}':''}){`,
  " const [rows,setRows]=useState([]),[term,setTerm]=useState(''),[form,setForm]=useState(empty),[editing,setEditing]=useState(null),[status,setStatus]=useState('');",
  ` const load=()=>${A}.list(term).then(setRows).catch(e=>setStatus(e.message));`,
  " useEffect(()=>{load()},[term]);",
  ` async function submit(e){e.preventDefault();try{editing?await ${A}.update(editing,form):await ${A}.create(form);setForm(empty);setEditing(null);setStatus('Saved');load()}catch(err){setStatus(err.message)}}`,
  ` async function remove(id){if(!confirm(${q('Delete this '+e.label.toLowerCase()+'?')}))return;try{await ${A}.remove(id);setStatus('Deleted');load()}catch(err){setStatus(err.message)}}`,
  " return <section className=\"stack\">",
  `  {${w}&&<form className="card form" onSubmit={submit}><h2>{editing?${q('Edit '+e.label.toLowerCase())}:${q('Add '+e.label.toLowerCase())}}</h2>`+e.fields.map(inputFor).join(''),
  `   <div className="actions"><button className="primary">{editing?'Save changes':${q('Add '+e.label.toLowerCase())}}</button>{editing&&<button type="button" className="ghost" onClick={()=>{setEditing(null);setForm(empty)}}>Cancel</button>}</div></form>}`,
  "  <p role=\"status\" aria-live=\"polite\" className=\"muted\">{status}</p>",
  `  <div className="card scroll-x"><div className="row"><h2>${e.labelPlural}</h2><input aria-label=${q('Search '+e.labelPlural.toLowerCase())} placeholder="Search…" value={term} onChange={e=>setTerm(e.target.value)}/></div>`,
  `   {rows.length===0?<p className="muted">${'No '+e.labelPlural.toLowerCase()+' yet.'}</p>:<table><thead><tr>${cols.map(f=>'<th scope="col">'+f.label+'</th>').join('')}{${w}&&<th scope="col"><span className="sr-only">Actions</span></th>}</tr></thead><tbody>`,
  `   {rows.map(r=><tr key={r.id}>${cols.map(f=>'<td>'+cellFor(f)+'</td>').join('')}{${w}&&<td className="actions"><button className="ghost" onClick={()=>{setEditing(r.id);setForm(${toForm});window.scrollTo(0,0)}}>Edit</button><button className="danger" onClick={()=>remove(r.id)}>Delete</button></td>}</tr>)}`,
  "   </tbody></table>}</div></section>}",""].join('\n');
}
function dashboard(ents){
 return [`import {useEffect,useState} from 'react';import {api} from '../api.js';`,
  "export default function Dashboard(){const [data,setData]=useState(null);",
  ` useEffect(()=>{Promise.all([${ents.map(e=>`api.${camel(e.plural)}.list('').catch(()=>[])`).join(',')}]).then(([${ents.map(e=>camel(e.plural)).join(',')}])=>setData({${ents.map(e=>camel(e.plural)).join(',')}}))},[]);`,
  " if(!data)return <p className=\"muted\">Loading…</p>;",
  " return <section className=\"grid\">"+ents.map(e=>`<article className="card stat"><span>Total ${e.labelPlural.toLowerCase()}</span><b>{data.${camel(e.plural)}.length}</b></article>`).join(''),
  `  <article className="card"><h2>Recently added</h2><ul className="plain">{data.${camel(ents[0].plural)}.slice(0,5).map(r=><li key={r.id}>{String(r.${ents[0].fields[0].col}??'')}</li>)}</ul></article></section>}`,""].join('\n');
}
function app(ents,auth,title){
 const imports=["import {useEffect,useState} from 'react';",...(auth?["import {api} from './api.js';"]:[]),"import Dashboard from './components/Dashboard.jsx';",
  ...ents.map(e=>`import ${e.Pascal}Page from './components/${e.Pascal}Page.jsx';`),...(auth?["import LoginPage from './components/LoginPage.jsx';","import UsersPage from './components/UsersPage.jsx';"]:[])].join('');
 const nav=`[['dashboard','Dashboard'],${ents.map(e=>`[${q(e.plural)},${q(e.labelPlural)}]`).join(',')}${auth?",...(user.role==='admin'?[['users','Users']]:[])":''}]`;
 const body=`{page==='dashboard'?<Dashboard/>:${auth?"page==='users'?<UsersPage me={user}/>:":''}${ents.map(e=>`page===${q(e.plural)}?<${e.Pascal}Page${auth?" canWrite={user.role!=='viewer'}":''}/>:`).join('')}<Dashboard/>}`;
 const T=title.replace(/[<>{}]/g,'');
 if(!auth)return imports+`\nexport default function App(){const [page,setPage]=useState(${q(ents[0].plural)});const nav=${nav};\n return <div className="shell"><header className="top"><h1 className="brand">${T}</h1><nav aria-label="Primary">{nav.map(([k,l])=><button key={k} className={page===k?'tab active':'tab'} aria-current={page===k?'page':undefined} onClick={()=>setPage(k)}>{l}</button>)}</nav></header>\n  <main className="wrap">${body}</main></div>}\n`;
 return imports+`\nexport default function App(){const [user,setUser]=useState(undefined),[page,setPage]=useState(${q(ents[0].plural)});\n useEffect(()=>{api.me().then(r=>setUser(r.user)).catch(()=>setUser(null))},[]);\n if(user===undefined)return <main className="wrap"><h1 className="brand">${T}</h1><p className="muted">Loading…</p></main>;\n if(!user||user.must_change_password)return <LoginPage title=${q(T)} user={user} onDone={u=>setUser(u)}/>;\n const nav=${nav};\n return <div className="shell"><header className="top"><h1 className="brand">${T}</h1><nav aria-label="Primary">{nav.map(([k,l])=><button key={k} className={page===k?'tab active':'tab'} aria-current={page===k?'page':undefined} onClick={()=>setPage(k)}>{l}</button>)}</nav>\n  <div className="who"><span>{user.name} · {user.role}</span><button className="ghost" onClick={async()=>{await api.logout();setUser(null)}}>Sign out</button></div></header>\n  <main className="wrap">${body}</main></div>}\n`;
}
const LOGIN=`import {useState} from 'react';import {api} from '../api.js';
export default function LoginPage({title,user,onDone}){const [email,setEmail]=useState(''),[password,setPassword]=useState(''),[next,setNext]=useState(''),[msg,setMsg]=useState('');
 async function signIn(e){e.preventDefault();try{const r=await api.login(email,password);onDone(r.user)}catch(err){setMsg(err.message)}}
 async function change(e){e.preventDefault();try{await api.changePassword(password,next);const r=await api.me();onDone(r.user)}catch(err){setMsg(err.message)}}
 const changing=!!user?.must_change_password;
 return <main className="wrap narrow"><h1 className="brand">{title}</h1><form className="card form" onSubmit={changing?change:signIn}>
  <h2>{changing?'Choose a new password':'Sign in'}</h2>
  {!changing&&<label>Email<input type="email" autoComplete="username" value={email} onChange={e=>setEmail(e.target.value)} required/></label>}
  <label>{changing?'Current password':'Password'}<input type="password" autoComplete="current-password" value={password} onChange={e=>setPassword(e.target.value)} required/></label>
  {changing&&<label>New password<input type="password" autoComplete="new-password" value={next} onChange={e=>setNext(e.target.value)} required minLength={12}/></label>}
  <button className="primary">{changing?'Save password':'Sign in'}</button><p role="alert" className="error">{msg}</p></form></main>}
`;
function usersPage(roles){
 const low=roles.includes('viewer')?'viewer':roles.at(-1);
 return `import {useEffect,useState} from 'react';import {api} from '../api.js';
const ROLES=${JSON.stringify(roles)};
export default function UsersPage({me}){const blank={email:'',name:'',role:${q(low)},password:''};const [rows,setRows]=useState([]),[form,setForm]=useState(blank),[msg,setMsg]=useState('');
 const load=()=>api.users().then(setRows).catch(e=>setMsg(e.message));useEffect(()=>{load()},[]);
 async function add(e){e.preventDefault();try{await api.createUser(form);setForm(blank);setMsg('User invited — they must change the password at first sign-in');load()}catch(err){setMsg(err.message)}}
 async function setActive(u,active){try{await api.updateUser(u.id,{active});setMsg(active?'User re-activated':'User deactivated and signed out');load()}catch(err){setMsg(err.message)}}
 async function setRole(u,role){try{await api.updateUser(u.id,{role});setMsg('Role updated');load()}catch(err){setMsg(err.message)}}
 return <section className="stack"><form className="card form" onSubmit={add}><h2>Invite user</h2>
  <label>Name<input value={form.name} onChange={e=>setForm({...form,name:e.target.value})} required/></label>
  <label>Email<input type="email" value={form.email} onChange={e=>setForm({...form,email:e.target.value})} required/></label>
  <label>Role<select value={form.role} onChange={e=>setForm({...form,role:e.target.value})}>{ROLES.map(r=><option key={r} value={r}>{r.charAt(0).toUpperCase()+r.slice(1)}</option>)}</select></label>
  <label>Temporary password<input type="password" value={form.password} onChange={e=>setForm({...form,password:e.target.value})} required minLength={12}/></label>
  <div className="actions"><button className="primary">Invite user</button></div></form><p role="status" className="muted">{msg}</p>
  <div className="card scroll-x"><h2>Users</h2><table><thead><tr><th scope="col">Name</th><th scope="col">Email</th><th scope="col">Role</th><th scope="col">Status</th></tr></thead><tbody>{rows.map(u=><tr key={u.id}><td>{u.name}</td><td>{u.email}</td>
   <td>{u.id===me.id?u.role:<select aria-label={'Role for '+u.email} value={u.role} onChange={e=>setRole(u,e.target.value)}>{ROLES.map(r=><option key={r} value={r}>{r}</option>)}</select>}</td>
   <td>{u.id===me.id?'You':<button className="ghost" onClick={()=>setActive(u,!u.active)}>{u.active?'Deactivate':'Activate'}</button>}</td></tr>)}</tbody></table></div></section>}
`;
}
const STYLES=`body{margin:0;font-family:var(--font-body);background:var(--color-bg);color:var(--color-text)}
.top{display:flex;flex-wrap:wrap;gap:var(--space-3);justify-content:space-between;align-items:center;padding:var(--space-4) var(--space-6);background:var(--color-surface);border-bottom:1px solid var(--color-border)}
.brand{font-family:var(--font-heading);font-size:var(--text-lg);color:var(--color-primary);margin:0}.scroll-x{overflow-x:auto;position:relative}
@media (max-width:600px){.top{flex-wrap:wrap;gap:var(--space-2);padding:var(--space-3)}.wrap{padding:0 var(--space-2)}nav{flex-wrap:wrap}.row{flex-wrap:wrap}.row input{width:100%;box-sizing:border-box}}nav{display:flex;flex-wrap:wrap;gap:var(--space-2);min-width:0}
.tab{background:none;border:0;padding:var(--space-2) var(--space-4);border-radius:var(--radius-md);color:var(--color-muted);font:inherit;font-weight:600;cursor:pointer}.tab.active{background:var(--color-primary);color:var(--color-on-primary)}
.wrap{max-width:1000px;margin:var(--space-6) auto;padding:0 var(--space-4)}.stack{display:grid;gap:var(--space-4)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:var(--space-4)}
.card{background:var(--color-surface);border:1px solid var(--color-border);border-radius:var(--radius-lg);padding:var(--space-5);box-shadow:var(--shadow-sm);min-width:0}
.form{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:var(--space-3);align-items:end}.form h2{grid-column:1/-1;margin:0}.form .wide{grid-column:1/-1}
label{display:grid;gap:4px;font-size:var(--text-sm);color:var(--color-muted)}label.check{display:flex;align-items:center;gap:8px}
input,select,textarea{padding:10px 12px;border:1px solid var(--color-border);border-radius:var(--radius-md);background:var(--color-bg);color:var(--color-text);font:inherit;min-width:0;max-width:100%;box-sizing:border-box}
input[type=checkbox]{width:18px;height:18px;padding:0}
button{font:inherit}button.primary{background:var(--color-primary);color:var(--color-on-primary);border:0;border-radius:var(--radius-md);padding:10px 16px;font-weight:700;cursor:pointer}
button.ghost,button.danger{background:none;border:1px solid var(--color-border);border-radius:var(--radius-sm);padding:6px 10px;cursor:pointer;color:var(--color-text)}button.danger{color:var(--color-danger)}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid var(--color-primary);outline-offset:2px}
.actions{display:flex;gap:var(--space-2)}.row{display:flex;justify-content:space-between;align-items:center;gap:var(--space-3)}table{width:100%;border-collapse:collapse;margin-top:var(--space-3)}
th{text-align:left;font-size:var(--text-sm);color:var(--color-muted);border-bottom:1px solid var(--color-border);padding:var(--space-2)}td{padding:var(--space-3) var(--space-2);border-bottom:1px solid var(--color-border)}
.muted{color:var(--color-muted)}.stat b{display:block;font-size:var(--text-2xl);color:var(--color-primary)}.plain{list-style:none;padding:0;margin:0;display:grid;gap:var(--space-2)}
.who{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-3);font-size:var(--text-sm);color:var(--color-muted)}.narrow{max-width:460px}.error{color:var(--color-danger);min-height:1.2em}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
`;
// ------------------------------- Tests & flows ---------------------------------------------
const jsSample=(f,stamp)=>{switch(f.type){case 'email':return `'t'+${stamp}+'@example.com'`;case 'number':return '7';case 'money':return '19.99';case 'date':return q('2026-04-01');case 'time':return q('10:15');case 'boolean':return 'true';case 'choice':return q(f.options[0]);default:return `'Test ${f.label} '+${stamp}`}};
function crudTest(e,auth){
 const first=e.fields[0];const body='{'+e.fields.map(f=>f.col+':'+jsSample(f,'S')).join(',')+'}';
 const bad=[];
 if(first.type==='text'||first.type==='longtext'||first.type==='email')bad.push(`{...valid(),${first.col}:''}`);
 const emailF=e.fields.find(f=>f.type==='email');if(emailF)bad.push(`{...valid(),${emailF.col}:'not-an-email'}`);
 const num=e.fields.find(f=>f.type==='number'||f.type==='money');if(num)bad.push(`{...valid(),${num.col}:'abc'}`);
 const dt=e.fields.find(f=>f.type==='date');if(dt)bad.push(`{...valid(),${dt.col}:'2026-02-31'}`);
 const ch=e.fields.find(f=>f.type==='choice');if(ch)bad.push(`{...valid(),${ch.col}:'not_an_option'}`);
 if(!bad.length)bad.push('[]');
 const textF=e.fields.find(f=>f.type==='text'||f.type==='email');
 return [`import test,{after} from 'node:test';import assert from 'node:assert/strict';import {createServer} from '../server/server.mjs';import {pool} from '../server/db.mjs';`+(auth?"import {testSession} from '../server/tcl-auth.mjs';":''),
  'let COOKIE;after(()=>pool.end());',`const H=()=>(${auth?'{cookie:COOKIE}':'{}'});`,
  `async function withServer(fn){${auth?"COOKIE??=await testSession('admin');":''}const s=createServer().listen(0);try{return await fn('http://127.0.0.1:'+s.address().port)}finally{s.close()}}`,
  "const send=(base,path,body,method='POST')=>fetch(base+path,{method,headers:{'content-type':'application/json',...H()},body:JSON.stringify(body)});",
  `const valid=()=>{const S=Date.now()+'-'+Math.random().toString(36).slice(2,6);return ${body}};`,
  `test(${q('creates, lists, updates and deletes '+e.labelPlural.toLowerCase()+' in PostgreSQL')},()=>withServer(async base=>{`,
  ` const v=valid();let r=await send(base,'/api/${e.plural}',v);assert.equal(r.status,201);const c=await r.json();assert.ok(c.id);`,
  ...e.fields.filter(f=>['text','email','choice'].includes(f.type)).map(f=>` assert.equal(c.${f.col},v.${f.col}${f.type==='email'?'.toLowerCase()':''});`),
  ` r=await fetch(base+'/api/${e.plural}${textF?"?q='+encodeURIComponent(String(v."+textF.col+").slice(0,20).toLowerCase())":''},{headers:H()});const list=await r.json();assert.ok(list.some(x=>x.id===c.id));`,
  ` r=await send(base,'/api/${e.plural}/'+c.id,valid(),'PUT');assert.equal(r.status,200);`,
  ` r=await fetch(base+'/api/${e.plural}/'+c.id,{method:'DELETE',headers:H()});assert.equal(r.status,200);`,
  ` r=await fetch(base+'/api/${e.plural}/'+c.id,{headers:H()});assert.equal(r.status,404);`,"}));",
  `test('rejects invalid ${e.label.toLowerCase()} data with 400',()=>withServer(async base=>{for(const b of [${bad.join(',')}]){const r=await send(base,'/api/${e.plural}',b);assert.equal(r.status,400,JSON.stringify(b))}}));`,
  `test('unknown and malformed ids return 404',()=>withServer(async base=>{for(const id of ['999999999','abc','-1']){const r=await fetch(base+'/api/${e.plural}/'+id,{headers:H()});assert.equal(r.status,404)}}));`,
  `test('server-controlled fields cannot be set by clients',()=>withServer(async base=>{const r=await send(base,'/api/${e.plural}',{...valid(),id:987654321,created_at:'1999-01-01T00:00:00Z'});assert.equal(r.status,201);const c=await r.json();assert.notEqual(String(c.id),'987654321');assert.ok(!String(c.created_at).startsWith('1999'));await fetch(base+'/api/${e.plural}/'+c.id,{method:'DELETE',headers:H()})}));`,""].join('\n');
}
const HEALTH="import test,{after} from 'node:test';import assert from 'node:assert/strict';import {createServer} from '../server/server.mjs';import {pool} from '../server/db.mjs';\nafter(()=>pool.end());\ntest('health reports ok with a live database',async()=>{const s=createServer().listen(0);try{const r=await fetch('http://127.0.0.1:'+s.address().port+'/health');assert.equal(r.status,200);assert.deepEqual(await r.json(),{status:'ok'})}finally{s.close()}});\ntest('unknown API route returns JSON 404',async()=>{const s=createServer().listen(0);try{const r=await fetch('http://127.0.0.1:'+s.address().port+'/api/nope');assert.ok([401,404].includes(r.status))}finally{s.close()}});\n";
function authTest(e,roles){
 const write=roles.includes('staff')?'staff':roles.find(r=>r!=='admin'&&r!=='viewer');
 const body='{'+e.fields.map(f=>f.col+':'+jsSample(f,'Date.now()')).join(',')+'}';
 return ["import test,{after} from 'node:test';import assert from 'node:assert/strict';import {createServer} from '../server/server.mjs';import {pool} from '../server/db.mjs';import {testSession} from '../server/tcl-auth.mjs';",
  "after(()=>pool.end());","async function withServer(fn){const s=createServer().listen(0);try{return await fn('http://127.0.0.1:'+s.address().port)}finally{s.close()}}",
  `test('API requires a session',()=>withServer(async b=>{assert.equal((await fetch(b+'/api/${e.plural}')).status,401)}));`,
  ...(roles.includes('viewer')?[`test('viewer is read-only',()=>withServer(async b=>{const cookie=await testSession('viewer');assert.equal((await fetch(b+'/api/${e.plural}',{headers:{cookie}})).status,200);const r=await fetch(b+'/api/${e.plural}',{method:'POST',headers:{cookie,'content-type':'application/json'},body:JSON.stringify(${body})});assert.equal(r.status,403)}));`]:[]),
  `test('admin can list users${write?'; '+write+' cannot':''}',()=>withServer(async b=>{assert.equal((await fetch(b+'/api/auth/users',{headers:{cookie:await testSession('admin')}})).status,200);${write?`assert.equal((await fetch(b+'/api/auth/users',{headers:{cookie:await testSession(${q(write)})}})).status,403);`:''}}));`,
  "test('wrong password is rejected without revealing whether the email exists',()=>withServer(async b=>{const r=await fetch(b+'/api/auth/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:'nobody@example.test',password:'wrong-password-1'})});assert.equal(r.status,401);assert.match((await r.json()).error,/Email or password is incorrect/)}));",
  `test('cross-origin writes are refused',()=>withServer(async b=>{const cookie=await testSession('admin');const r=await fetch(b+'/api/${e.plural}',{method:'POST',headers:{cookie,origin:'https://evil.example','content-type':'application/json'},body:JSON.stringify(${body})});assert.equal(r.status,403)}));`,""].join('\n');
}
const flowSample=f=>{switch(f.type){case 'email':return "'flow'+stamp+'@example.com'";case 'number':return "'3'";case 'money':return "'12.50'";case 'date':return "'2026-05-01'";case 'time':return "'11:30'";case 'longtext':return "'Created by the browser test'";default:return "'Flow "+f.label+" '+stamp"}};
function entityFlow(e){
 const first=e.fields[0];const steps=[];
 for(const f of e.fields){if(f.type==='boolean')continue;
  if(f.type==='choice'){steps.push(` await page.getByLabel(${q(f.label)},{exact:true}).selectOption(${q(f.options.at(-1))});`);continue}
  if(f===first)steps.push(` await page.getByLabel(${q(f.label)},{exact:true}).fill(name);`);else if(f.required||['email','text'].includes(f.type))steps.push(` await page.getByLabel(${q(f.label)},{exact:true}).fill(${flowSample(f)});`)}
 const nameExpr=first.type==='email'?"'flow'+stamp+'@example.com'":first.type==='number'?"String(stamp%100000)":first.type==='money'?"'12.50'":first.type==='date'?"'2026-05-01'":"'Flow '+stamp";
 return ["export default async function({page,expect}){"," await page.goto('/');",` await page.getByRole('button',{name:${q(e.labelPlural)}}).click();`,
  ` const stamp=Date.now(),name=${nameExpr};`,...steps,` await page.getByRole('button',{name:${q('Add '+e.label.toLowerCase())}}).click();`,
  " await page.getByRole('cell',{name}).first().waitFor();",` expect(await page.getByRole('cell',{name}).first().isVisible(),${q('the new '+e.label.toLowerCase()+' appears in the list')});`,
  " page.once('dialog',d=>d.accept());"," await page.getByRole('row',{name:new RegExp(name.replace(/[.*+?^${}()|[\\]\\\\]/g,'\\\\$&'))}).first().getByRole('button',{name:'Delete'}).click();",
  " await page.getByRole('cell',{name}).first().waitFor({state:'detached'});","}",""].join('\n');
}
function navFlow(ents){
 const e=ents[0];
 return ["export default async function({page,expect}){"," await page.goto('/');"," await page.getByRole('button',{name:'Dashboard'}).click();",
  ` await page.getByText(${q('Total '+e.labelPlural.toLowerCase())}).waitFor();`,` expect(await page.getByText(${q('Total '+e.labelPlural.toLowerCase())}).isVisible(),'dashboard shows the record count');`,
  ...ents.map(x=>` await page.getByRole('button',{name:${q(x.labelPlural)}}).click();\n expect(await page.getByRole('heading',{name:${q(x.labelPlural)}}).isVisible(),${q(x.labelPlural+' page has its heading')});`),"}",""].join('\n');
}
// ------------------------------- Entry point ---------------------------------------------
/** Returns {files, covered, notCovered} or null when the profile has no template. */
export function templateApp(spec,arch){
 if(!TEMPLATE_PROFILES.includes(spec?.profile))return null;
 const ents=model(spec);if(!ents.length)return null;
 const auth=!!spec.auth?.enabled;const roles=spec.auth?.roles||['admin','staff','viewer'];const title=String(spec.title||'App').slice(0,70);
 const desc=String(spec.summary||spec.brief||title).replace(/["<>]/g,'').slice(0,150);
 const out={};const want=(arch?.files||[]).map(f=>f.path);
 const gen={
  'dependencies.json':()=>JSON.stringify({npm:{react:'^19.0.0','react-dom':'^19.0.0',pg:'^8.13.0'}},null,2)+'\n',
  'README.md':()=>`# ${title}\n\nReact + Node.js + PostgreSQL application generated by the TCL Build & Ship template (v${TEMPLATE_VERSION}) and verified by the TCL gates.\n\n${ents.map(e=>`- ${e.labelPlural}: GET/POST /api/${e.plural}, GET/PUT/DELETE /api/${e.plural}/{id} (fields: ${e.fields.map(f=>f.col+' ('+f.type+')').join(', ')})`).join('\n')}\n- Health: GET /health\n${auth?`- Sign-in with roles: ${roles.join(', ')} (platform-provided)\n`:''}`,
  'migrations/001_init.sql':()=>migration(ents),'seeds/001_demo_data.sql':()=>seeds(ents),
  'server/db.mjs':()=>"import pg from 'pg';\nexport const pool=new pg.Pool({connectionString:process.env.DATABASE_URL,max:10});\nexport const query=(text,params)=>pool.query(text,params);\n",
  'server/lib/validation.mjs':()=>validation(ents),'server/server.mjs':()=>server(ents,auth),
  'web/index.html':()=>`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title.replace(/[<>&"]/g,'')}</title><meta name="description" content="${desc}">\n<link rel="stylesheet" href="/tokens.css"><link rel="stylesheet" href="/assets/main.css"><script type="module" src="/assets/main.js"></script></head><body><div id="root"></div></body></html>\n`,
  'web/src/main.jsx':()=>"import {createRoot} from 'react-dom/client';import App from './App.jsx';import './styles.css';\ncreateRoot(document.getElementById('root')).render(<App/>);\n",
  'web/src/api.js':()=>apiJs(ents,auth),'web/src/App.jsx':()=>app(ents,auth,title),'web/src/styles.css':()=>STYLES,
  'web/src/components/Dashboard.jsx':()=>dashboard(ents),'web/src/components/LoginPage.jsx':()=>LOGIN,'web/src/components/UsersPage.jsx':()=>usersPage(roles),
  'tests/health.test.mjs':()=>HEALTH,'tests/auth.test.mjs':()=>authTest(ents[0],roles),'e2e/navigation.e2e.mjs':()=>navFlow(ents)};
 for(const e of ents){gen[`server/routes/${e.plural}.mjs`]=()=>route(e,auth);gen[`web/src/components/${e.Pascal}Page.jsx`]=()=>page(e,auth);gen[`tests/${e.plural}.test.mjs`]=()=>crudTest(e,auth);gen[`e2e/${e.plural}.e2e.mjs`]=()=>entityFlow(e)}
 const notCovered=[];
 for(const p of want){if(gen[p])out[p]=gen[p]();else notCovered.push(p)}
 return {files:out,covered:Object.keys(out),notCovered,entities:ents.map(e=>({name:e.name,fields:e.fields.map(f=>({name:f.col,type:f.type,options:f.options}))}))};
}
export {model as entityModel};
