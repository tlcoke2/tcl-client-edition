/** TCL v0.78.1: local-only multi-language template engine.
 * Human-readable requirements are treated as DATA. No generated program,
 * dependency installer, build hook, or model-produced code is executed.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash,createCipheriv,createDecipheriv} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {zipWebsite} from './phase26-web-platform.mjs';
const hash=(x)=>createHash('sha256').update(x).digest('hex');
const error=(msg,statusCode=409)=>Object.assign(new Error(msg),{statusCode});
const slug=t=>t.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,38)||'local-project';
const esc=t=>t.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
const PY_ENGINES=Object.freeze({
 'python-fastapi':{label:'Python · FastAPI + SQLite',language:'Python',tool:'python',profile:'LOCAL_BACKEND_SCAFFOLD'},
 'python-cli':{label:'Python · CLI / Automation',language:'Python',tool:'python',profile:'LOCAL_AUTOMATION_SCAFFOLD'},
 'go-http':{label:'Go · HTTP service',language:'Go',tool:'go',profile:'LOCAL_HTTP_SCAFFOLD'},
 'rust-cli':{label:'Rust · Cargo CLI',language:'Rust',tool:'cargo',profile:'LOCAL_CLI_SCAFFOLD'},
 'node-typescript':{label:'TypeScript · Node API',language:'TypeScript',tool:'node',profile:'LOCAL_API_SCAFFOLD'}
});
export const STACKS=PY_ENGINES;
const TOOLS=Object.freeze([
 {id:'python',label:'Python 3',command:'python',args:['--version']},
 {id:'python-launcher',label:'Windows Python launcher',command:'py',args:['-3','--version']},
 {id:'uv',label:'uv Python environment manager',command:'uv',args:['--version']},
 {id:'ruff',label:'Ruff Python linter',command:'ruff',args:['--version']},
 {id:'go',label:'Go',command:'go',args:['version']},
 {id:'cargo',label:'Rust Cargo',command:'cargo',args:['--version']},
 {id:'rustfmt',label:'Rust formatter',command:'rustfmt',args:['--version']},
 {id:'node',label:'Node.js',command:'node',args:['--version']},
 {id:'dotnet',label:'.NET SDK',command:'dotnet',args:['--version']},
 {id:'java',label:'Java JDK',command:'java',args:['-version']},
 {id:'docker',label:'Docker CLI',command:'docker',args:['--version']}
]);
export function toolInventory({run=spawnSync}={}){
 return TOOLS.map(x=>{
  const res=run(x.command,x.args,{timeout:2500,encoding:'utf8',windowsHide:true,env:{...process.env, PYTHONNOUSERSITE:'1'},maxBuffer:5000});
  const available=!res.error&&res.status===0;
  return {id:x.id,label:x.label,status:available?'CLI_AVAILABLE':'NOT_DETECTED',version:available?String(res.stdout||res.stderr).trim().split(/\r?\n/)[0].slice(0,130):null,executionVerified:false};
 });
}
export function validateSpec(req){
 if(!req||typeof req!=='object'||Array.isArray(req))throw error('Invalid polyglot request.',400);
 const {title,instruction,stack}=req;
 if(typeof title!=='string'||title.trim().length<3||title.length>70||/[\x00-\x1f]/.test(title))throw error('Project title must contain 3–70 plain characters.',400);
 if(typeof instruction!=='string'||instruction.trim().length<20||instruction.length>2800||/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(instruction))throw error('Describe the application in plain English (20–2800 characters).',400);
 if(!Object.hasOwn(PY_ENGINES,stack))throw error('Choose an approved technology from the catalog.',400);
 return {title:title.trim(),instruction:instruction.trim(),stack};
}
function scaffold(spec){
 const slugName=slug(spec.title),pyName=slugName.replaceAll('-','_'),quoted=JSON.stringify(spec.instruction),title=spec.title,description=spec.instruction;
 let files;
 if(spec.stack==='python-fastapi')files={
 'app/__init__.py':'',
 'app/storage.py':`"""Local SQLite repository. Synthetic data only."""\nimport sqlite3\nfrom pathlib import Path\n\nDB = Path(__file__).resolve().parent.parent / "local_data.sqlite3"\n\ndef init_db(db_path=DB):\n    with sqlite3.connect(db_path) as conn:\n        conn.execute("CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")\n\ndef list_entries(db_path=DB):\n    init_db(db_path)\n    with sqlite3.connect(db_path) as conn:\n        return [{"id": row[0], "name": row[1]} for row in conn.execute("SELECT id, name FROM entries ORDER BY id DESC LIMIT 100")]\n\ndef create_entry(name, db_path=DB):\n    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 120:\n        raise ValueError("Name must contain 1–120 characters")\n    init_db(db_path)\n    with sqlite3.connect(db_path) as conn:\n        cursor = conn.execute("INSERT INTO entries(name) VALUES(?)", (name.strip(),))\n        return int(cursor.lastrowid)\n`,
 'app/main.py':`"""FastAPI local starter. Authentication and production controls NOT IMPLEMENTED."""\nfrom fastapi import FastAPI, HTTPException\nfrom pydantic import BaseModel, Field\nfrom .storage import create_entry, list_entries\n\napp = FastAPI(title=${JSON.stringify(title)}, docs_url="/docs")\nPROJECT_REQUIREMENT = ${quoted}\n\nclass Entry(BaseModel):\n    name: str = Field(min_length=1, max_length=120)\n\n@app.get("/health")\ndef health():\n    return {"status": "ok", "mode": "local-development"}\n\n@app.get("/entries")\ndef entries():\n    return list_entries()\n\n@app.post("/entries", status_code=201)\ndef add_entry(entry: Entry):\n    try:\n        return {"id": create_entry(entry.name)}\n    except ValueError as exc:\n        raise HTTPException(status_code=422, detail=str(exc)) from exc\n`,
 'tests/test_storage.py':`"""Offline standard-library unit tests for the generated SQLite layer."""\nimport tempfile\nimport unittest\nfrom pathlib import Path\nfrom app.storage import create_entry, list_entries\n\nclass StorageTests(unittest.TestCase):\n    def test_round_trip_and_validation(self):\n        with tempfile.TemporaryDirectory() as root:\n            db = Path(root) / "test.sqlite3"\n            self.assertEqual(list_entries(db), [])\n            self.assertEqual(create_entry("Demo", db), 1)\n            self.assertEqual(list_entries(db)[0]["name"], "Demo")\n            with self.assertRaises(ValueError):\n                create_entry("", db)\n\nif __name__ == "__main__":\n    unittest.main()\n`,
 'requirements.txt':'fastapi>=0.115,<1\nuvicorn>=0.30,<1\n',
 'README.md':`# ${title}\n\nPython FastAPI + SQLite **starter**, not a complete custom application.\n\nOriginal requirement (for implementation planning):\n\n${description}\n\n## Windows local instructions\n\n1. Create a venv: \`py -3 -m venv .venv\`\n2. Activate: \`.venv\\Scripts\\activate\`\n3. Review dependencies; install only after approval: \`python -m pip install -r requirements.txt\`\n4. Run tests: \`python -m unittest discover -s tests\`\n5. Serve locally: \`python -m uvicorn app.main:app --host 127.0.0.1 --port 8000\`\n\nNo authentication, RBAC, CSRF, production deployment, migrations, security audit, dependency scan or browser acceptance is included. Python source syntax is verified by the TCL host WITHOUT executing this application.\n`};
 else if(spec.stack==='python-cli')files={
 'app/__init__.py':'',
 'app/main.py':`"""Local Python CLI automation starter. No network or shell calls."""\nimport argparse\nimport json\n\nPROJECT_REQUIREMENT = ${quoted}\n\ndef summarise(value):\n    if not isinstance(value, str) or len(value) > 10000:\n        raise ValueError("Provide at most 10,000 characters")\n    return {"length": len(value), "words": len(value.split()), "preview": value[:120]}\n\ndef main():\n    parser = argparse.ArgumentParser(description=${JSON.stringify(title)})\n    parser.add_argument("text", help="Text to summarise")\n    args = parser.parse_args()\n    print(json.dumps(summarise(args.text), indent=2))\n\nif __name__ == "__main__":\n    main()\n`,
 'tests/test_main.py':`import unittest\nfrom app.main import summarise\n\nclass CliTests(unittest.TestCase):\n    def test_words(self):\n        self.assertEqual(summarise("one two")["words"], 2)\n    def test_long(self):\n        with self.assertRaises(ValueError):\n            summarise("x" * 10001)\n`,
 'README.md':`# ${title}\n\nPython standard-library CLI starter (not a custom implementation).\n\nRequested functionality:\n\n${description}\n\nRun: \`py -3 -m app.main "sample text"\`\nTest: \`py -3 -m unittest discover -s tests\`\n\nExecution and unit tests are NOT performed by the TCL scaffolder.\n`};
 else if(spec.stack==='go-http')files={
 'go.mod':`module example.com/local/${slugName}\n\ngo 1.22\n`,
 'main.go':`package main\n\nimport (\n "encoding/json"\n "log"\n "net/http"\n "time"\n)\n\nfunc main() {\n mux := http.NewServeMux()\n mux.HandleFunc("GET /health",func(w http.ResponseWriter,r *http.Request){\n  w.Header().Set("Content-Type","application/json")\n  _ = json.NewEncoder(w).Encode(map[string]string{"status":"ok","mode":"local-development"})\n })\n srv := &http.Server{Addr:"127.0.0.1:8080",Handler:mux,ReadHeaderTimeout:5*time.Second}\n log.Fatal(srv.ListenAndServe())\n}\n`,
 'README.md':`# ${title}\n\nGo HTTP health-service starter; requirement for further engineering:\n\n${description}\n\nLocal commands after reviewing source: \`go test ./...\`; \`go run .\`\n\nNo authentication, custom domain, runtime test, network sandbox or dependency audit was performed by TCL.\n`};
 else if(spec.stack==='rust-cli')files={
 'Cargo.toml':`[package]\nname = "${pyName}"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n`,
 'src/main.rs':`fn main() {\n    let words = std::env::args().skip(1).collect::<Vec<_>>();\n    println!("Words provided: {}", words.len());\n}\n`,
 'README.md':`# ${title}\n\nRust Cargo CLI starter; requirement for further engineering:\n\n${description}\n\nReview source, then \`cargo test\` and \`cargo run -- sample\`.\n\nNo tests have been executed, and production security is NOT assured.\n`};
 else files={
 'package.json':JSON.stringify({name:slugName,version:'0.1.0',private:true,type:'module',scripts:{start:'node server.mjs',check:'node --check server.mjs'}},null,2)+'\n',
 'server.mjs':`import {createServer} from 'node:http';\nconst PORT=Number(process.env.PORT||8788);\nconst server=createServer((req,res)=>{\n res.setHeader('Content-Type','application/json');\n res.setHeader('Cache-Control','no-store');\n if(req.method==='GET'&&req.url==='/health'){res.writeHead(200);res.end(JSON.stringify({status:'ok',mode:'development'}));return;}\n res.writeHead(404);res.end(JSON.stringify({error:'not-found'}));\n});\nserver.listen(PORT,'127.0.0.1');\n`,
 'README.md':`# ${title}\n\nNode JavaScript API starter (TypeScript frontend generation remains available in Co-Designer).\n\nOriginal requirement:\n\n${description}\n\nReview code and run \`npm run check\`, then \`npm start\`.\n`};
 return files;
}
export function verifyGeneratedFiles(files,stack,{run=spawnSync}={}){
 if(!files||Object.keys(files).length>12)throw error('Too many generated source files.');
 let bytes=0;const checks=[];
 for(const [filename,source] of Object.entries(files)){
  if(!/^(?:[a-zA-Z0-9_.-]+\/)*[a-zA-Z0-9_.-]+$/.test(filename)||filename.includes('..')||typeof source!=='string'||Buffer.byteLength(source)>45_000)throw error('Unsafe scaffold source contract.');
  bytes+=Buffer.byteLength(source);if(bytes>130_000)throw error('Generated source budget exceeded.');
  if(filename.endsWith('.py')){
   // Compile syntax ONLY in an isolated interpreter. This does NOT run the generated source.
   const script='import ast,sys; source=sys.stdin.read(); ast.parse(source, filename="candidate.py"); compile(source,"candidate.py","exec"); print("PYTHON_SYNTAX_PASS")';
   let p=run('python',['-I','-S','-B','-c',script],{input:source,encoding:'utf8',timeout:4000,maxBuffer:10000,windowsHide:true,env:{...process.env,PYTHONNOUSERSITE:'1',PYTHONDONTWRITEBYTECODE:'1'}});
   if(p.error?.code==='ENOENT') p=run('py',['-3','-I','-S','-B','-c',script],{input:source,encoding:'utf8',timeout:4000,maxBuffer:10000,windowsHide:true,env:{...process.env,PYTHONNOUSERSITE:'1',PYTHONDONTWRITEBYTECODE:'1'}});
   if(p.error?.code==='ENOENT'){checks.push({file:filename,stage:'PYTHON_SYNTAX',status:'NOT_TESTED',reason:'Python 3 not detected'});continue;}
   checks.push({file:filename,stage:'PYTHON_SYNTAX',status:p.status===0?'PASS':'HOLD',reason:p.status===0?'Compile-only; module NOT imported or executed':String(p.stderr||p.error||'Syntax gate failed').slice(0,200)});
  } else if(filename.endsWith('.js')||filename.endsWith('.mjs')){
   const p=run(process.execPath,['--check','--input-type=module'],{input:source,encoding:'utf8',timeout:4000,maxBuffer:10000,windowsHide:true,env:{NODE_OPTIONS:''}});
   checks.push({file:filename,stage:'NODE_SYNTAX',status:p.status===0?'PASS':'HOLD',reason:p.status===0?'Syntax only':String(p.stderr||p.error).slice(0,200)});
  }else checks.push({file:filename,stage:'SOURCE_PRESENCE',status:'NOT_TESTED',reason:'Independent parser, build, runtime and tests not run'});
 }
 return {status:checks.some(x=>x.status==='HOLD')?'HOLD':'REVIEW_READY',checks,bytes,files:Object.keys(files).length,scope:stack==='python-fastapi'||stack==='python-cli'?'PYTHON_AST_COMPILE_ONLY':'BOUNDED_SOURCE_ONLY',runtime:'NOT_TESTED',dependencies:'NOT_TESTED',applicationTests:'NOT_TESTED',browser:'NOT_TESTED',security:'NOT_TESTED'};
}
function atomicWrite(file,value){const tmp=file+'.'+randomBytes(4).toString('hex')+'.tmp';fs.writeFileSync(tmp,value,{mode:0o600,flag:'wx'});try{fs.renameSync(tmp,file)}catch(e){fs.rmSync(tmp,{force:true});throw e;}}
export function openPolyglotBuilder(privateDir,{now=()=>Date.now(),run=spawnSync}={}){
 const dir=path.join(privateDir,'polyglot');if(fs.existsSync(dir)&&fs.lstatSync(dir).isSymbolicLink())throw error('Symlinked polyglot storage denied.');fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const keyFile=path.join(dir,'key.bin'),storeFile=path.join(dir,'projects.enc');
 if(!fs.existsSync(keyFile)){if(fs.existsSync(storeFile))throw error('Encrypted store exists but key is missing. Cannot silently reset.');fs.writeFileSync(keyFile,randomBytes(32),{mode:0o600,flag:'wx'});}
 if(fs.lstatSync(keyFile).isSymbolicLink()||(fs.existsSync(storeFile)&&fs.lstatSync(storeFile).isSymbolicLink()))throw error('Symlinked private store denied.');
 const key=fs.readFileSync(keyFile);if(key.length!==32)throw error('Invalid private key length.');
 let currentHash=fs.existsSync(storeFile)?hash(fs.readFileSync(storeFile)):null;
 const check=()=>{if((fs.existsSync(storeFile)?hash(fs.readFileSync(storeFile)):null)!==currentHash)throw error('Encrypted store was altered externally; HOLD.');};
 let records=[];
 if(fs.existsSync(storeFile)){
  const raw=fs.readFileSync(storeFile);try{
   if(raw.length<29||raw.length>3_000_000)throw Error();
   const dec=createDecipheriv('aes-256-gcm',key,raw.subarray(0,12));dec.setAuthTag(raw.subarray(12,28));records=JSON.parse(Buffer.concat([dec.update(raw.subarray(28)),dec.final()]).toString());
   if(!Array.isArray(records)||records.length>25)throw Error();
  }catch{throw error('Encrypted polyglot storage integrity HOLD; existing records preserved.');}
 }
 const save=()=>{check();const plain=Buffer.from(JSON.stringify(records));if(plain.length>2_400_000)throw error('Local encrypted store capacity reached.');const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv),out=Buffer.concat([cipher.update(plain),cipher.final()]);const raw=Buffer.concat([iv,cipher.getAuthTag(),out]);atomicWrite(storeFile,raw);currentHash=hash(raw)};
 const plans=new Map();
 const get=id=>{check();if(!/^[a-f0-9]{24}$/.test(id||''))throw error('Invalid candidate ID.',400);const item=records.find(x=>x.id===id);if(!item)throw error('Candidate not found.',404);if(hash(JSON.stringify(item.files))!==item.filesSha256)throw error('Candidate source integrity HOLD.');return item};
 const summary=i=>({id:i.id,title:i.spec.title,stack:i.spec.stack,createdAt:i.createdAt,status:i.verification.status,sha256:i.filesSha256,checks:i.verification.checks,scope:i.verification.scope});
 function prepare(input){const spec=validateSpec(input),id=randomBytes(12).toString('hex'),expires=now()+300_000,digest=hash(JSON.stringify({id,expires,spec}));plans.set(id,{id,digest,spec,expires});return {id,digest,expiresAt:new Date(expires).toISOString(),spec,limitations:['Starter is a scaffold; not a bespoke completed implementation','No model calls, package installation, generated code execution or deployment','Only Python source syntax can be parsed/compiled when Python is installed','Owner approval required to produce separate review candidate']};}
 function create({id,digest,consent,confirmation}){
  if(consent!==true||confirmation!=='GENERATE LOCAL POLYGLOT STARTER')throw error('Owner approval required.',403);
  const p=plans.get(id);if(!p||p.digest!==digest||p.expires<now())throw error('Plan expired, changed or already executed.');
  check();if(records.length>=20)throw error('Storage limit reached. Export older projects.');plans.delete(id);
  const files=scaffold(p.spec),verification=verifyGeneratedFiles(files,p.spec.stack,{run});
  if(verification.status==='HOLD')throw error('Generated source failed static verification. No candidate committed.');
  const item={id:randomBytes(12).toString('hex'),spec:p.spec,files,filesSha256:hash(JSON.stringify(files)),verification,createdAt:new Date(now()).toISOString()};
  records.push(item);save();return summary(item);
 }
 function list(){check();return records.map(summary).reverse();}
 function source(id){const item=get(id);return {candidate:summary(item),files:item.files};}
 function archive(id){const item=get(id);const manifest={kind:'TCL_POLYGLOT_SOURCE_REVIEW',version:'0.78.1',candidateId:item.id,stack:item.spec.stack,sourceSha256:item.filesSha256,checks:item.verification,limitations:['Build and application tests NOT_TESTED','Generated source must not be used for production without independent review','No model execution or deployment']};
  const buf=zipWebsite({...item.files,'TCL-REVIEW-EVIDENCE.json':JSON.stringify(manifest,null,2)+'\n'});
  return {buffer:buf,sha256:hash(buf),filename:'TCL-'+slug(item.spec.title)+'-'+item.spec.stack+'-review.zip'};
 }
 return {prepare,create,list,source,archive,tools:()=>toolInventory({run}),stacks:()=>Object.entries(STACKS).map(([id,x])=>({id,...x}))};
}
