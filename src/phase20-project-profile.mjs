/** Phase 20: bounded framework/TypeScript detection, entirely read-only.
 * It is a diagnostic, not an endorsement to execute npm scripts or AI code.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {enforceTrustedRoot} from './core.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const IGNORED=new Set(['.git','.private','.backups','node_modules','.next','build','dist','coverage','.cache','out','vendor','data','uploads','patients','patient-data','clinical-data','secrets','credentials','logs','artifacts','tmp','temp','backups']);
const SCRIPT_NAMES=['test','test:unit','typecheck','check','build','lint'];
const SOURCE=/\.(?:js|mjs|cjs|jsx|ts|mts|cts|tsx)$/i;
const TEST=/(?:^|\/)(?:test|tests|__tests__)\/[^/]+\.(?:test|spec)\.(?:js|jsx|mjs|cjs|ts|tsx)$|(?:^|\/)[^/]+\.(?:test|spec)\.(?:js|jsx|mjs|cjs|ts|tsx)$/i;
const MAX_MANIFEST_BYTES=64_000, MAX_FILES=750, MAX_DEPTH=7;
function readSafeManifest(root,name){
 const p=path.join(root,name);if(!fs.existsSync(p))return {exists:false};
 const st=fs.lstatSync(p);if(st.isSymbolicLink()||!st.isFile()||st.size>MAX_MANIFEST_BYTES)throw Error('Manifest is linked, too large, or not a regular file: '+name);
 const bytes=fs.readFileSync(p);if(bytes.includes(0))throw Error('Manifest contains binary data: '+name);
 const content=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
 const parsed=JSON.parse(content);
 if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))throw Error('Invalid JSON object in '+name);
 return {exists:true,parsed,sha256:sha(bytes)};
}
function safeRootEntry(root,name){const p=path.join(root,name);if(!fs.existsSync(p))return false;const st=fs.lstatSync(p);return st.isFile()&&!st.isSymbolicLink();}
function collect(root){const found=[],stats={sourceFiles:0,testFiles:0,typescriptFiles:0,reactComponents:0,otherJavascriptFiles:0,filesInspected:0,truncated:false,linkedPathsIgnored:0};
 function walk(where,depth){if(depth>MAX_DEPTH){stats.truncated=true;return;}
  let items;try{items=fs.readdirSync(where,{withFileTypes:true})}catch{stats.truncated=true;return}
  for(const ent of items){if(stats.filesInspected>=MAX_FILES){stats.truncated=true;return}
   stats.filesInspected++;
   if(ent.isSymbolicLink()){stats.linkedPathsIgnored++;continue}
   const full=path.join(where,ent.name),relative=path.relative(root,full).replaceAll('\\','/');
   if(ent.isDirectory()){if(IGNORED.has(ent.name.toLowerCase())||ent.name.startsWith('.')||!/^[\w .()@+\-]+$/.test(ent.name))continue;walk(full,depth+1);continue}
   if(!ent.isFile()||!SOURCE.test(ent.name))continue;
   const st=fs.lstatSync(full);if(st.isSymbolicLink()||!st.isFile()){stats.linkedPathsIgnored++;continue}
   stats.sourceFiles++;
   if(TEST.test(relative))stats.testFiles++;
   if(/\.(?:ts|tsx|mts|cts)$/i.test(relative))stats.typescriptFiles++;
   if(/\.(?:tsx|jsx)$/i.test(relative))stats.reactComponents++;
   if(/\.(?:js|mjs|cjs)$/i.test(relative))stats.otherJavascriptFiles++;
   if(found.length<12)found.push(relative);
  }
 }
 walk(root,0);return {stats,examples:found};
}
/** Returns only safe metadata; does not return raw scripts or dependency values. */
export function inspectApplicationStack(projectPath,roots){
 const root=enforceTrustedRoot(projectPath,roots),warnings=[],flags=[];
 let pkg;try{pkg=readSafeManifest(root,'package.json')}catch(e){return {readyForExistingMission:false,framework:'UNKNOWN',support:'INSPECTION_ONLY',checks:[{status:'HOLD',name:'package.json',detail:String(e.message||e).slice(0,220)}],notice:'Read-only inspection only. No scripts, dependencies, model calls or source executed.'}}
 const manifest=pkg.exists?pkg.parsed:{};
 const deps={...(manifest.dependencies&&typeof manifest.dependencies==='object'&&!Array.isArray(manifest.dependencies)?manifest.dependencies:{}),...(manifest.devDependencies&&typeof manifest.devDependencies==='object'&&!Array.isArray(manifest.devDependencies)?manifest.devDependencies:{})};
 const ts=typeof deps.typescript==='string',react=typeof deps.react==='string'||typeof deps['react-dom']==='string',next=typeof deps.next==='string',vite=typeof deps.vite==='string',vitest=typeof deps.vitest==='string';
 const files=collect(root),{stats}=files;
 const framework=next?'Next.js':react&&vite?'React + Vite':react?'React':vite?'Vite':stats.typescriptFiles?'TypeScript':pkg.exists?'Node.js/JavaScript':'Unidentified JavaScript project';
 const typescript=ts||stats.typescriptFiles>0;
 const lockfiles=['package-lock.json','pnpm-lock.yaml','yarn.lock','bun.lock','bun.lockb'].filter(name=>safeRootEntry(root,name));
 const tsconfig=safeRootEntry(root,'tsconfig.json');
 const scripts=manifest.scripts&&typeof manifest.scripts==='object'&&!Array.isArray(manifest.scripts)?manifest.scripts:{};
 const scriptInventory=SCRIPT_NAMES.filter(name=>typeof scripts[name]==='string').map(name=>{
  const value=scripts[name].trim();const unsafe=/(?:&&|\|\||[;|<>`]|\$\(|\b(?:curl|wget|powershell|Invoke-WebRequest|install|deploy|publish)\b|https?:\/\/)/i.test(value);
  return {name,reviewRequired:true,appearsToHaveShellOrNetworkOps:unsafe,notice:'Recorded but not executed; scripts can invoke arbitrary code even without a suspicious pattern.'};
 });
 const hasAdvanced=react||next||vite||typescript||stats.reactComponents>0;
 const support=hasAdvanced?'FRAMEWORK_INSPECTION_ONLY':'BOUNDED_NODE_JS_MISSION_ONLY';
 if(stats.truncated)warnings.push('File inventory exceeded safe depth, count or read permissions. Results may be incomplete.');
 if(stats.linkedPathsIgnored)warnings.push('Linked paths ignored.');
 if(typescript&&!tsconfig)warnings.push('TypeScript source found but no regular root tsconfig.json was detected.');
 if((react||typescript||vite)&&!lockfiles.length)warnings.push('No recognised dependency lockfile: deterministic dependency verification is not yet possible.');
 if(scriptInventory.some(s=>s.appearsToHaveShellOrNetworkOps))warnings.push('One or more script definitions require particular manual scrutiny; no scripts were executed.');
 if(hasAdvanced)warnings.push('Current Mission Desk cannot verify React/TypeScript builds or dependency installation; JavaScript Node-only lab remains the supported automated changed-code scope.');
 return {framework,typescript,react,reactBuildTool:next?'Next.js':vite?'Vite':null,
  support,readyForExistingMission:!hasAdvanced&&stats.otherJavascriptFiles>0&&stats.testFiles>0&&!stats.truncated,
  stackSignals:{react,next,vite,typescriptPackage:ts,vitest},
  dependencyManifest:{exists:pkg.exists,sha256:pkg.sha256||null,lockfiles,tsconfig},
  source:stats,exampleSourcePaths:files.examples,scripts:scriptInventory,warnings,
  nextAction:hasAdvanced?'Framework detected. Review configuration and lockfile. DO NOT run current Node-only autonomous code mission against React/TypeScript; full offline dependency/build sandbox is a separate future acceptance gate.':'Use Mission Readiness to check installed local AI, safe Node source, original Node unit tests and cached Docker before requesting modifications.',
  notice:'READ-ONLY PROJECT METADATA. Not a dependency audit, static analysis proof, passing test, complete repository census or authorisation to run npm scripts. No original files changed.'};
}
