/** TCL v0.210.1 — deterministic platform fixes applied before any model repair.
 * Small models often break mechanical rules (they list Node built-ins in dependencies.json,
 * forget to declare an approved package, or skip the browser flow). These are fixed here,
 * instantly and the same way every time, so slow local models are only asked to fix real
 * logic problems. Every change is logged; nothing is silently "passed".
 */
import {builtinModules} from 'node:module';
export const NODE_BUILTINS=new Set(builtinModules.filter(m=>!m.startsWith('_')).map(m=>m.replace(/^node:/,'').split('/')[0]));
export const isNodeBuiltin=spec=>{const s=String(spec||'');if(s.startsWith('node:'))return true;return NODE_BUILTINS.has(s.split('/')[0])};
/** Conservative default ranges for approved packages a model used without declaring. */
export const DEFAULT_RANGES=Object.freeze({react:'^19.0.0','react-dom':'^19.0.0','react-router-dom':'^7.0.0',pg:'^8.13.0',zod:'^3.23.0',bcryptjs:'^2.4.3',jose:'^5.9.0',
 'date-fns':'^4.1.0',dayjs:'^1.11.13',clsx:'^2.1.1',uuid:'^11.0.0',nanoid:'^5.0.9',marked:'^15.0.0',dompurify:'^3.2.0','chart.js':'^4.4.0','react-chartjs-2':'^5.2.0',
 'lucide-react':'^0.460.0','@tanstack/react-query':'^5.60.0',validator:'^13.12.0'});
export const SMOKE_FLOW=`// Platform-generated baseline browser flow (added because the generated app had none).
export default async function({page,expect}){
 await page.goto('/');
 await page.locator('#root *').first().waitFor();
 expect(await page.locator('#root').isVisible(),'the app renders into #root');
 const text=(await page.locator('body').innerText()).trim();
 expect(text.length>0,'the first page shows content');
}
`;
const importRe=/\bfrom\s+['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]|^\s*import\s+['"]([^'"]+)['"]/gm;
const pkgOf=s=>s.startsWith('@')?s.split('/').slice(0,2).join('/'):s.split('/')[0];

/**
 * @returns {{files:object, changes:string[]}} — files is a new object when anything changed.
 */
export function autoFixFiles(files,{profileRuntime='node',allow=[],addSmokeFlow=false}={}){
 if(profileRuntime!=='node')return {files,changes:[]};
 const out={...files};const changes=[];
 let deps=null;try{deps=JSON.parse(out['dependencies.json']||'{}')}catch{return {files,changes}}
 if(!deps||typeof deps!=='object')return {files,changes};
 deps.npm=deps.npm&&typeof deps.npm==='object'&&!Array.isArray(deps.npm)?deps.npm:{};
 let depsChanged=false;
 for(const name of Object.keys(deps.npm))if(isNodeBuiltin(name)){delete deps.npm[name];depsChanged=true;changes.push('removed Node built-in "'+name+'" from dependencies.json (built-ins need no install)')}
 const used=new Set();
 for(const [n,c] of Object.entries(out)){if(!/\.(m?js|jsx)$/.test(n))continue;for(const m of String(c).matchAll(importRe)){const s=m[1]||m[2]||m[3];if(!s||s.startsWith('.')||isNodeBuiltin(s))continue;used.add(pkgOf(s))}}
 for(const p of [...used].sort())if(!deps.npm[p]&&allow.includes(p)&&DEFAULT_RANGES[p]){deps.npm[p]=DEFAULT_RANGES[p];depsChanged=true;changes.push('declared approved package '+p+'@'+DEFAULT_RANGES[p]+' in dependencies.json (it was imported but not listed)')}
 if(depsChanged)out['dependencies.json']=JSON.stringify(deps,null,2)+'\n';
 if(addSmokeFlow&&!Object.keys(out).some(n=>/^e2e\/[^/]+\.e2e\.mjs$/.test(n))){out['e2e/smoke.e2e.mjs']=SMOKE_FLOW;changes.push('added a baseline browser flow e2e/smoke.e2e.mjs (the app had none)')}
 return {files:changes.length?out:files,changes};
}
