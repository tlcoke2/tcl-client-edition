import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { detectTecEpr, TEC_BACKEND_TESTS, TEC_FRONTEND_TESTS } from './core.mjs';

const EXCLUDE = new Set(['.git','.private','node_modules','dist','build','coverage','.next','out','.cache','uploads','backups','tmp','temp','logs','artifacts','evidence','.venv','vendor']);
const MAX_ENTRIES = 3500;
const MAX_DEPTH = 8;

/** Read-only source filename inventory. Does not inspect .env, credentials or patient records. */
export function inventorySource(repo) {
  const root = fs.realpathSync.native(repo);
  const files = [];
  let entries = 0, truncated = false;
  function visit(folder, depth) {
    if (entries >= MAX_ENTRIES) { truncated = true; return; }
    if (depth > MAX_DEPTH) { truncated = true; return; }
    let list;
    try { list = fs.readdirSync(folder,{withFileTypes:true}); } catch { return; }
    for(const item of list) {
      if (++entries > MAX_ENTRIES) { truncated = true; return; }
      if (item.isSymbolicLink() || EXCLUDE.has(item.name.toLowerCase())) continue;
      const abs=path.join(folder,item.name);
      if (item.isDirectory()) visit(abs,depth+1);
      else if (item.isFile() && /\.(?:js|jsx|cjs|mjs|ts|tsx|json|sql)$/.test(item.name) && !item.name.startsWith('.')) {
        files.push(path.relative(root,abs).replace(/\\/g,'/'));
      }
      if (entries >= MAX_ENTRIES) {truncated=true;return;}
    }
  }
  visit(root,0);
  return { files:files.sort(), inspectedEntries:entries, truncated };
}

const backendSignals = [
  {key:'authentication',description:'Authentication and licence middleware source files',find:[/src\/middleware\/auth\./i,/src\/middleware\/checkLicense\./i]},
  {key:'users',description:'Staff management source files',find:[/src\/modules\/user\//i]},
  {key:'patients',description:'Patient module source files',find:[/src\/modules\/patient\//i,/src\/.*patient.*route/i]},
  {key:'appointments',description:'Appointment or scheduling source files',find:[/src\/modules\/appointment/i,/src\/.*appointment.*route/i]},
  {key:'calendar',description:'Calendar or availability source files',find:[/src\/modules\/availability/i,/src\/.*calendar/i]},
  {key:'laboratory',description:'LIMS or laboratory source files',find:[/src\/shared\/lims/i,/src\/modules\/lab\//i,/src\/modules\/specimen\//i]},
  {key:'passwordReset',description:'Password or credential reset filenames',find:[/password.?reset/i,/reset.?password/i]},
];
const frontendSignals = [
  {key:'staffUI',description:'Staff management components/services',find:[/src\/.*user/i]},
  {key:'patientUI',description:'Patient components/routes',find:[/src\/.*patient/i]},
  {key:'appointmentUI',description:'Appointment booking components/routes',find:[/src\/.*appointment/i]},
  {key:'calendarUI',description:'Calendar components/routes',find:[/src\/.*calendar/i]},
  {key:'resetUI',description:'Password reset components/routes',find:[/src\/.*reset.*password/i,/src\/.*password.*reset/i]},
  {key:'roleDashboard',description:'Role-specific dashboard filenames',find:[/src\/.*(doctor|nurse|reception).*dashboard/i]},
];
export function auditTecProject(repo) {
  const pkg = JSON.parse(fs.readFileSync(path.join(repo,'package.json'),'utf8'));
  const kind=detectTecEpr(repo,pkg);
  if(!kind) throw new Error('Not a recognised TEC EPR repository.');
  const inventory=inventorySource(repo);
  const required=(kind==='backend'?TEC_BACKEND_TESTS:TEC_FRONTEND_TESTS).map(f=>`test/${f}`);
  const tests=required.map(f=>({file:f,present:inventory.files.includes(f)}));
  const signals=(kind==='backend'?backendSignals:frontendSignals).map(x=>({
    key:x.key, description:x.description,
    status: x.find.some(r=>inventory.files.some(p=>r.test(p)))?'FILE_PRESENT':'NOT_OBSERVED',
    note:'Filename inventory only. Does not establish that the feature works or the permission is correct.'
  }));
  const acceptance = [
    {id:'ROLE_ACCESS', name:'Doctor, nurse, reception and admin authorised access to assigned modules',status:'NOT_RUN'},
    {id:'PATIENT_CREATE_EDIT',name:'Create and edit patients with permission and facility isolation',status:'NOT_RUN'},
    {id:'APPOINTMENT_CALENDAR',name:'Appointment create, booking and calendar views for each role',status:'NOT_RUN'},
    {id:'PASSWORD_RESET',name:'User management password reset with audit and access controls',status:'NOT_RUN'},
    {id:'TENANT_ISOLATION',name:'Cross-facility clinical records and permissions isolation',status:'NOT_RUN'},
    {id:'LAB_RESULT_GUARDS',name:'Verified laboratory results and specimen lifecycle invariants',status:'NOT_RUN'},
  ];
  const report={kind:'TEC_EPR_SOURCE_INVENTORY',schema:1,repositoryType:kind,projectName:pkg.name||null,
    generatedAt:new Date().toISOString(),inspectedEntries:inventory.inspectedEntries,truncated:inventory.truncated,
    tests,signals,clinicalAcceptance:acceptance,
    readiness:'REQUIRES_SYNTHETIC_FUNCTIONAL_UAT',
    cautions:['Source presence is not proof of functionality, authorisation or regulatory compliance.',
      'This inventory does not connect to a live server, database or patient records.',
      'Missing files should be reviewed; a custom application layout can produce NOT_OBSERVED.']};
  report.evidenceSha256=createHash('sha256').update(JSON.stringify(report)).digest('hex');
  return report;
}
