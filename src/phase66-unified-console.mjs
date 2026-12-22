/** TCL Phase64-66: read-only task routing for one-screen local engineering.
 * No generated code, shell, cloud operation or production write is performed here.
 * The routed plan is advisory; execution still uses the existing authenticated,
 * owner-approved, digest-bound Phase60/63 APIs. */
import {createHash} from 'node:crypto';
const sha=x=>createHash('sha256').update(x).digest('hex');
const error=(reason,code='INVALID_INPUT')=>Object.assign(new Error(reason),{code});
const routes=new Set(['auto','code','website','fullstack']);
const idPattern=/^[a-f0-9]{24}$/;
function clean(input,max,label,minimum=0){
 if(typeof input!=='string'||input.length>max*2)throw error(label+' must be a bounded text field.');
 const value=input.trim();
 if(value.length<minimum||value.length>max||/[\u0000-\u001f\u007f]/.test(value))throw error('Invalid '+label.toLowerCase()+'.');
 return value;
}
const websiteIntent=/\b(website|web site|landing page|portfolio|brochure site|marketing site|homepage)\b/i;
const applicationIntent=/\b(database|postgres|sqlite|api|backend|full[ -]?stack|login|authentication|authenticated|crm|dashboard|admin(istrator)?|software|application|app|system|portal|epr|lims|e[ -]?commerce|shop(?:ping)?|store|check[ -]?out|payment|subscription|cart|registration)\b/i;
/** Actual local models must come from localModels(), never from user claims. */
export function planUnifiedTask(input,installedModels=[]){
 if(!input||typeof input!=='object'||Array.isArray(input))throw error('Expected one local workspace request.');
 const mode=clean(input.mode||'auto',20,'Mode');if(!routes.has(mode))throw error('Unsupported engineering route.');
 const title=clean(input.title,80,'Project title',3);
 const instruction=clean(input.instruction,3200,'Instructions',20);
 const model=clean(input.model||'',120,'Model');
 const projectId=input.projectId===null||input.projectId===undefined||input.projectId===''?null:input.projectId;
 if(projectId!==null&&(typeof projectId!=='string'||!idPattern.test(projectId)))throw error('Invalid encrypted project reference.');
 const models=Array.isArray(installedModels)?installedModels.filter(m=>typeof m==='string'&&!/:cloud$/i.test(m)):[];
 if(model&&(!/^[A-Za-z0-9_.:/-]{2,120}$/.test(model)||/:cloud$/i.test(model)||!models.includes(model)))throw error('Selected model must be registered with local Ollama.','HOLD');
 let route=mode;
 if(mode==='auto'){
  if(projectId)route='code';
  else if(websiteIntent.test(instruction)&&!applicationIntent.test(instruction))route='website';
  else route='code';
 }
 if(projectId&&route!=='code')throw error('Existing coding revisions must use AI Code; template missions create independent candidates.','HOLD');
 const localModelNeeded=route==='code';
 if(localModelNeeded&&!model)throw error('AI source generation needs an installed local coding model. Select one in Tools Marketplace.','HOLD');
 const modeUsed=route==='code'?'local-code':route==='website'?(model?'local-ai-template':'offline-template'):model?'local-ai-prototype':'offline-prototype';
 const warnings=[];
 if(route==='code')warnings.push('AI source is an encrypted review candidate; static HTML only, not a compiled or executed app.');
 if(route==='website')warnings.push('Website Factory produces a verified local template, not unrestricted AI frontend code.');
 if(route==='fullstack')warnings.push('Full-Stack Lab uses a synthetic, limited application contract; not a production database.');
 warnings.push('No Git push, cloud deployment, package installation, original-project overwrite or unrestricted shell access.');
 warnings.push('Manual browser, accessibility, supply-chain, security and deployment acceptance remain outstanding.');
 if(/\b(?:patient|medical records|personal data|credentials|passwords|payment details|production)\b/i.test(instruction))warnings.push('Use synthetic data. Do not include live credentials, personal or clinical records in model prompts.');
 const plan={schema:'TCL_UNIFIED_PLAN_V1',title,instruction,mode,route,modeUsed,model:model||null,projectId,
  status:'READY_FOR_OWNER_APPROVAL',requiresOwnerApproval:true,
  stages:['Validate instructions and installed tools','Create digest-bound plan','Owner approval for one local execution','Generate isolated candidate','Perform existing verification gates','Load embedded preview and evidence'],warnings};
 plan.digest=sha(JSON.stringify(plan));
 return plan;
}
