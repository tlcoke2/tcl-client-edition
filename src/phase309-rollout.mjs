/** TCL v0.318.0 — Phases 311–312: organisation rollout evaluation gate.
 *
 * Before Shield's DEFENSIVE monitoring is rolled out to other machines on a company or organisation
 * network, the owner works through a documented evaluation. This does not attack the network — it
 * records the safeguards that must be in place (written authorization from the network owner, a
 * change window, backups, a rollback plan, data-handling rules, named approver and scope) and will
 * only mark the rollout "ready" when every required safeguard is confirmed. Each evaluation is kept
 * as a dated, owner-signed record that can be exported for sign-off.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';
const hold=(m,statusCode=409)=>Object.assign(new Error(m),{statusCode});
const clip=(s,n)=>String(s??'').replace(/[\u0000-\u001f\u007f]/g,' ').slice(0,n);

export const ROLLOUT_QUESTIONS=Object.freeze([
 {id:'authorized',required:true,q:'Do you have written authorization from the owner of this network to deploy and run Shield on its machines?',why:'Running security software across machines you do not personally own needs the network owner\'s permission in writing.'},
 {id:'approver',required:true,kind:'text',q:'Who signed off on this rollout (name and role)?',why:'Every rollout has a named, accountable approver.'},
 {id:'scope',required:true,kind:'text',q:'Which machines or groups are in scope, and which are explicitly out of scope?',why:'A clear boundary stops the rollout spreading to systems it should not touch.'},
 {id:'defensive-only',required:true,q:'Do you understand that this deploys Shield\'s read-only monitoring and defences only — not attacks against the network?',why:'The Attack Lab stays on the Workbench; rollout never attacks other machines.'},
 {id:'backups',required:true,q:'Are current, tested backups in place for the machines in scope?',why:'So any change can be undone safely.'},
 {id:'change-window',required:true,kind:'text',q:'When is the agreed change window for the rollout?',why:'Changes to shared systems happen in an agreed window, not ad hoc.'},
 {id:'rollback',required:true,q:'Is there a rollback plan if a machine misbehaves after Shield is installed?',why:'You can return any machine to its previous state.'},
 {id:'data-handling',required:true,q:'Will alert data and logs be kept on systems the organisation controls, under its data-handling rules?',why:'Security logs can contain sensitive information and must stay within the organisation\'s control.'},
 {id:'pilot',required:false,q:'Will you pilot on a small group before the full rollout?',why:'A pilot catches problems before they affect everyone (recommended, not required).'},
 {id:'review-date',required:false,kind:'text',q:'When will you review the rollout after it is live?',why:'A review date keeps the deployment accountable over time.'},
]);

/** Evaluates captured answers. yes/no questions expect true; text questions expect a non-empty string. */
export function evaluateRollout(answers={}){
 const items=ROLLOUT_QUESTIONS.map(q=>{const a=answers[q.id];
  const ok=q.kind==='text'?!!String(a||'').trim():a===true;
  return {id:q.id,required:q.required,question:q.q,why:q.why,kind:q.kind||'yesno',answer:q.kind==='text'?clip(a,300):!!a,ok}});
 const blockers=items.filter(i=>i.required&&!i.ok);
 const warnings=items.filter(i=>!i.required&&!i.ok);
 return {ready:blockers.length===0,blockers:blockers.map(b=>({id:b.id,question:b.question,why:b.why})),
  warnings:warnings.map(w=>({id:w.id,question:w.question})),items,
  verdict:blockers.length?'BLOCKED — complete the required safeguards first':warnings.length?'READY (with recommendations outstanding)':'READY'};
}

export function openRolloutGate({privateDir,now=()=>Date.now(),audit=()=>{},version=''}={}){
 const dir=path.join(privateDir,'shield');fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const file=path.join(dir,'rollout.json');
 const read=()=>{try{return JSON.parse(fs.readFileSync(file,'utf8'))}catch{return {records:[]}}};
 function state(){const s=read();return {questions:ROLLOUT_QUESTIONS,last:s.records[0]||null,count:s.records.length}}
 function evaluate({answers,by='owner'}={}){
  const result=evaluateRollout(answers||{});
  const record={id:'roll-'+randomBytes(5).toString('hex'),at:new Date(now()).toISOString(),by:clip(by,40),version,ready:result.ready,verdict:result.verdict,
   items:result.items.map(i=>({id:i.id,ok:i.ok,answer:i.answer}))};
  record.evidenceHash=createHash('sha256').update(JSON.stringify(record.items)+record.at+record.by).digest('hex').slice(0,16);
  const s=read();s.records.unshift(record);s.records=s.records.slice(0,30);writeFileAtomic(file,JSON.stringify(s,null,2));
  audit('shield.rollout_evaluated',{id:record.id,ready:record.ready});
  return {...result,record};
 }
 function exportRecord(id){const r=read().records.find(x=>x.id===id)||read().records[0];if(!r)throw hold('No rollout evaluation has been recorded yet.',404);
  return {kind:'TCL_SHIELD_ROLLOUT_AUTHORIZATION',generatedAt:new Date(now()).toISOString(),version,record:r,questions:ROLLOUT_QUESTIONS}}
 return {state,evaluate,exportRecord};
}
