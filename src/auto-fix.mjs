/**
 * TCL Phase 6: explicitly authorised automatic repair AND application for disposable
 * synthetic Node projects only. This module never executes generated source on the
 * host; generated code runs during preview in the existing offline Docker sandbox.
 *
 * This is NOT a general-purpose self-modifying agent. It intentionally fails closed.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import { repairableFailure, requestRepairProposal, saveProposal, proposalForClient, applyCodeProposal, validateProposal } from './agent.mjs';
import { readPreview, previewProposal, requirePassingPreview, sourceFingerprint } from './phase4.mjs';

const SYNTHETIC_NAME=/^tcl-(?:synthetic|accept|lab)-[a-z0-9-]{2,}$/;
const TEST_FILE=/(?:^|\/)tests?\/(?:[^/]+\/)*[^/]+\.test\.(?:c|m)?js$/;
const PERMITTED_FILE=/^(?:src|tests?)\/[A-Za-z0-9_./-]+\.(?:c|m)?js$/;
const MAX_ROUNDS=2;
// Fail-closed screening for code that should not be silently written, even to a lab.
// Heuristic only: this is not a complete SAST engine.
const AUTO_WRITE_BLOCKED=/(?:\b(?:child_process|execSync|spawnSync|eval|WebSocket|fetch|XMLHttpRequest)\b|\bprocess\s*\.|\bimport\s*\(|\brequire\s*\(|\b(?:node:)?(?:fs|net|http|https|tls|dgram|vm|worker_threads|cluster)\b|\bglobalThis\b|\bDeno\s*\.|\bBun\s*\.)/;
function refuse(message){throw new Error(message)}
export function assertSyntheticAutoFixAllowed(projectPath, initial){
  if(typeof projectPath!=='string'||typeof initial!=='object'||!initial)refuse('Invalid project or proposal.');
  const base=fs.realpathSync.native(projectPath),name=path.basename(base).toLowerCase();
  if(!SYNTHETIC_NAME.test(name))refuse('Automatic file writes are restricted to tcl-synthetic-, tcl-accept-, or tcl-lab- disposable projects.');
  for(let folder=base;;folder=path.dirname(folder)){
    if(fs.existsSync(path.join(folder,'.git')))refuse('Automatic file writes are disabled inside Git repositories. Use review and approval instead.');
    if(folder===path.dirname(folder))break;
  }
  const manifest=JSON.parse(fs.readFileSync(path.join(base,'package.json'),'utf8'));
  if(manifest.name!==name||manifest.private!==true||manifest.type!=='module')refuse('Synthetic workspace requires a matching private Node ES-module project manifest.');
  if(fs.existsSync(path.join(base,'node_modules')) || fs.readdirSync(base).some(n=>n.toLowerCase().startsWith('.env')||['keys','secrets','patient-data','clinical-data','credentials'].includes(n.toLowerCase())))
    refuse('Workspace contains dependencies or possibly sensitive configuration; automatic file writes denied.');
  if(initial.status!=='proposed'||!Array.isArray(initial.changes)||!initial.changes.length)
    refuse('Only an unapplied, saved AI proposal can be automatically repaired.');
  if(initial.risk!=='STANDARD_REVIEW'||(initial.policyAlerts||[]).length)
    refuse('Sensitive or flagged source needs manual approval.');
  for(const change of initial.changes){
    if(!PERMITTED_FILE.test(change.path)||change.path.includes('..')||change.path.split('/').some(x=>x.startsWith('.')))
      refuse('Automatic repair only accepts ordinary Node source files in src/ and tests in test/.');
    if(AUTO_WRITE_BLOCKED.test(change.content))
      refuse('Source requests sensitive execution, process, filesystem, or network capabilities. Manual review required.');
  }
  const tests=initial.changes.filter(c=>TEST_FILE.test(c.path));
  if(!tests.length)refuse('Automatic repair requires a generated Node unit test.');
  // Do not use a limited preview to approve changes when there are unrelated
  // tests in the workspace that have not been run in the isolated preview.
  for(const dir of ['test','tests']){
    const folder=path.join(base,dir);
    if(!fs.existsSync(folder))continue;
    const queue=[folder];
    while(queue.length){
      const d=queue.pop();
      for(const ent of fs.readdirSync(d,{withFileTypes:true})){
        if(ent.isSymbolicLink())refuse('Linked test entry needs manual review.');
        const full=path.join(d,ent.name);
        if(ent.isDirectory()){queue.push(full);continue;}
        const rel=path.relative(base,full).replaceAll('\\','/');
        if(TEST_FILE.test(rel)&&!initial.changes.some(c=>c.path===rel))
          refuse('Other existing tests are outside the verification scope; automatic apply denied.');
      }
    }
  }
  return base;
}
export function testsRemainUnchanged(original,proposed){
  const expected=original.changes.filter(c=>TEST_FILE.test(c.path));
  const actual=proposed.changes.filter(c=>TEST_FILE.test(c.path));
  if(expected.length!==actual.length)return false;
  const digest=text=>createHash('sha256').update(text).digest('hex');
  return expected.every(x=>actual.some(y=>y.path===x.path && y.content===x.content &&
    y.afterSha256===x.afterSha256 && digest(y.content)===y.afterSha256));
}

/** Ignore model attempts to rewrite initial regression tests. Re-validate all final
 * source digests against the original workspace after restoring the locked tests. */
export function freezeRegressionTests(repo,initial,generated){
  const locked=new Map(initial.changes.filter(c=>TEST_FILE.test(c.path)).map(c=>[c.path,c.content]));
  if(!locked.size)refuse('Missing frozen regression tests.');
  const originalPaths=initial.changes.map(c=>c.path).sort();
  const generatedPaths=generated.changes.map(c=>c.path).sort();
  if(JSON.stringify(originalPaths)!==JSON.stringify(generatedPaths))refuse('AI attempted to expand or change the file scope. No source applied.');
  const rewritten=generated.changes.map(c=>({path:c.path,reason:c.reason,
    content:locked.has(c.path)?locked.get(c.path):c.content}));
  const protectedProposal=validateProposal(repo,{summary:generated.summary,changes:rewritten});
  for(const key of ['model','repairRootId','repairParentId','repairRound','originalInstructions'])
    protectedProposal[key]=generated[key];
  if(!testsRemainUnchanged(initial,protectedProposal))refuse('Frozen test verification failed.');
  return {proposal:protectedProposal,discardedTestChanges:generated.changes.some(c=>locked.has(c.path)&&c.content!==locked.get(c.path))};
}
function safeStatus(status,reason,history,latestProposal){
  return {status,reason,history,latestProposal:latestProposal?proposalForClient(latestProposal):null,applied:false};
}
/**
 * The caller MUST validate authenticated user consent, trusted root, proposal-project
 * association, initial signed preview anchor, and exclusive engineering task lock.
 * Injected operations make this independently testable without Docker/Ollama.
 */
export async function runSyntheticAutoFix({repo,initial,proposalDir,backupDir,workDir,reportDir,audit,progress=()=>{},
  repair=requestRepairProposal,preview=previewProposal,read=readPreview,gate=requirePassingPreview,apply=applyCodeProposal}){
  assertSyntheticAutoFixAllowed(repo,initial);
  if(!audit.verify().ok)refuse('Security audit log integrity HOLD. No source changed.');
  let previous=initial;
  const history=[];
  let failed=read(reportDir,initial.id);
  if(!repairableFailure(failed))refuse('Start with a failed offline Node syntax/unit test preview; other HOLD conditions require investigation.');
  if(!audit.hasAnchor('ai.isolated_preview',initial.id,failed.reportSha256))refuse('Initial preview lacks a verified audit anchor.');
  if(sourceFingerprint(repo)!==failed.sourceFingerprint)refuse('Source snapshot changed since failed preview; generate a new preview.');
  if(Number(initial.repairRound||0)!==0)refuse('Start a fresh automatic repair from the original proposal.');
  for(let round=1;round<=MAX_ROUNDS;round++){
    progress({round,step:`Generating repair ${round}/${MAX_ROUNDS} using local Ollama`,latestProposalId:previous.id});
    const generated=await repair({repo,previous,report:failed,
      onProgress:message=>progress({round,step:message,latestProposalId:previous.id})});
    const protectedResult=freezeRegressionTests(repo,initial,generated);
    const next=protectedResult.proposal;
    next.projectId=initial.projectId;next.projectPath=initial.projectPath;next.model=initial.model;
    if(protectedResult.discardedTestChanges)
      audit.record('ai.auto_fix_tests_locked',{rootId:initial.id,round,action:'DISCARDED_MODEL_TEST_EDITS'});
    if(next.risk!=='STANDARD_REVIEW'||(next.policyAlerts||[]).length){
      return safeStatus('HOLD_REVIEW_REQUIRED','AI proposed a sensitive or flagged change. Nothing applied.',history,previous);
    }
    // Critical guard against "fixing" a failure by deleting or weakening its test.
    if(!testsRemainUnchanged(initial,next)){
      audit.record('ai.auto_fix_stopped',{rootId:initial.id,round,reason:'TEST_MODIFICATION_PROPOSED'});
      return safeStatus('HOLD_TEST_CHANGED','AI attempted to alter a regression test. Review manually; nothing applied.',history,previous);
    }
    assertSyntheticAutoFixAllowed(repo,next);
    if(sourceFingerprint(repo)!==failed.sourceFingerprint)refuse('Local source changed during automatic repair. Nothing applied.');
    saveProposal(proposalDir,next);
    audit.record('ai.auto_fix_proposed',{proposalId:next.id,parentId:previous.id,round,projectId:initial.projectId});
    progress({round,step:`Offline Docker verification ${round}/${MAX_ROUNDS}`,latestProposalId:next.id});
    const checked=await preview({repo,proposal:next,workDir,reportDir});
    audit.record('ai.isolated_preview',{proposalId:next.id,reportSha256:checked.reportSha256,status:checked.status});
    history.push({round,proposalId:next.id,status:checked.status,disposition:checked.disposition,reportSha256:checked.reportSha256});
    if(checked.status==='passed'){
      progress({round,step:'Checking integrity, then applying verified source to disposable project',latestProposalId:next.id});
      if(!audit.verify().ok)refuse('Audit integrity changed before file application.');
      // Recheck every invariant immediately before write. Fail closed if anything changed.
      assertSyntheticAutoFixAllowed(repo,next);
      const passed=gate(repo,next,reportDir,report=>audit.hasAnchor('ai.isolated_preview',next.id,report.reportSha256));
      const result=apply(repo,proposalDir,backupDir,next.id,'APPLY '+next.id.slice(0,8));
      audit.record('ai.auto_fix_applied',{rootId:initial.id,proposalId:next.id,round,projectId:initial.projectId,files:result.changed.length,previewSha256:passed.reportSha256});
      progress({round,step:'Verified repair applied locally. No host execution, Git operation or deployment.',latestProposalId:next.id});
      return {status:'APPLIED_VERIFIED',reason:'Only approved disposable synthetic source files were written after passing isolated Docker verification.',
        applied:true,history,latestProposal:{...proposalForClient(next),status:'applied'},outcome:result};
    }
    if(!repairableFailure(checked)){
      audit.record('ai.auto_fix_stopped',{rootId:initial.id,round,reason:checked.disposition});
      return safeStatus('HOLD_REVIEW_REQUIRED',`Sandbox reported ${checked.disposition}; no source applied.`,history,next);
    }
    previous=next;failed=checked;
  }
  audit.record('ai.auto_fix_stopped',{rootId:initial.id,round:MAX_ROUNDS,reason:'REPAIR_LIMIT'});
  return safeStatus('HOLD_REPAIR_LIMIT','Both repair attempts failed their offline tests. No source applied.',history,previous);
}
