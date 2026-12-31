/** TCL v0.738.0 — Phases 727–738 (R49): scan history, re-scan diffs, and scheduled change alerts.
 *
 * Every scan is fingerprinted (grade + the set of failing check ids) and stored per org+target. A re-scan is
 * then diffed against the previous one so the client sees exactly what they FIXED and what's NEW — the point
 * of a "re-scan after fix". A scheduled runner re-scans each verified+entitled domain on an interval and raises
 * an alert whenever something regresses (a new failing check, or a dropped grade). Node builtins only.
 */
import fs from 'node:fs';import path from 'node:path';
import {writeFileAtomic} from './phase208-reliability.mjs';

const GRADE_RANK={A:4,B:3,C:2,D:1,F:0};
const clip=(s,n)=>String(s==null?'':s).replace(/\s+/g,' ').trim().slice(0,n);

/** Reduce any scan result to {grade, failing:[ids]}. Handles site (sections or flat checks), exposure, and code. */
export function scanFingerprint(out){
 const failing=new Set();let grade=out&&out.grade||null;
 const take=checks=>{for(const c of (checks||[]))if(c&&c.status&&c.status!=='ok'&&c.id)failing.add(String(c.id));};
 if(out&&Array.isArray(out.sections))for(const s of out.sections)take(s.checks);
 else if(out&&Array.isArray(out.checks))take(out.checks);
 if(out&&out.kind==='code'&&Array.isArray(out.findings))for(const f of out.findings)if(f&&f.id)failing.add('code:'+f.id);
 return {grade,failing:[...failing].sort()};
}

/** Compare two fingerprints. resolved = were-failing-now-not; added = new failures; plus grade movement. */
export function diffScans(prev,curr){
 const pf=new Set((prev&&prev.failing)||[]),cf=new Set((curr&&curr.failing)||[]);
 const resolved=[...pf].filter(x=>!cf.has(x)).sort();
 const added=[...cf].filter(x=>!pf.has(x)).sort();
 const prevGrade=prev&&prev.grade||null,grade=curr&&curr.grade||null;
 const gradeDropped=prevGrade!=null&&grade!=null&&(GRADE_RANK[grade]??9)<(GRADE_RANK[prevGrade]??9);
 return {first:!prev,resolved,added,unchanged:[...cf].filter(x=>pf.has(x)).length,prevGrade,grade,gradeDropped,
  regressed:added.length>0||gradeDropped,improved:resolved.length>0&&added.length===0};
}

const keyOf=(org,target)=>String(org||'default')+'|'+String(target||'');

/** Stable per-target key from a scan result: hostname + kind, so client and scheduled scans of the same site line up. */
export function targetOf(out,fallback=''){
 let host=fallback;try{host=new URL(out.url).hostname;}catch{}
 return String(host||fallback).toLowerCase()+':'+String((out&&out.kind)||'site');
}

/** Persisted per-(org,target) scan history + per-org change alerts. */
export function createScanHistory(dir,{keep=20,maxAlerts=50,now=()=>Date.now()}={}){
 fs.mkdirSync(dir,{recursive:true});
 const histFile=path.join(dir,'history.json'),alertFile=path.join(dir,'alerts.json');
 const load=(f,d)=>{try{const v=JSON.parse(fs.readFileSync(f,'utf8'));return v??d}catch{return d}};
 const save=(f,v)=>writeFileAtomic(f,JSON.stringify(v));
 return {
  last(org,target){const h=load(histFile,{})[keyOf(org,target)];return (h&&h.length)?h[h.length-1]:null;},
  /** Record a scan and return the diff against the previous one for this target. */
  record(org,target,out){
   const all=load(histFile,{}),k=keyOf(org,target);const arr=all[k]||[];
   const prev=arr.length?arr[arr.length-1]:null;
   const fp=scanFingerprint(out);const entry={at:new Date(now()).toISOString(),grade:fp.grade,failing:fp.failing,kind:out&&out.kind||'site'};
   arr.push(entry);all[k]=arr.slice(-keep);save(histFile,all);
   return diffScans(prev,fp);
  },
  history(org,target){return load(histFile,{})[keyOf(org,target)]||[];},
  addAlert(org,alert){const all=load(alertFile,{}),o=all[String(org)]||[];
   o.unshift({at:new Date(now()).toISOString(),target:clip(alert.target,120),summary:clip(alert.summary,300),added:(alert.added||[]).slice(0,20),gradeDropped:!!alert.gradeDropped,read:false});
   all[String(org)]=o.slice(0,maxAlerts);save(alertFile,all);},
  alerts(org){return load(alertFile,{})[String(org)]||[];},
  markRead(org){const all=load(alertFile,{});if(all[String(org)]){all[String(org)]=all[String(org)].map(a=>({...a,read:true}));save(alertFile,all);}},
  unreadCount(org){return (load(alertFile,{})[String(org)]||[]).filter(a=>!a.read).length;},
  /** v0.750: a flat, recent-first digest of alerts across ALL orgs, for the owner's workbench. */
  digest({perOrg=10,max=100}={}){const all=load(alertFile,{});const out=[];
   for(const org of Object.keys(all))for(const a of (all[org]||[]).slice(0,perOrg))out.push({org,target:a.target,summary:a.summary,gradeDropped:!!a.gradeDropped,at:a.at});
   return out.sort((x,y)=>String(y.at).localeCompare(String(x.at))).slice(0,max);},
 };
}

/** Owner (local) side: store the alert digest pulled from the hosted box, for display in the workbench. */
export function openOwnerDigest({dir},{now=()=>Date.now()}={}){
 fs.mkdirSync(dir,{recursive:true});const file=path.join(dir,'alert-digest.json');
 const load=()=>{try{return JSON.parse(fs.readFileSync(file,'utf8'))}catch{return {at:null,alerts:[]}}};
 return {
  save(alerts){writeFileAtomic(file,JSON.stringify({at:new Date(now()).toISOString(),alerts:(alerts||[]).slice(0,200).map(a=>({org:clip(a.org,40),target:clip(a.target,120),summary:clip(a.summary,300),gradeDropped:!!a.gradeDropped,at:a.at||null}))}));},
  get(){return load();},
 };
}

/** Scheduled re-scan pass. Injectable: `scanSite(url)` runs one scan; raises an alert per regressed target. */
export async function runScheduledReScans({targets,scanSite,history,now=()=>Date.now(),cap=50}={}){
 let scanned=0,alerted=0;const results=[];
 for(const t of (targets||[]).slice(0,cap)){
  const url=/^https?:\/\//i.test(t.domain)?t.domain:('https://'+t.domain);
  let out=null;try{out=await scanSite(url);}catch{out=null;}
  if(!out||!out.ok){results.push({org:t.org,domain:t.domain,ok:false});continue;}
  const diff=history.record(t.org,targetOf(out,t.domain),out);scanned++;
  if(diff.regressed){
   history.addAlert(t.org,{target:t.domain,added:diff.added,gradeDropped:diff.gradeDropped,
    summary:(diff.added.length?(diff.added.length+' new issue(s) found'):'')+(diff.gradeDropped?((diff.added.length?'; ':'')+'grade dropped '+diff.prevGrade+'→'+diff.grade):'')+' on '+t.domain});
   alerted++;
  }
  results.push({org:t.org,domain:t.domain,ok:true,regressed:diff.regressed});
 }
 return {scanned,alerted,results,at:new Date(now()).toISOString()};
}
