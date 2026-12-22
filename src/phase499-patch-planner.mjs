/** TCL v0.510.0 — Phases 499–502: dependency patch plan.
 *
 * Turns the platform-health advisory data into a concrete, per-app patch plan: which vulnerable
 * dependencies a plain gated rebuild would fix safely (a non-breaking version is available within range),
 * which need a major-version review first, and which have no published fix yet.
 *
 * In this platform the dependency manifest is platform-owned, so "applying a patch" means rebuilding the
 * app: the rebuild re-resolves dependencies to patched versions, re-runs the security scan and tests, and
 * publishes only if they pass (fully reversible via revisions/rollback). This module is pure — it reads the
 * health view and returns a plan; it never mutates or rebuilds anything itself.
 */
const RANK={critical:4,high:3,medium:2,moderate:2,low:1,none:0};

export function planDependencyPatches(healthView){
 const apps=(healthView&&healthView.apps)||[];
 const rows=apps.map(a=>{
  const advs=(a.dependencies&&a.dependencies.advisories)||[];
  const map=x=>({name:x.name,from:x.range||null,to:(x.fix&&x.fix.version)||null,severity:x.severity||'low',title:x.title||null});
  const safe=advs.filter(x=>x.fix&&!x.fix.major).map(map);
  const needsMajor=advs.filter(x=>x.fix&&x.fix.major).map(map);
  const noFix=advs.filter(x=>!x.fix).map(map);
  const worst=advs.reduce((m,x)=>Math.max(m,RANK[x.severity]||0),0);
  return {appId:a.id,title:a.title,revision:a.revision??null,grade:a.grade||null,worstRank:worst,
   safe,needsMajor,noFix,
   action:safe.length?'rebuild':null,
   note:safe.length?('Rebuild this app in Build & Ship to apply '+safe.length+' safe fix'+(safe.length===1?'':'es')+' — the rebuild re-runs the security scan and tests and only publishes if they pass.')
    :needsMajor.length?'A fix exists but needs a major version change — review it in Build & Ship before rebuilding.'
    :noFix.length?'Vulnerable, but no fix is published yet — keep monitoring.'
    :'No known vulnerable dependencies.'};
 }).filter(r=>r.safe.length||r.needsMajor.length||r.noFix.length);
 rows.sort((x,y)=>y.worstRank-x.worstRank||y.safe.length-x.safe.length||String(x.title).localeCompare(String(y.title)));
 const totalSafeFixes=rows.reduce((n,r)=>n+r.safe.length,0);
 const appsWithSafeFixes=rows.filter(r=>r.safe.length).length;
 const appsNeedingMajor=rows.filter(r=>!r.safe.length&&r.needsMajor.length).length;
 const appsNoFix=rows.filter(r=>!r.safe.length&&!r.needsMajor.length&&r.noFix.length).length;
 return {
  generatedAt:new Date().toISOString(),
  apps:rows.map(({worstRank,...r})=>r),
  summary:{appsWithSafeFixes,totalSafeFixes,appsNeedingMajor,appsNoFix},
  headline:totalSafeFixes
   ?('Rebuild '+appsWithSafeFixes+' app'+(appsWithSafeFixes===1?'':'s')+' to clear '+totalSafeFixes+' safe dependency fix'+(totalSafeFixes===1?'':'es')+'.')
   :appsNeedingMajor?('No one-click fixes: '+appsNeedingMajor+' app'+(appsNeedingMajor===1?'':'s')+' need a major-version review.')
   :appsNoFix?'Vulnerabilities are present but none have a published fix yet.'
   :'No dependency patches are pending.',
 };
}
