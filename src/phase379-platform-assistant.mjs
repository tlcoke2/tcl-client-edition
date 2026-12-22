/** TCL v0.390.0 — Phases 379–382: local "Ask the platform" assistant.
 *
 * An offline question-and-answer assistant grounded ONLY in the platform's own data — the apps you
 * have shipped, their health, open dependency advisories, backup status, performance and your engine
 * policy. It never invents facts: every sentence is composed from a retrieved snapshot of real
 * subsystem state, and every answer lists the data it drew on.
 *
 * It works with no AI model at all — the deterministic composer below reads the snapshot and writes
 * grounded, plain-English answers. When a local model is configured, it may phrase the SAME retrieved
 * facts more naturally, but the facts (and the refusal to go beyond them) come from retrieval, not the
 * model: if the model is slow, unavailable, or answers emptily, the deterministic answer is used.
 *
 * Read-only. Secret-safe: the snapshot the server hands in carries no tokens, keys, env values or
 * .private paths, and a defensive scrubber runs over every string that reaches an answer.
 *
 * Pure (composeAnswer/detectTopics/matchApps/scrub) and fully tested. The optional model path is pure
 * over an injected `generate` function and unit-tested with a fake; the live Ollama round-trip can only
 * run on a PC with a model installed and is exercised there, not in the build sandbox.
 */
const hold=(message,statusCode=400)=>Object.assign(new Error(message),{statusCode});
const clip=(s,n)=>String(s??'').slice(0,n);
const pct=n=>n==null?null:Math.round(Number(n));

/** Defensive scrubber. The snapshot is already secret-free; this stops anything secret-shaped that
 *  ever slipped into a title, advisory string or model output from reaching the answer. Conservative
 *  so it does not mangle ordinary prose. */
export function scrub(s){
 let t=String(s??'');
 // Windows paths that dip into a private/secret area.
 t=t.replace(/[A-Za-z]:\\[^\s"'<>]*\\\.?(private|backups|config|secrets?|keys?)\b[^\s"'<>]*/gi,'[path]');
 t=t.replace(/(\/[^\s"'<>]*)?\.private\b[^\s"'<>]*/gi,'[path]');
 // key=value / bearer-style secrets.
 t=t.replace(/\b(bearer|token|secret|api[_-]?key|password|passphrase|authorization)\b([=:\s"']+)[^\s"']{6,}/gi,'$1$2[redacted]');
 // long opaque blobs (hex / base64-ish).
 t=t.replace(/\b[A-Fa-f0-9]{32,}\b/g,'[redacted]');
 t=t.replace(/\b[A-Za-z0-9+/_-]{40,}={0,2}\b/g,'[redacted]');
 return t;
}

// Stems use a leading word boundary only (so "secur" matches "security"); whole ambiguous words are
// bounded both sides (so "up" does not match "backup"). Each topic is a list of patterns; any hit wins.
const TOPIC_RULES=[
 ['overview',[/\b(overview|summ\w+|overall|everything|dashboard)\b/i,/\ball (?:my )?apps\b/i,/\bhow (?:are|is) (?:things|it|everything|the platform)\b/i,/\bstatus of (?:the platform|everything|all|my apps)\b/i,/\bwhere (?:do|are) (?:we|things)\b/i]],
 ['health',[/\bhealth/i,/\b(status|running|online|offline|crash\w*|restart\w*|uptime|working|flaky)\b/i,/\bdown\b/i,/\bup\b/i,/\bliv(?:e|ing)\b/i]],
 ['security',[/\bsecur/i,/\bvulnerab/i,/\b(vuln|cve|threat|attack|exploit|risk|finding|findings|breach)\b/i,/\bpatch(?:ed|able)?\b/i,/\bexpose?d?\b/i,/\bsafe\b/i]],
 ['dependencies',[/\bdepend/i,/\b(package|packages|librar\w*|npm|pip|module|modules|outdated|advisor\w*)\b/i,/\b(upgrade|update)s?\b/i]],
 ['backups',[/\bback ?up/i,/\b(restore|snapshot|recover\w*|dump)\b/i,/\bdata loss\b/i]],
 ['performance',[/\bperform/i,/\b(slow|fast|speed|latency|respons\w*|memory|ram|cpu|load|p95|p50)\b/i]],
 ['engine',[/\bengine\b/i,/\b(model|models|policy|cloud|ollama|offline)\b/i,/\blocal[- ]?(first|only)\b/i,/\bsmart\b/i,/\bai\b/i]],
 ['howto',[/\bhow (?:do|can|should) i\b/i,/\bwhat can (?:you|i)\b/i,/\bhelp me\b/i,/\b(guide|walk) me\b/i,/\bsteps? to\b/i]],
];

/** Which topics a question touches (keyword match; may be several). */
export function detectTopics(question){
 const q=String(question||'');
 const hits=[];
 for(const [t,res] of TOPIC_RULES)if(res.some(re=>re.test(q)))hits.push(t);
 return hits;
}

/** Apps named in the question, matched by title (case-insensitive) or by id. */
export function matchApps(question,apps=[]){
 const q=String(question||'').toLowerCase();
 const out=[];
 for(const a of apps||[]){
  const title=String(a.title||'').toLowerCase().trim();
  const id=String(a.id||'').toLowerCase();
  if(title&&title.length>=3&&q.includes(title))out.push(a);
  else if(id&&id.length>=6&&q.includes(id))out.push(a);
 }
 return out;
}

const SEV_WORD={critical:'critical',high:'high',medium:'moderate',low:'low',none:'no'};
const bandWord=b=>({healthy:'healthy',down:'DOWN',flaky:'flaky (restarting)','needs-you':'needs attention',unknown:'not yet checked'}[b]||b||'unknown');

function appSection(a){
 const sources=[`Platform health · ${clip(a.title,40)}`];
 const facts=[];
 const h=a.health||{};const dep=a.dependencies||{};const sec=a.security||{};
 const bits=[];
 bits.push(`"${clip(a.title,60)}" is ${bandWord(h.band)}`);
 if(h.uptimePct!=null&&h.band!=='down')bits.push(`up ${pct(h.uptimePct)}% over the last day`);
 if(a.revision!=null)bits.push(`on revision r${a.revision}`);
 const vc=dep.counts||{};
 const totalVuln=(vc.critical||0)+(vc.high||0)+(vc.moderate||0)+(vc.low||0);
 let depLine='';
 if(totalVuln===0&&!sec.neverScanned)depLine='No known vulnerable dependencies.';
 else if(totalVuln>0){
  const named=(dep.advisories||[]).filter(x=>['critical','high'].includes(x.severity)).slice(0,4)
   .map(x=>x.name+(x.fix&&!x.fix.major?' → '+(x.fix.version||'a fix'):x.fix&&x.fix.major?' (needs a major update)':' (no fix yet)')).join(', ');
  depLine=`${vc.critical?vc.critical+' critical':''}${vc.critical&&vc.high?' and ':''}${vc.high?vc.high+' high':''}`.trim();
  depLine=(depLine?depLine+' ':(totalVuln+' '))+`vulnerable ${totalVuln===1?'dependency':'dependencies'}`+(named?`: ${named}`:'')+'.';
  if(dep.advisorySummary?.fixableSafe)depLine+=' Rebuilding it in Build & Ship pulls in the safe fixes.';
 }
 if(sec.neverScanned)depLine=(depLine?depLine+' ':'')+'It has no recorded security scan yet — rebuild it to run one.';
 else if(sec.openFindings>0)depLine=(depLine?depLine+' ':'')+`${sec.openFindings} open security finding${sec.openFindings===1?'':'s'} from its last scan.`;
 const text=bits.join(', ')+'. '+(depLine||'');
 facts.push(`app ${clip(a.title,40)}: ${bandWord(h.band)}, grade ${a.grade||'?'}, ${totalVuln} vulnerable deps, ${sec.openFindings||0} open findings, revision r${a.revision??'?'}`);
 return {text:text.trim(),sources,facts};
}

function overviewSection(health){
 const sources=['Platform health'];const facts=[];
 if(!health||!Array.isArray(health.apps)||!health.apps.length){
  return {text:'No apps are deployed through Build & Ship yet, so there is nothing to report on. Once you ship an app, I can tell you how it is doing.',sources,facts:['no apps deployed']};
 }
 const t=health.totals||{};
 const grade=health.grade||'?';
 let text=`Overall platform grade is ${grade} (worst issue: ${SEV_WORD[health.worstSeverity]||health.worstSeverity}). You have ${t.apps} app${t.apps===1?'':'s'} deployed: ${t.healthy} healthy`;
 if(t.down)text+=`, ${t.down} down`;
 if(t.needAttention)text+=`, ${t.needAttention} needing attention`;
 text+='.';
 if(t.criticalVulns||t.highVulns)text+=` Across them there ${((t.criticalVulns||0)+(t.highVulns||0))===1?'is':'are'} ${t.criticalVulns||0} critical and ${t.highVulns||0} high dependency ${((t.criticalVulns||0)+(t.highVulns||0))===1?'vulnerability':'vulnerabilities'}.`;
 if(health.dockerUp===false)text+=' Docker appears to be stopped, so some apps show as needing you.';
 const top=(health.attention||[])[0];
 if(top)text+=` Top item: ${clip(top.text,160)}`;
 facts.push(`platform grade ${grade}, ${t.apps} apps, ${t.healthy} healthy, ${t.down||0} down, ${t.needAttention||0} need attention, ${t.criticalVulns||0} critical + ${t.highVulns||0} high vulns`);
 return {text,sources,facts};
}

function healthSection(health){
 const sources=['Platform health'];const apps=(health&&health.apps)||[];
 if(!apps.length)return overviewSection(health);
 const down=apps.filter(a=>a.health?.band==='down');
 const needs=apps.filter(a=>a.health?.band==='needs-you');
 const flaky=apps.filter(a=>a.health?.band==='flaky');
 const healthy=apps.filter(a=>a.health?.band==='healthy');
 let text=`${healthy.length} of ${apps.length} app${apps.length===1?'':'s'} ${healthy.length===1?'is':'are'} healthy.`;
 if(down.length)text+=` DOWN: ${down.map(a=>'"'+clip(a.title,40)+'"').join(', ')}. The Workbench auto-restarts them; if one stays down, open Repair Center or redeploy it.`;
 if(needs.length)text+=` Needs you (Docker stopped or container missing): ${needs.map(a=>'"'+clip(a.title,40)+'"').join(', ')}.`;
 if(flaky.length)text+=` Flaky (restarting): ${flaky.map(a=>'"'+clip(a.title,40)+'"').join(', ')}.`;
 if(!down.length&&!needs.length&&!flaky.length)text+=' Nothing is down or restarting right now.';
 const facts=[`health: ${healthy.length}/${apps.length} healthy, down=[${down.map(a=>a.title).join('; ')}], needsYou=[${needs.map(a=>a.title).join('; ')}], flaky=[${flaky.map(a=>a.title).join('; ')}]`];
 return {text,sources,facts};
}

function securitySection(health){
 const sources=['Platform health · security'];const apps=(health&&health.apps)||[];
 if(!apps.length)return overviewSection(health);
 const withFindings=apps.filter(a=>(a.security?.openFindings||0)>0);
 const t=health.totals||{};
 let text=`${t.criticalVulns||0} critical and ${t.highVulns||0} high dependency ${((t.criticalVulns||0)+(t.highVulns||0))===1?'vulnerability':'vulnerabilities'} across your apps.`;
 const worst=apps.filter(a=>a.dependencies?.actionable>0)
  .sort((a,b)=>(b.dependencies.counts.critical-a.dependencies.counts.critical)||(b.dependencies.counts.high-a.dependencies.counts.high)).slice(0,3);
 if(worst.length)text+=' '+worst.map(a=>{
  const vc=a.dependencies.counts;const named=(a.dependencies.advisories||[]).filter(x=>['critical','high'].includes(x.severity)).slice(0,3).map(x=>x.name).join(', ');
  return `"${clip(a.title,40)}" has ${vc.critical||0} critical / ${vc.high||0} high${named?' ('+named+')':''}`;
 }).join('; ')+'.';
 if(withFindings.length)text+=` Open security findings: ${withFindings.map(a=>`"${clip(a.title,40)}" (${a.security.openFindings})`).join(', ')}.`;
 const anyFixable=apps.some(a=>a.dependencies?.advisorySummary?.fixableSafe);
 if(anyFixable)text+=' Several have safe fixes available — rebuilding those apps in Build & Ship pulls them in and re-runs the scan and tests before publishing.';
 if(!(t.criticalVulns||t.highVulns)&&!withFindings.length)text=`No critical or high vulnerabilities and no open security findings across your ${apps.length} app${apps.length===1?'':'s'}. Shield also guards the Workbench itself against live attacks.`;
 const facts=[`security totals: ${t.criticalVulns||0} critical, ${t.highVulns||0} high vulns; apps with open findings: ${withFindings.map(a=>a.title+':'+a.security.openFindings).join('; ')||'none'}`];
 return {text,sources,facts};
}

function dependenciesSection(health){
 const sources=['Platform health · dependencies'];const apps=(health&&health.apps)||[];
 if(!apps.length)return overviewSection(health);
 const actionable=apps.filter(a=>a.dependencies?.actionable>0||((a.dependencies?.counts?.moderate||0)+(a.dependencies?.counts?.low||0))>0);
 if(!actionable.length)return {text:`No known vulnerable dependencies across your ${apps.length} app${apps.length===1?'':'s'}. The platform re-checks against current advisories each time you rebuild an app.`,sources,facts:['no vulnerable dependencies']};
 const text='Apps with dependency advisories: '+actionable.slice(0,6).map(a=>{
  const vc=a.dependencies.counts;const parts=['critical','high','moderate','low'].filter(k=>vc[k]).map(k=>vc[k]+' '+k);
  const named=(a.dependencies.advisories||[]).slice(0,3).map(x=>x.name+(x.fix&&!x.fix.major?' → '+(x.fix.version||'fix'):x.fix&&x.fix.major?' (major)':'')).join(', ');
  return `"${clip(a.title,40)}": ${parts.join(', ')}${named?' — '+named:''}`;
 }).join('; ')+'. '+(apps.some(a=>a.dependencies?.advisorySummary?.fixableSafe)?'Rebuild the ones with safe fixes to pull them in.':'Some need a major version change, which the platform will not apply on its own.');
 const facts=[`dependency advisories on ${actionable.length} app(s)`];
 return {text,sources,facts};
}

function backupsSection(backups){
 const sources=['App backups'];
 if(!backups)return {text:'App backups are an owner-only feature; I do not have the backup status in this view.',sources,facts:['backups status unavailable']};
 if(!backups.configured||!backups.apps)return {text:'No application database backups have been taken yet. The owner can turn on scheduled backups in Admin → App backups; each backup is verified by test-restoring it into a throwaway database.',sources,facts:['no app backups yet']};
 let text=`${backups.apps} app${backups.apps===1?'':'s'} ${backups.apps===1?'has':'have'} database backups, ${backups.total||0} in total.`;
 if(backups.lastAt)text+=` The most recent was ${backups.lastAt}.`;
 text+=' Each backup is verified by restoring it into a throwaway, network-isolated database, and a restore asks you to type a confirmation phrase first.';
 return {text,sources,facts:[`app backups: ${backups.apps} apps, ${backups.total||0} total, last ${backups.lastAt||'never'}`]};
}

function performanceSection(perf){
 const sources=['Performance'];
 if(!perf)return {text:'I do not have performance figures in this view.',sources,facts:['performance unavailable']};
 const up=perf.uptimeMs?Math.floor(perf.uptimeMs/3600000):null;
 let text=`The Workbench has been up ${up!=null?up+' hour'+(up===1?'':'s'):'a short while'}, using ${perf.memory?.rssMB??'?'} MB of memory`;
 if(perf.requests)text+=`, and has served ${perf.requests.total||0} request${(perf.requests.total||0)===1?'':'s'}${perf.requests.slow?` (${perf.requests.slow} slow)`:''}`;
 text+='.';
 const slowest=(perf.slowest||[])[0];
 if(slowest)text+=` Slowest endpoint: ${clip(slowest.label||slowest.route||'',60)} at p95 ${Math.round(slowest.p95||0)} ms.`;
 if(perf.cache&&perf.cache.hitRate!=null)text+=` Cache hit rate is ${pct(perf.cache.hitRate*100)}%.`;
 return {text,sources,facts:[`uptime ${up}h, rss ${perf.memory?.rssMB}MB, ${perf.requests?.total||0} requests, ${perf.requests?.slow||0} slow`]};
}

const ENGINE_EXPLAIN={
 'local-only':'Local only — every build runs on this PC through Ollama. Fully offline, private and free; complex builds get an honest heads-up that a local model may struggle.',
 'local-first':'Local first (the default) — builds run locally, falling back to a cloud model only if local builds keep failing.',
 'smart':'Smart — complex builds start on your cloud model when a key is set and you are within budget; simple ones stay local.',
};
function engineSection(policy){
 const sources=['Engine policy'];
 const p=policy||'local-first';
 const text=`Your engine policy is set to "${p}". ${ENGINE_EXPLAIN[p]||''} You can change it in Build & Ship → AI settings, and before any build the advisor estimates how complex it looks and recommends an engine.`;
 return {text,sources,facts:[`engine policy: ${p}`]};
}

function howtoSection(){
 return {text:'You can ask me about: how your apps are doing (health, uptime, what is down), security and vulnerabilities, dependency advisories and which apps have safe fixes, app database backups, Workbench performance, and your AI engine policy. I only report what the platform already knows — I read its own data and never guess. For building or changing an app, use Build & Ship; I can tell you what the build advisor recommends.',sources:['Assistant capabilities'],facts:['capability overview']};
}

/** Deterministic, grounded answer. Pure. */
export function composeAnswer(question,snap={}){
 const q=String(question||'').trim();
 const health=snap.health||null;
 const apps=(health&&Array.isArray(health.apps))?health.apps:[];
 let topics=detectTopics(q);
 const named=matchApps(q,apps);
 const sources=[];const facts=[];const parts=[];
 const addSection=s=>{if(!s||!s.text)return;parts.push(s.text);for(const x of s.sources||[])if(!sources.includes(x))sources.push(x);for(const f of s.facts||[])facts.push(f);};

 if(named.length){for(const a of named)addSection(appSection(a));}
 // If the user named apps but no explicit topic, that's enough — the app sections answer it.
 if(!named.length&&!topics.length)topics=['overview','howto'];

 // When specific apps are named, their sections already cover health/security/dependencies/overview
 // for those apps; only platform-wide topics (backups, performance, engine, how-to) are added.
 const appScoped=new Set(['overview','health','security','dependencies']);
 for(const t of topics){
  if(named.length&&appScoped.has(t))continue;
  if(t==='overview')addSection(overviewSection(health));
  else if(t==='health')addSection(healthSection(health));
  else if(t==='security')addSection(securitySection(health));
  else if(t==='dependencies')addSection(dependenciesSection(health));
  else if(t==='backups')addSection(backupsSection(snap.backups||null));
  else if(t==='performance')addSection(performanceSection(snap.performance||null));
  else if(t==='engine')addSection(engineSection(snap.enginePolicy));
  else if(t==='howto')addSection(howtoSection());
 }
 if(!parts.length)addSection(overviewSection(health));

 const answer=scrub(parts.join('\n\n'));
 return {question:q,answer,sources,topics:named.length&&!topics.length?['app']:topics,apps:named.map(a=>a.title),facts};
}

const GROUND_RULES='Answer the user\'s question about their software platform using ONLY the facts provided. '+
 'Do not invent app names, numbers, statuses, versions or advice beyond the facts. If the facts do not cover the question, say you do not have that information. Be concise and plain. Do not reveal file paths, tokens or keys.';

/** Factory. snapshot() returns the composite the composer reads; generate() is optional (local model). */
export function createPlatformAssistant({snapshot,generate=null}={}){
 if(typeof snapshot!=='function')throw hold('createPlatformAssistant needs a snapshot() function.',500);
 async function ask(question,{useModel=true}={}){
  const q=String(question||'').trim();
  if(!q)throw hold('Ask a question about your platform.',400);
  if(q.length>2000)throw hold('That question is too long.',400);
  const snap=await snapshot();
  const base=composeAnswer(q,snap||{});
  let answer=base.answer,usedModel=false;
  if(useModel&&generate&&base.facts.length){
   try{
    const out=await generate({question:q,facts:base.facts,rules:GROUND_RULES});
    const cleaned=scrub(String(out||'').trim());
    if(cleaned&&cleaned.length>=2&&cleaned.length<=6000)answer=cleaned,usedModel=true;
   }catch{/* deterministic answer stands */}
  }
  return {question:q,answer,sources:base.sources,topics:base.topics,apps:base.apps,usedModel,grounded:true,
   snapshotAt:(snap&&snap.health&&snap.health.generatedAt)||(snap&&snap.generatedAt)||null};
 }
 return {ask,compose:composeAnswer};
}
