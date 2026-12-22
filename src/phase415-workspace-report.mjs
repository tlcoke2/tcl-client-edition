/** TCL v0.426.0 — Phases 415–418: client workspace report.
 *
 * Renders a self-contained, printable HTML report for one client workspace: its team, its projects and
 * their health, as a point-in-time snapshot the owner can save as a PDF or hand to a client. Pure: it
 * turns a workspace rollup (from phase391 buildWorkspace) into an HTML string and invents nothing — every
 * value shown comes from the rollup. The document is standalone (inline styles) so it reads correctly
 * once downloaded and opened from disk, and every dynamic value is HTML-escaped. No secrets, tokens or
 * file paths appear; it shows only the same team/project/health facts as the on-screen console.
 */
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const GRADE_COLOR={A:'#1a7f37',B:'#2da44e',C:'#9a6700',D:'#bc4c00',F:'#cf222e'};
const BAND_LABEL={healthy:'Healthy',down:'Down','needs-you':'Needs attention',flaky:'Restarting',unknown:'Not checked'};

/** Build the report HTML for one workspace rollup. */
export function renderWorkspaceReportHtml(workspace,{generatedAt=new Date().toISOString(),platformVersion=''}={}){
 const w=workspace||{};
 const name=esc(w.name||w.id||'Workspace');
 const when=esc(new Date(generatedAt).toISOString().replace('T',' ').replace(/\..+/,' UTC'));
 const s=w.summary||{};
 const members=Array.isArray(w.members)?w.members:[];
 const projects=Array.isArray(w.projects)?w.projects:[];
 const stat=(label,val)=>`<div class="stat"><div class="n">${esc(val)}</div><div class="l">${esc(label)}</div></div>`;
 const gradeBadge=g=>g?`<span class="grade" style="background:${GRADE_COLOR[g]||'#57606a'}">${esc(g)}</span>`:'<span class="grade none">—</span>';
 const memberRows=members.length?members.map(m=>`<tr><td>${esc(m.username)}</td><td>${esc(m.roleLabel||m.role||'')}</td><td>${m.mfaEnabled?'Yes':'No'}</td><td>${m.disabled?'Disabled':'Active'}</td></tr>`).join('')
  :'<tr><td colspan="4" class="empty">No team members assigned to this workspace.</td></tr>';
 const projectRows=projects.length?projects.map(p=>`<tr><td>${esc(p.title)}</td><td>${gradeBadge(p.grade)}</td><td>${esc(BAND_LABEL[p.band]||(p.band||'—'))}</td><td>${p.live?'Live':'Not deployed'}</td><td>${p.revisions!=null?esc(p.revisions):'—'}</td></tr>`).join('')
  :'<tr><td colspan="5" class="empty">No projects in this workspace yet.</td></tr>';
 return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${name} — workspace report</title>
<style>
 :root{--ink:#1f2328;--muted:#57606a;--line:#d0d7de;--bg:#ffffff}
 *{box-sizing:border-box}
 body{font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg);margin:0;padding:40px;max-width:900px}
 header{border-bottom:3px solid var(--ink);padding-bottom:16px;margin-bottom:24px}
 .eyebrow{font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);margin:0 0 6px}
 h1{font-size:28px;margin:0 0 4px}
 .sub{color:var(--muted);font-size:13px;margin:0}
 .stats{display:flex;gap:20px;flex-wrap:wrap;margin:24px 0}
 .stat{border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:120px}
 .stat .n{font-size:24px;font-weight:700}
 .stat .l{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
 h2{font-size:16px;margin:28px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
 table{width:100%;border-collapse:collapse;font-size:14px}
 th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
 th{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
 .grade{display:inline-block;min-width:22px;text-align:center;color:#fff;font-weight:700;border-radius:5px;padding:1px 7px}
 .grade.none{background:none;color:var(--muted);font-weight:400}
 .empty{color:var(--muted);font-style:italic}
 footer{margin-top:36px;padding-top:12px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
 @media print{body{padding:0}}
</style></head>
<body>
<header>
 <p class="eyebrow">Client workspace report</p>
 <h1>${name}</h1>
 <p class="sub">Generated ${when}${platformVersion?' · TCL Engineering Platform v'+esc(platformVersion):''}${w.isDefault?' · Unassigned / default workspace':''}</p>
</header>
<div class="stats">
 ${stat('Projects',projects.length)}
 ${stat('Live apps',s.appsLive??0)}
 ${stat('Team members',members.length)}
 ${stat('Worst grade',s.worstGrade||'—')}
 ${stat('Down',s.down??0)}
</div>
<h2>Team</h2>
<table><thead><tr><th>Member</th><th>Role</th><th>MFA</th><th>Status</th></tr></thead><tbody>${memberRows}</tbody></table>
<h2>Projects</h2>
<table><thead><tr><th>Project</th><th>Grade</th><th>Health</th><th>Deployment</th><th>Revisions</th></tr></thead><tbody>${projectRows}</tbody></table>
<footer>This is a point-in-time snapshot of what the platform knows about this workspace. Health grades reflect the most recent checks. No credentials or secrets are included.</footer>
</body></html>`;
}

/** Safe filename for the downloaded report. */
export function reportFilename(workspace){
 const base=String((workspace&&(workspace.name||workspace.id))||'workspace').replace(/[^A-Za-z0-9 _-]+/g,'').replace(/\s+/g,'-').slice(0,60)||'workspace';
 return 'TCL-'+base+'-workspace-report.html';
}
