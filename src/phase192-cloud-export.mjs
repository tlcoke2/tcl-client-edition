/** TCL v0.198.0 — Phase 192: deployable repository tree for a VERIFIED revision.
 * Turns a verified React + Node + PostgreSQL revision into a self-contained
 * repository that builds the same way everywhere:
 *   - the verified source + platform runtime files (unchanged bytes);
 *   - package.json/package-lock.json pinned to the vetted lockfile (npm ci --ignore-scripts);
 *   - a multi-stage, non-root Dockerfile; tcl/start.mjs runs migrations then the server;
 *   - tcl/migrate.mjs: ordered, transactional migrations under an advisory lock, a
 *     checksum ledger (released migrations are immutable) and a destructive-change guard;
 *   - a GitHub Actions workflow using no third-party code except a SHA-pinned checkout;
 *   - the signed TCL release evidence covering every file (verified in CI).
 * No credentials, tokens, local paths or secrets are ever part of the tree.
 */
import {createHash} from 'node:crypto';
import * as RT from './phase162-runtime.mjs';
import {appDocs} from './phase212-app-docs.mjs';
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const sha=x=>createHash('sha256').update(x).digest('hex');
export const SUPPORTED_PROFILES=Object.freeze(['react-node-postgres']);
export const CHECKOUT_ACTION='actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'; // v4.2.2, pinned by commit
export const CI_CONTEXT='tcl-ci'; // GitHub check-run name of the workflow job
export const DESTRUCTIVE_RE=/\b(?:DROP\s+(?:TABLE|COLUMN|SCHEMA|DATABASE)|TRUNCATE|ALTER\s+TABLE\s+\S+\s+DROP)\b/i;
export const MIGRATION_NAME=/^migrations\/\d{3}_[a-z0-9_]+\.sql$/;

export const BUILD_CLOUD=`// tcl/build.mjs — platform-owned. Bundles the React frontend into ./public with esbuild.
import fs from 'node:fs';import path from 'node:path';import {fileURLToPath} from 'node:url';
const app=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');const out=path.join(app,'public');
const esbuild=(await import('esbuild')).default||await import('esbuild');
fs.rmSync(out,{recursive:true,force:true});fs.mkdirSync(path.join(out,'assets'),{recursive:true});
await esbuild.build({entryPoints:{main:path.join(app,'web/src/main.jsx')},bundle:true,minify:true,format:'esm',target:['es2022'],outdir:path.join(out,'assets'),
 jsx:'automatic',loader:{'.svg':'dataurl','.png':'dataurl'},define:{'process.env.NODE_ENV':'"production"'},logLevel:'warning',absWorkingDir:app});
fs.copyFileSync(path.join(app,'web/index.html'),path.join(out,'index.html'));
if(fs.existsSync(path.join(app,'web/static')))fs.cpSync(path.join(app,'web/static'),out,{recursive:true});
if(!fs.existsSync(path.join(out,'assets/main.css')))fs.writeFileSync(path.join(out,'assets/main.css'),'');
// In the production image only: drop sources that are not needed at runtime.
if(process.argv.includes('--production-image'))for(const d of ['web','tests','e2e','.github'])fs.rmSync(path.join(app,d),{recursive:true,force:true});
console.log('TCL build: frontend bundled into public/');
`;
export const MIGRATE_CLOUD=`// tcl/migrate.mjs — platform-owned. Applies migrations/NNN_name.sql in order.
// - One runner at a time (PostgreSQL advisory lock), each file in its own transaction.
// - Ledger tcl_schema_migrations(name, sha256): an applied file that has since changed stops the release.
// - Destructive statements (DROP/TRUNCATE/ALTER … DROP) run only when listed by name in
//   TCL_APPROVED_DESTRUCTIVE_MIGRATIONS, which TCL sets only after the owner's explicit approval.
import fs from 'node:fs';import path from 'node:path';import {createHash} from 'node:crypto';import {fileURLToPath} from 'node:url';import pg from 'pg';
const app=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const DESTRUCTIVE=${DESTRUCTIVE_RE.toString()};const LOCK=727274001;
export async function migrate({connectionString=process.env.DATABASE_URL,log=console.log}={}){
 if(!connectionString)throw new Error('DATABASE_URL is not set');
 const approved=new Set(String(process.env.TCL_APPROVED_DESTRUCTIVE_MIGRATIONS||'').split(',').map(s=>s.trim()).filter(Boolean));
 const dir=path.join(app,'migrations');const files=fs.readdirSync(dir).filter(f=>/^\\d{3}_[a-z0-9_]+\\.sql$/.test(f)).sort();
 const c=new pg.Client({connectionString});await c.connect();
 try{
  await c.query('SELECT pg_advisory_lock($1)',[LOCK]);
  await c.query(${JSON.stringify(RT.MIGRATE_SQL_TABLE)});
  const applied=Object.fromEntries((await c.query('SELECT name,sha256 FROM tcl_schema_migrations')).rows.map(r=>[r.name,r.sha256]));
  const done=[];
  for(const f of files){const sql=fs.readFileSync(path.join(dir,f),'utf8');const h=createHash('sha256').update(sql).digest('hex');
   if(applied[f]){if(applied[f]!==h)throw new Error(f+' was already applied and has since been edited. Released migrations are immutable — add a new numbered migration.');continue}
   if(DESTRUCTIVE.test(sql)&&!approved.has(f))throw new Error(f+' contains a destructive statement and was not approved by the owner.');
   await c.query('BEGIN');
   try{await c.query(sql);await c.query('INSERT INTO tcl_schema_migrations(name,sha256) VALUES ($1,$2)',[f,h]);await c.query('COMMIT')}
   catch(e){await c.query('ROLLBACK').catch(()=>{});throw new Error(f+' failed: '+e.message)}
   done.push(f);log('TCL migrate: applied '+f)}
  if(!done.length)log('TCL migrate: no pending migrations');
  return done;
 }finally{await c.query('SELECT pg_advisory_unlock($1)',[LOCK]).catch(()=>{});await c.end().catch(()=>{})}
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))migrate().catch(e=>{console.error('TCL migrate HOLD: '+e.message);process.exit(1)});
`;
export const START_CLOUD=`// tcl/start.mjs — platform-owned. Migrate, then serve. Exits non-zero if migrations fail,
// so the platform keeps the previous healthy deployment running.
import {migrate} from './migrate.mjs';
try{await migrate()}catch(e){console.error('TCL migrate HOLD: '+e.message);process.exit(1)}
const {createServer}=await import('../server/server.mjs');
const server=createServer().listen(Number(process.env.PORT||8080),'0.0.0.0',()=>console.log('TCL app listening on '+(process.env.PORT||8080)));
for(const s of ['SIGTERM','SIGINT'])process.on(s,()=>{server.close(()=>process.exit(0));setTimeout(()=>process.exit(0),10_000).unref()});
`;
export const VERIFY_TREE=`// tcl/verify-release.mjs — platform-owned. Checks this repository against the signed TCL evidence.
// Ignores only git metadata and installed packages. Run before installing anything.
import fs from 'node:fs';import path from 'node:path';import {fileURLToPath} from 'node:url';
import {verifyRelease} from '../Verify-TCL-Release.mjs';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');const files={};
(function walk(d,rel){for(const e of fs.readdirSync(d,{withFileTypes:true})){const r=rel?rel+'/'+e.name:e.name;if(!rel&&(e.name==='.git'||e.name==='node_modules'||e.name==='public'))continue;
 if(e.isDirectory())walk(path.join(d,e.name),r);else if(e.isFile())files[r]=fs.readFileSync(path.join(d,e.name))}})(root,'');
const res=verifyRelease(files);for(const c of res.checks)console.log(c);console.log('Signing key fingerprint: '+res.fingerprint);
if(!res.ok){console.error('TCL release evidence check FAILED');process.exit(1)}console.log('TCL release evidence check PASSED');
`;
export function dockerfileCloud({projectId,revision,digest}){
 return `# Generated by TCL Engineering Platform — platform-owned. Builds from the pinned lockfile.
FROM ${RT.IMAGES.node} AS build
WORKDIR /app
COPY package.json package-lock.json ./
# Shell-free exec form: works on minimal base images and avoids shell interpretation.
RUN ["node","/usr/local/lib/node_modules/npm/bin/npm-cli.js","ci","--ignore-scripts","--no-audit","--no-fund"]
COPY . .
RUN ["node","tcl/build.mjs","--production-image"]

FROM ${RT.IMAGES.node}
LABEL tcl.project="${projectId}" tcl.revision="${revision}" tcl.digest="${digest}"
ENV NODE_ENV=production PORT=8080
WORKDIR /app
COPY --from=build /app /app
USER 1000:1000
EXPOSE 8080
CMD ["node","tcl/start.mjs"]
`;
}
export const DOCKERIGNORE='.git\nnode_modules\npublic\n*.log\n.env\n.env.*\n';
export const GITIGNORE='node_modules/\npublic/\n.env\n.env.*\n*.log\n';
export function workflow(){
 return `# Generated by TCL Engineering Platform — platform-owned.
# Runs the verified test suite against a throw-away PostgreSQL for every pull request.
# Only one third-party action is used (checkout), pinned to a full commit SHA.
name: tcl-ci
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: tcl-ci-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    name: tcl-ci
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    container: node:22-bookworm
    services:
      postgres:
        image: ${RT.IMAGES.postgres}
        env:
          POSTGRES_USER: app
          POSTGRES_PASSWORD: ci-throwaway
          POSTGRES_DB: app
        options: >-
          --health-cmd "pg_isready -U app -d app"
          --health-interval 5s --health-timeout 5s --health-retries 20
    env:
      DATABASE_URL: postgres://app:ci-throwaway@postgres:5432/app
      PGSSLMODE: disable
      NODE_ENV: test
    steps:
      - uses: ${CHECKOUT_ACTION} # v4.2.2
        with:
          persist-credentials: false
      - name: Verify signed TCL release evidence
        run: node tcl/verify-release.mjs
      - name: Install pinned dependencies (no install scripts)
        run: npm ci --ignore-scripts --no-audit --no-fund
      - name: Build frontend
        run: node tcl/build.mjs
      - name: Apply migrations
        run: node tcl/migrate.mjs
      - name: Unit and API tests
        run: node --test --test-concurrency=1 tests/*.test.mjs
`;
}
export function securityMd(title){return `# Security\n\n${title} is generated and verified by the TCL Engineering Platform.\n\n- Every file in this repository is covered by the signed evidence in TCL-RELEASE-EVIDENCE.dsse.json; CI verifies it before installing anything.\n- Production deployments happen only from the TCL Workbench after staging, acceptance testing and the owner's explicit approval.\n- Report a vulnerability privately to the repository owner; do not open a public issue.\n`}

/** Builds the repository file map. `sign(files)` adds the signed evidence (Security Center). */
export function cloudExport({project:p,revision:r,sign=null}){
 if(!SUPPORTED_PROFILES.includes(p.spec.profile))throw hold('The cloud release pipeline supports React + Node.js + PostgreSQL apps in this release. Use local Docker deployment for '+p.spec.profileLabel+'.',400);
 if(r.verification?.status!=='PASS')throw hold('Only a VERIFIED revision can be released. Re-verify r'+r.n+' first.');
 if(!r.deps?.lock||!r.deps?.lockSha256)throw hold('Revision r'+r.n+' has no pinned lockfile. Re-verify it to pin dependencies.');
 if(sha(r.deps.lock)!==r.deps.lockSha256)throw hold('Lockfile integrity HOLD for r'+r.n+'.');
 const auth=p.spec.auth?.enabled?{roles:p.spec.auth.roles}:null;
 const deps=RT.parseDependencies(r.files,p.spec.profile);if(deps.problems.length)throw hold('Dependency declaration HOLD: '+deps.problems.join('; '));
 const lockRoot=JSON.parse(r.deps.lock).packages?.['']||{};
 for(const [n,v] of Object.entries(deps.direct))if(lockRoot.dependencies?.[n]!==v)throw hold('package-lock.json does not match the declared dependency '+n+'. Re-verify the revision.');
 const manifest=JSON.parse(deps.manifest);
 manifest.scripts={start:'node tcl/start.mjs',build:'node tcl/build.mjs',migrate:'node tcl/migrate.mjs',test:'node --test --test-concurrency=1 tests/*.test.mjs'};
 manifest.engines={node:'>=22'};
 const files={...RT.withPlatformMigrations(r.files,p.spec.profile,auth),...RT.platformFiles(p.spec.profile,p.design,auth),
  'package.json':JSON.stringify(manifest,null,2)+'\n','package-lock.json':r.deps.lock,
  'Dockerfile':dockerfileCloud({projectId:p.id,revision:r.n,digest:r.digest}),'.dockerignore':DOCKERIGNORE,'.gitignore':GITIGNORE,
  'tcl/build.mjs':BUILD_CLOUD,'tcl/migrate.mjs':MIGRATE_CLOUD,'tcl/start.mjs':START_CLOUD,'tcl/verify-release.mjs':VERIFY_TREE,
  '.github/workflows/tcl-ci.yml':workflow(),'SECURITY.md':securityMd(p.spec.title),...appDocs(p,r)};
 for(const n of Object.keys(files)){if(n.startsWith('.git/')||/(?:^|\/)\.env(?:\.|$)/.test(n))throw hold('Refused file in export: '+n)}
 const secrets=Object.entries(files).filter(([n,c])=>typeof c==='string'&&/-----BEGIN [A-Z ]*PRIVATE KEY-----|\bgithub_pat_[A-Za-z0-9_]{20,}|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/.test(c)).map(([n])=>n);
 if(secrets.length)throw hold('Secret-like content found in '+secrets.join(', ')+'. Nothing was exported.');
 const signed=sign?sign(files):files;
 const digests=Object.fromEntries(Object.keys(signed).sort().map(k=>[k,sha(Buffer.isBuffer(signed[k])?signed[k]:String(signed[k]))]));
 return {files:signed,digests,treeDigest:sha(JSON.stringify(digests)),migrations:migrationsOf(signed),fileCount:Object.keys(signed).length};
}
/** name → sha256 of every migration in a file map (ledger-compatible). */
export function migrationsOf(files){return Object.fromEntries(Object.keys(files).filter(n=>MIGRATION_NAME.test(n)).sort().map(n=>[n.slice(11),sha(String(files[n]))]))}
/**
 * Migration safety against what an environment already ran:
 *  - an applied migration whose content changed → blocked (immutable);
 *  - a pending destructive migration → needs explicit approval.
 */
export function migrationSafety(files,appliedLedger={}){
 const now=migrationsOf(files);const edited=[],destructive=[],pending=[],missing=[];
 for(const [name,h] of Object.entries(now)){
  if(appliedLedger[name]){if(appliedLedger[name]!==h)edited.push(name);continue}
  pending.push(name);if(DESTRUCTIVE_RE.test(String(files['migrations/'+name])))destructive.push(name);
 }
 for(const name of Object.keys(appliedLedger))if(!now[name])missing.push(name);
 return {pending,destructive,edited,missing,ok:!edited.length&&!missing.length};
}
