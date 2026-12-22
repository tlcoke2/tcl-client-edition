/** TCL v0.306.0 — Phases 303–304: "What if…?" attack scenarios.
 *
 * Each scenario is a realistic attack story. It is played against the REAL state of this
 * Workbench and PC (accounts, MFA, policies, backups, recovery kit, program integrity, logs, the
 * last PC security check and the last Attack Lab run) and reports how ready you are, check by
 * check, with the fix for every gap. Nothing is attacked or changed. A check that cannot be
 * answered yet (for example the PC check has not run) is "unknown" and not counted.
 */
const yes=v=>v===true,no=v=>v===false;
const chk=(label,ok,fix=null,why=null)=>({label,ok:ok===true?true:ok===false?false:null,fix:ok===false?fix:null,why});
const postureOk=(p,id)=>{if(!p)return null;const c=p.checks.find(x=>x.id===id||x.id.startsWith(id+'-'));if(!c)return null;return c.status==='ok'?true:c.status==='fix'?false:null};
/** Accounts check: with no named accounts yet the Workbench relies on the local access token alone. */
const accts=(f,pred)=>{if(!f.users)return null;const act=f.users.filter(u=>!u.disabled);if(!act.length)return false;return pred(act)};
const NO_ACCOUNTS='Create the owner account (Administration → Users), then set up an authenticator app.';
const labOk=(lab,rule)=>{const r=lab?.results?.find(x=>x.expect===rule);return r?(r.skipped?null:r.detected&&r.deterred):null};

export const SCENARIOS=Object.freeze([
 {id:'ransomware',title:'Ransomware encrypts this PC',story:'A malicious attachment runs and starts encrypting every file it can reach, including the Workbench folder.',
  checks:f=>[
   chk('A Workbench backup was made in the last 24 hours',f.backups?f.backups.lastAgeMs<26*3600_000:null,'Administration → Backups & recovery → Back up now.'),
   chk('The latest backup passed its verification',f.backups?yes(f.backups.lastVerified):null,'Administration → Backups & recovery → Verify the latest backup.'),
   chk('A recovery kit exists, so backups can be restored on another PC',f.backups?yes(f.backups.kit):null,'Administration → Backups & recovery → Create recovery kit, and keep it on a USB stick or cloud drive, not on this PC.'),
   chk('Antivirus real-time protection is on',postureOk(f.posture,'defender'),'Windows Security → Virus & threat protection → Real-time protection On.'),
   chk('Ransomware protection (Controlled folder access) is on',postureOk(f.posture,'cfa'),'Windows Security → Ransomware protection → Controlled folder access On.'),
   chk('Windows has had security updates recently',postureOk(f.posture,'updates'),'Settings → Windows Update → Check for updates.')]},
 {id:'stolen-laptop',title:'This laptop is stolen',story:'A thief takes the PC and tries to read the disk and use the Workbench.',
  checks:f=>[
   chk('The disk is encrypted (BitLocker / Device encryption)',postureOk(f.posture,'bitlocker'),'Settings → Privacy & security → Device encryption On (save the recovery key elsewhere).'),
   chk('Every account uses an authenticator app (MFA)',accts(f,a=>a.every(u=>u.mfaEnabled)),f.users?.length?'Ask each person to open My account & security → Set up authenticator.':NO_ACCOUNTS),
   chk('Sessions end within 8 hours',f.policies?f.policies.sessionMaxHours<=8:null,'Administration → Security policies → Session length 8 hours or less.'),
   chk('Remembered devices expire within 30 days',f.policies?f.policies.trustedDeviceDays<=30:null,'Administration → Security policies → Remember devices for 30 days or less.')]},
 {id:'phished-password',title:'Someone steals a password by phishing',story:'A fake email tricks a team member into typing their Workbench password on a look-alike page.',
  checks:f=>{const none=f.users&&!f.users.some(u=>!u.disabled);return [
   chk('Owner and administrators all use MFA',accts(f,a=>a.filter(u=>['owner','admin'].includes(u.role)).every(u=>u.mfaEnabled)),none?NO_ACCOUNTS:'My account & security → Set up authenticator (for each owner and administrator).'),
   chk('Everyone else uses MFA too',none?null:accts(f,a=>a.filter(u=>!['owner','admin'].includes(u.role)).every(u=>u.mfaEnabled)),'Administration → Security policies → Require MFA for everyone.'),
   chk('The owner still has unused recovery codes',none?null:accts(f,a=>a.filter(u=>u.role==='owner').every(u=>(u.recoveryCodesLeft??0)>0||!u.mfaEnabled)),'My account & security → New recovery codes, and print them.'),
   chk('Shield is set to protect (not only watch)',f.shield?f.shield.settings.mode==='protect':null,'Administration → Shield → Mode: Protect.'),
   chk('Accounts lock after 5 or fewer wrong passwords',f.policies?f.policies.lockoutThreshold<=5:null,'Administration → Security policies → Lock after 5 failures.')]}},
 {id:'password-guessing',title:'An attacker guesses passwords',story:'A tool tries thousands of passwords and user names against the sign-in page.',
  checks:f=>[
   chk('Password guessing was detected and stopped in the last Attack Lab drill',labOk(f.lab,'BRUTE_FORCE'),'Administration → Shield → Run all drills, and look at what failed.'),
   chk('Password spraying was detected and stopped in the last drill',labOk(f.lab,'PASSWORD_SPRAY'),'Run the drills after creating named accounts.'),
   chk('Trap accounts (admin, root…) block the attacker at once',labOk(f.lab,'DECOY_ACCOUNT'),'Run the drills after creating named accounts.'),
   chk('Passwords are at least 12 characters',f.policies?f.policies.passwordMinLength>=12:null,'Administration → Security policies → Minimum password length 12 or more.')]},
 {id:'hostile-website',title:'A website attacks the Workbench through your browser',story:'While the Workbench is open, you visit a page that silently sends requests to 127.0.0.1:8787.',
  checks:f=>[
   chk('Cross-site actions are refused and reported',labOk(f.lab,'CROSS_SITE')??true,null,'Built in: origin check, action marker and SameSite cookies.'),
   chk('DNS-rebinding requests are refused and reported',labOk(f.lab,'DNS_REBINDING')??true,null,'Built in: only 127.0.0.1 and localhost are accepted.'),
   chk('A copied session cookie is signed out when used elsewhere',labOk(f.lab,'SESSION_HIJACK'),'Run the drills.'),
   chk('Local AI (Ollama) is not open to the network',postureOk(f.posture,'port-11434')===false?false:f.posture?true:null,'Remove OLLAMA_HOST or set it to 127.0.0.1, then restart Ollama.')]},
 {id:'leaked-ai-key',title:'Your cloud AI key leaks',story:'A Claude or OpenAI API key is copied from a screenshot or an old backup and used by someone else.',
  checks:f=>[
   chk('Keys are kept encrypted by Windows, never in plain files',f.vault?f.vault.encrypted:null,'Re-enter the keys in Build & Ship → AI keys so they are stored in the protected vault.'),
   chk('A monthly cloud spending limit is set',f.budget?f.budget.monthly!=null:null,'Build & Ship → Settings → Monthly cloud budget.'),
   chk('A daily cloud spending limit is set',f.budget?f.budget.daily!=null:null,'Build & Ship → Settings → Daily limit.')]},
 {id:'exposed-service',title:'Someone on your Wi-Fi scans this PC',story:'Another device on the same network (café, office, compromised smart TV) looks for open services.',
  checks:f=>{const p=f.posture;const open=p?p.checks.filter(c=>c.status==='fix'&&(c.id.startsWith('port-')||c.id.startsWith('docker-'))):null;return [
   chk('No database, AI or Docker service is open to the network',open?open.length===0:null,open&&open.length?open.map(c=>c.fix).filter(Boolean)[0]:null),
   chk('Windows Firewall is on for every network type',postureOk(p,'firewall'),'Windows Security → Firewall & network protection → On.'),
   chk('Remote Desktop is off (or deliberately used)',postureOk(p,'rdp'),'Settings → System → Remote Desktop → Off.'),
   chk('Old SMBv1 file sharing is off',postureOk(p,'smb1'),'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol (as administrator).'),
   chk('The Workbench listens only on this PC',postureOk(p,'workbench-bind')??true)]}},
 {id:'insider',title:'A team member misuses their access',story:'Someone with an account tries to see or change projects they should not, or covers their tracks.',
  checks:f=>{const act=f.users?f.users.filter(u=>!u.disabled):null;return [
   chk('No more than 2 owners or administrators',act?act.filter(u=>['owner','admin'].includes(u.role)).length<=2:null,'Administration → Users: give people the lowest role that lets them work (engineer or viewer).'),
   chk('Accounts not used for 90 days are disabled',act?act.every(u=>!u.lastLoginAt||Date.now()-Date.parse(u.lastLoginAt)<90*86400_000||u.role==='owner'):null,'Administration → Users → disable accounts nobody uses.'),
   chk('The audit trail is intact (no edits or deletions)',f.auditOk??null,'Repair Center → run a diagnosis; restore the last good backup if the trail was cut.'),
   chk('The Shield threat log is intact',f.shield?f.shield.log.ok:null,'Repair Center → run a diagnosis.')]}},
 {id:'tampered-program',title:'Malware changes the Workbench program',story:'Malware edits server.mjs to steal passwords as people sign in.',
  checks:f=>[
   chk('Every program file matches the signed release',f.integrity&&f.integrity.status!=='NO_MANIFEST'?f.integrity.status==='VERIFIED':null,'Repair Center → Restore program files, or reinstall the latest signed release.'),
   chk('Updates are checked against the TCL release signing key',f.signingKeyPinned??null,'Reinstall the latest release package (it pins the key).'),
   chk('Shield turns on lockdown automatically on a critical alert',f.shield?f.shield.settings.autoLockdown:null,'Administration → Shield → Automatic lockdown On.')]},
]);

/** Plays every scenario against the facts. */
export function playScenarios(facts){
 return SCENARIOS.map(s=>{const checks=s.checks(facts||{});const known=checks.filter(c=>c.ok!==null);const passed=known.filter(c=>c.ok).length;
  const score=known.length?Math.round(100*passed/known.length):null;
  return {id:s.id,title:s.title,story:s.story,score,verdict:score==null?'unknown':score===100?'ready':score>=60?'partly ready':'at risk',passed,failed:known.length-passed,unknown:checks.length-known.length,checks}});
}
