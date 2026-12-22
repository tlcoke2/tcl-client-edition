/** TCL v0.522.0 — Phases 511–522: one-step start.
 *
 * Starting the platform now brings the web UI up on its own: the server opens the local dashboard in the
 * default browser when it's an interactive start, so there is no separate step. These helpers are pure so
 * the decision and the per-OS open command are unit-tested, and so headless/automated starts (tests,
 * scheduled runs) never spawn a browser.
 */

/** Decide whether to open the dashboard on start.
 *  - `--no-open` or TCL_NO_OPEN env → never (headless/scheduled).
 *  - `--open` → always (force, even without a console).
 *  - otherwise open only for an interactive start (a real console / TTY), which keeps the regression
 *    suite and other automated boots from launching a browser. */
export function shouldOpenUi({argv=[],env={},isTTY=false}={}){
 if(argv.includes('--no-open')||env.TCL_NO_OPEN)return false;
 if(argv.includes('--open'))return true;
 return !!isTTY;
}

/** The OS command that opens a URL in the default browser. Pure. */
export function openCommand(platform,url){
 if(platform==='win32')return {command:'powershell.exe',args:['-NoProfile','-Command',"Start-Process '"+url+"'"]};
 if(platform==='darwin')return {command:'open',args:[url]};
 return {command:'xdg-open',args:[url]};
}
