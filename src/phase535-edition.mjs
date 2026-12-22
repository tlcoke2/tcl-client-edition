/** TCL v0.546.0 — Phases 535–546: editions.
 *
 * The platform runs in one of two editions:
 *  - full   — the owner's engineering platform (everything; the default).
 *  - client — the Client Edition: only the read-only client portal and the auth it needs is reachable;
 *             every engine / Build & Ship / Security Centre / release / admin route is refused at the door,
 *             regardless of the account's role. This is the runtime half of the owner/client separation —
 *             the single audited server enforces it, so there is no second auth path to get wrong.
 *
 * Pure: edition detection and the client-edition allowlist. The server wires them in; the packager builds
 * a distribution that sets edition=client and omits the owner console's front-end entirely.
 */
const CLIENT_ALLOW=new Set([
 '/', '/portal', '/portal.html', '/portal.js', '/styles.css', '/favicon.ico',
 '/api/login', '/api/me', '/api/me/password', '/api/system', '/api/portal', '/api/portal/report',
 '/api/auth/logout', '/api/auth/step-up',
 '/api/ingest', // v0.606: hosted receives published snapshots (Bearer-token authed, not a session)
 '/api/portal/actions', // v0.618: client requests a gated action on their own app
]);

export function editionOf({env={},settings={}}={}){
 return String((env&&env.TCL_EDITION)||(settings&&settings.edition)||'full').toLowerCase()==='client'?'client':'full';
}

/** In the client edition, is this path allowed to reach the normal router? */
export function clientEditionAllows(pathname){
 if(CLIENT_ALLOW.has(pathname))return true;
 if(pathname.startsWith('/api/portal/'))return true; // portal sub-resources (e.g. /api/portal/report)
 if(pathname.startsWith('/api/auth/'))return true;   // sign-in / step-up / logout
 return false;
}

/** Is this a public/ asset that belongs only to the owner console (so a Client Edition package omits it)?
 *  The portal keeps portal.html, portal.js and styles.css; every other script/page/stylesheet is the
 *  owner console and is dropped. Non-code assets (images, fonts, favicon) are kept. */
export function isOwnerConsoleAsset(name){
 if(name==='portal.html'||name==='portal.js'||name==='styles.css')return false;
 if(name==='index.html')return true;
 if(name.endsWith('.js')||name.endsWith('.css')||name.endsWith('.html'))return true;
 return false;
}
