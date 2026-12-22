/** TCL v0.594.0 — Phases 583–594 (R37): hosted-mode runtime.
 *
 * The platform is local-first (binds 127.0.0.1, HTTP, loopback-only host/origin). To run the Client Edition
 * on a public host (Railway, behind its HTTPS proxy) it needs: bind 0.0.0.0 on the platform's $PORT, accept
 * the service's public hostname(s) in the host/origin allowlists (an EXPLICIT allowlist from env — never
 * "any host"), and set the session cookie Secure. This module computes that config from the environment;
 * the server wires it in. Pure and unit-tested so the public-exposure rules can't drift silently.
 */
const splitHosts=s=>String(s||'').split(',').map(h=>h.trim().toLowerCase().replace(/^https?:\/\//,'').split('/')[0].split(':')[0]).filter(Boolean);

export function hostedConfig(env={}){
 const hosted=env.TCL_HOSTED==='1'||!!env.PORT; // Railway always sets PORT
 const port=Number(env.PORT)||Number(env.TCL_PORT)||Number(env.settingsPort)||8787;
 // Public hostnames allowed in Host/Origin — explicit, from env only.
 const publicHosts=Array.from(new Set([...splitHosts(env.TCL_PUBLIC_HOST),...splitHosts(env.RAILWAY_PUBLIC_DOMAIN)]));
 return {
  hosted,
  host:hosted?'0.0.0.0':'127.0.0.1',
  port,
  publicHosts,
  secure:hosted, // behind Railway's TLS; cookies Secure, origins must be https
 };
}

/** Does this request's Host header name an allowed public host? (hostname only, port/scheme stripped) */
export function hostAllowed(cfg,hostHeader){
 if(!cfg.hosted)return false;
 const name=String(hostHeader||'').split(':')[0].toLowerCase();
 return !!name&&cfg.publicHosts.includes(name);
}
/** Is this Origin an allowed public origin? Must be https and a listed host. */
export function originAllowedHosted(cfg,origin){
 if(!cfg.hosted)return false;
 try{const u=new URL(origin);return u.protocol==='https:'&&cfg.publicHosts.includes(u.hostname.toLowerCase());}catch{return false;}
}
