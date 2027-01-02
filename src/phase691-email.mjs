/** TCL v0.786.0 — Phases 763–774 (R53): transactional email from the hosted portal.
 *
 * Sends notifications (security alerts, payment/upgrade requests, payment instructions) over a provider's HTTP
 * API using the built-in fetch — no npm dependency. Provider-agnostic via env, defaulting to the Resend API
 * shape ({from,to,subject,html} + Bearer key). If email isn't configured the module is a safe no-op, so the
 * portal keeps working and notifications simply stay in-app.
 *
 * Env:
 *   TCL_EMAIL_KEY       API key / bearer token (required to enable sending)
 *   TCL_EMAIL_FROM      From address, e.g. "TCL Security <security@thuemancokelimited.com>" (required)
 *   TCL_EMAIL_ENDPOINT  API endpoint (default https://api.resend.com/emails)
 *   TCL_OWNER_EMAIL     Where owner notifications go (falls back to TCL_PAYPAL_EMAIL)
 */
const ENV=process.env;
const EMAIL_RE=/^[^@\s]+@[^@\s]+\.[^@\s]+$/;
export function isEmail(s){return EMAIL_RE.test(String(s||'').trim());}
export function emailEnabled(){return !!(ENV.TCL_EMAIL_KEY&&ENV.TCL_EMAIL_FROM);}
export function ownerEmail(){const e=ENV.TCL_OWNER_EMAIL||ENV.TCL_PAYPAL_EMAIL||'';return isEmail(e)?e:null;}

const esc=s=>String(s==null?'':s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
/** Wrap body text/HTML in a minimal branded shell. `lines` is an array of HTML strings. */
export function emailHtml(title,lines){
 return `<div style="font:15px/1.6 -apple-system,Segoe UI,Roboto,sans-serif;color:#1a1a2e;max-width:560px;margin:0 auto">
<h2 style="margin:0 0 12px">${esc(title)}</h2>${(lines||[]).map(l=>'<p style="margin:0 0 10px">'+l+'</p>').join('')}
<p style="margin:18px 0 0;color:#888;font-size:12px;border-top:1px solid #eee;padding-top:10px">TCL Security · automated notification</p></div>`;
}

/** Send one email. Best-effort: returns {ok} and never throws. No-op (ok:false,skipped) when unconfigured. */
export async function sendEmail({to,subject,html,text}={}){
 if(!emailEnabled())return {ok:false,skipped:'email-not-configured'};
 const recipients=(Array.isArray(to)?to:[to]).filter(isEmail);
 if(!recipients.length)return {ok:false,skipped:'no-valid-recipient'};
 const endpoint=ENV.TCL_EMAIL_ENDPOINT||'https://api.resend.com/emails';
 try{
  const r=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+ENV.TCL_EMAIL_KEY},
   body:JSON.stringify({from:ENV.TCL_EMAIL_FROM,to:recipients,subject:String(subject||'').slice(0,200),html:html||undefined,text:text||undefined}),
   signal:AbortSignal.timeout(10000)});
  if(!r.ok){let b='';try{b=(await r.text()).slice(0,200)}catch{}return {ok:false,status:r.status,error:b};}
  return {ok:true};
 }catch(e){return {ok:false,error:String(e&&e.message||e)};}
}
