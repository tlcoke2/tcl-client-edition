/** TCL v0.678.0 — Phases 667–678 (R44): deeper client scanning.
 *
 * Adds TLS/certificate and DNS + email-authentication posture to the client portal scan, plus a remediation
 * plan the client can download. All non-destructive: TLS does handshakes only (no data), DNS does read-only
 * lookups. The caller (server) SSRF-validates the host first. Node builtins only; no heavy imports at boot.
 */
import tls from 'node:tls';
import dns from 'node:dns';
const R=dns.promises;
const tryq=async fn=>{try{return await fn()}catch{return null}};

function handshake(host,port,ver,timeout=8000){
 return new Promise(resolve=>{let done=false;const fin=v=>{if(!done){done=true;try{s.destroy()}catch{}resolve(v)}};
  const o={host,port,servername:host,rejectUnauthorized:false,ALPNProtocols:['h2','http/1.1']};if(ver){o.minVersion=ver;o.maxVersion=ver;}
  const s=tls.connect(o,()=>fin({ok:true,authorized:s.authorized,authError:s.authorizationError?String(s.authorizationError):null,protocol:s.getProtocol(),cipher:s.getCipher(),cert:s.getPeerCertificate(true)||{}}));
  s.setTimeout(timeout,()=>fin({ok:false,error:'timeout'}));s.on('error',e=>fin({ok:false,error:String(e&&e.code||e&&e.message||e)}));});
}
const daysUntil=d=>{try{return Math.round((new Date(d).getTime()-Date.now())/86400000)}catch{return null}};

export async function scanTls(host,port=443){
 const base=await handshake(host,port);
 if(!base.ok)return {reachable:false,checks:[{id:'tls-connect',title:'TLS handshake',status:'fail',severity:'high',plain:'Could not complete a TLS handshake ('+base.error+').',fix:'Confirm the host serves HTTPS on port '+port+'.'}]};
 const c=base.cert||{},expDays=daysUntil(c.valid_to),keyBits=c.bits||null;
 const accepted={};for(const v of ['TLSv1.3','TLSv1.2','TLSv1.1','TLSv1']){const r=await handshake(host,port,v);accepted[v]=!!(r.ok&&r.protocol);}
 const checks=[],add=(id,title,status,severity,plain,fix)=>checks.push({id,title,status,severity,plain,fix:fix||null});
 add('tls-trust','Certificate trust',base.authorized?'ok':'warn',base.authorized?'info':'medium',base.authorized?'The certificate chain validates.':'Certificate chain did not validate ('+(base.authError||'unknown')+').','Install the full chain / a trusted certificate.');
 if(expDays!=null)add('tls-expiry','Certificate expiry',expDays<0?'fail':expDays<21?'warn':'ok',expDays<0?'high':expDays<21?'medium':'info',expDays<0?('Certificate expired '+(-expDays)+' days ago.'):('Valid for '+expDays+' more days.'),expDays<21?'Renew / enable auto-renewal.':null);
 add('tls13','TLS 1.3',accepted['TLSv1.3']?'ok':'warn',accepted['TLSv1.3']?'info':'low',accepted['TLSv1.3']?'TLS 1.3 supported.':'TLS 1.3 not offered.','Enable TLS 1.3.');
 const legacy=accepted['TLSv1']||accepted['TLSv1.1'];
 add('tls-legacy','Legacy TLS disabled',legacy?'fail':'ok',legacy?'high':'info',legacy?'Obsolete TLS 1.0/1.1 still accepted.':'TLS 1.0/1.1 disabled.',legacy?'Set minimum TLS version to 1.2 at your server/CDN.':null);
 if(keyBits)add('tls-key','Key strength',keyBits>=2048?'ok':'fail',keyBits>=2048?'info':'high',(keyBits)+'-bit key.',keyBits<2048?'Use a 2048-bit+ RSA or an EC key.':null);
 return {reachable:true,negotiated:{protocol:base.protocol,cipher:base.cipher&&base.cipher.name},
  certificate:{subject:c.subject&&c.subject.CN||null,issuer:c.issuer&&(c.issuer.O||c.issuer.CN)||null,validTo:c.valid_to||null,daysRemaining:expDays,keyBits},protocols:accepted,checks};
}

export async function scanDnsPosture(host){
 const base=host.replace(/^www\./,'');
 const [a,mx,ns,txt,caa,dmarc,dnskey]=await Promise.all([
  tryq(()=>R.resolve4(host)),tryq(()=>R.resolveMx(base)),tryq(()=>R.resolveNs(base)),tryq(()=>R.resolveTxt(base)),
  tryq(()=>R.resolveCaa(base)),tryq(()=>R.resolveTxt('_dmarc.'+base)),tryq(()=>R.resolve(base,'DNSKEY'))]);
 const flat=(txt||[]).map(r=>Array.isArray(r)?r.join(''):String(r));
 const spf=flat.find(t=>/^v=spf1/i.test(t))||null;
 const dmarcRec=(dmarc||[]).map(r=>Array.isArray(r)?r.join(''):String(r)).find(t=>/^v=DMARC1/i.test(t))||null;
 const checks=[],add=(id,title,status,severity,plain,fix)=>checks.push({id,title,status,severity,plain,fix:fix||null});
 add('dns-caa','CAA records',caa&&caa.length?'ok':'warn',caa&&caa.length?'info':'low',caa&&caa.length?'CAA restricts certificate issuance.':'No CAA record — any CA may issue certificates for this domain.','Add a CAA record naming your certificate authority.');
 add('mail-spf','SPF',spf?'ok':'warn',spf?'info':'medium',spf?'SPF present.':'No SPF record — your domain can be spoofed in email.','Publish an SPF TXT record listing your mail senders.');
 add('mail-dmarc','DMARC',dmarcRec?(/p=reject|p=quarantine/i.test(dmarcRec)?'ok':'warn'):'warn',dmarcRec?(/p=reject|p=quarantine/i.test(dmarcRec)?'info':'low'):'medium',dmarcRec?'DMARC present.':'No DMARC record.',dmarcRec?(/p=none/i.test(dmarcRec)?'Tighten DMARC from p=none to quarantine/reject once monitored.':null):'Publish a DMARC record (start at p=none).');
 add('dns-dnssec','DNSSEC',dnskey&&dnskey.length?'ok':'warn',dnskey&&dnskey.length?'info':'low',dnskey&&dnskey.length?'DNSSEC appears enabled.':'DNSSEC not detected.','Enable DNSSEC at your DNS provider.');
 return {records:{a:a||[],mx:(mx||[]).map(m=>m.exchange),ns:ns||[],spf,dmarc:dmarcRec},checks};
}

/** Enrich a completed site-scan result with TLS + DNS/email sections and a remediation plan.
 * Injectable scanners keep this testable offline. Best-effort: a failing probe is simply skipped. */
export async function enrichSiteScan(out,{tls=scanTls,dns=scanDnsPosture}={}){
 if(!out||!out.ok)return out;
 let host;try{host=new URL(out.url).hostname;}catch{return out;}
 const [tlsR,dnsR]=await Promise.all([Promise.resolve().then(()=>tls(host)).catch(()=>null),Promise.resolve().then(()=>dns(host)).catch(()=>null)]);
 const sections=[{name:'HTTP security headers',checks:out.checks||[]}];
 if(tlsR)sections.push({name:'TLS / certificate',checks:tlsR.checks||[],certificate:tlsR.certificate,protocols:tlsR.protocols});
 if(dnsR)sections.push({name:'DNS & email authentication',checks:dnsR.checks||[],records:dnsR.records});
 out.sections=sections;out.remediationPlan=remediationPlan({url:out.url,sections});
 return out;
}

/** Client-facing remediation plan (guidance only — no credentials are held on the shared portal). */
export function remediationPlan({url,sections}){
 const esc=s=>String(s==null?'':s);
 const body=(sections||[]).map(sec=>{
  const items=(sec.checks||[]).filter(c=>c.status!=='ok').map(c=>`- **${esc(c.title)}** (${esc(c.severity)}): ${esc(c.plain)}${c.fix?('\n  - Fix: '+esc(c.fix)):''}`).join('\n');
  return items?`## ${esc(sec.name)}\n${items}\n`:'';
 }).filter(Boolean).join('\n');
 return `# Security remediation plan — ${esc(url)}\n\nGenerated by the TCL client portal. Non-destructive assessment; apply fixes at your web server, CDN or DNS provider.\n\n${body||'No outstanding issues — nice work.'}\n`;
}
