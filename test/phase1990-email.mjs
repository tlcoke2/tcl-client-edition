// TCL v0.786.0 — R53: transactional email module (provider-agnostic, safe no-op when unconfigured).
import test from 'node:test';import assert from 'node:assert/strict';
import {isEmail,emailEnabled,ownerEmail,emailHtml,sendEmail} from '../src/phase691-email.mjs';

test('v0.786: isEmail validates addresses',()=>{
 assert.equal(isEmail('a@b.com'),true);assert.equal(isEmail('x@y.co.uk'),true);
 assert.equal(isEmail('nope'),false);assert.equal(isEmail(''),false);assert.equal(isEmail(null),false);
});
test('v0.786: disabled without env; sendEmail skips safely and never throws',async()=>{
 delete process.env.TCL_EMAIL_KEY;delete process.env.TCL_EMAIL_FROM;
 assert.equal(emailEnabled(),false);
 const r=await sendEmail({to:'a@b.com',subject:'s',html:'<b>h</b>'});
 assert.equal(r.ok,false);assert.equal(r.skipped,'email-not-configured');
});
test('v0.786: ownerEmail falls back PAYPAL→null and validates',()=>{
 delete process.env.TCL_OWNER_EMAIL;delete process.env.TCL_PAYPAL_EMAIL;
 assert.equal(ownerEmail(),null);
 process.env.TCL_PAYPAL_EMAIL='pay@example.com';assert.equal(ownerEmail(),'pay@example.com');
 process.env.TCL_OWNER_EMAIL='owner@example.com';assert.equal(ownerEmail(),'owner@example.com');
 delete process.env.TCL_OWNER_EMAIL;delete process.env.TCL_PAYPAL_EMAIL;
});
test('v0.786: enabled with env; no valid recipient is skipped (no network call)',async()=>{
 process.env.TCL_EMAIL_KEY='k';process.env.TCL_EMAIL_FROM='TCL <s@example.com>';
 assert.equal(emailEnabled(),true);
 const r=await sendEmail({to:'not-an-email',subject:'s',html:'h'});
 assert.equal(r.ok,false);assert.equal(r.skipped,'no-valid-recipient');
 delete process.env.TCL_EMAIL_KEY;delete process.env.TCL_EMAIL_FROM;
});
test('v0.786: emailHtml wraps content with branding',()=>{
 const h=emailHtml('Title',['one','two']);
 assert.ok(h.includes('Title')&&h.includes('one')&&h.includes('two')&&h.includes('TCL Security'));
});
