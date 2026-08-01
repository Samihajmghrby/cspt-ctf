'use strict';
setTimeout(()=>{console.log("WATCHDOG EXIT");process.exit(2);}, 12000);process.on("unhandledRejection",e=>{console.log("UNHANDLED",e);process.exit(3);});
// Boots the app in-process, runs lab + flow tests, prints results, exits.
process.env.CSPT_DB = '/tmp/cspt-test.db';
const fs = require('fs');
try { fs.unlinkSync('/tmp/cspt-test.db'); } catch {}
try { fs.unlinkSync('/tmp/cspt-test.db-wal'); } catch {}
try { fs.unlinkSync('/tmp/cspt-test.db-shm'); } catch {}

const http = require('http');
const D = require('./server/db');
D.createUser('admin', 'admin12345', 1);

// Load app by requiring index but prevent it from listening on a fixed port:
// index.js calls app.listen; we instead re-import express app pieces. Simplest:
// spin the real server on an ephemeral port by requiring a thin variant.
const express = require('express');
// Rebuild a minimal app identical to index by requiring its router pieces is hard;
// instead just start index.js's listener on PORT and talk to it.
process.env.PORT = '34567';
require('./server/index.js');

const BASE = 'http://localhost:34567';
function req(method, path, { body, cookie, headers } = {}) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const u = new URL(BASE + path);
    const opts = {
      method, hostname: u.hostname, port: u.port, path: u.pathname + u.search,
      headers: { 'Content-Type': 'application/json', ...(headers || {}) },
    };
    if (cookie) opts.headers['Cookie'] = cookie;
    if (data) opts.headers['Content-Length'] = Buffer.byteLength(data);
    const r = http.request(opts, (res) => {
      let buf = '';
      res.on('data', (c) => (buf += c));
      res.on('end', () => {
        let json = null; try { json = JSON.parse(buf); } catch {}
        resolve({ status: res.statusCode, json, raw: buf, setCookie: res.headers['set-cookie'] });
      });
    });
    r.on('error', reject);
    if (data) r.write(data);
    r.end();
  });
}

let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { pass++; console.log('  PASS', name); }
  else { fail++; console.log('  FAIL', name, extra ? JSON.stringify(extra) : ''); }
}

(async () => {
  await new Promise((r) => setTimeout(r, 600));

  // ---- LAB exploitation tests (no auth needed for labs) ----
  console.log('\n[Labs] CSPT exploitation reachability');
  let r;
  r = await req('GET', '/api/helpdesk/tickets/4');
  check('helpdesk intended ticket', r.json?.ticket?.id === 4, r.json);
  r = await req('GET', '/api/helpdesk/tickets/../config/internal');
  check('F1 basic traversal flag', r.json?.flag?.startsWith('CSPT{basic'), r.json);
  r = await req('GET', '/api/helpdesk/search/..%2f..%2faudit%2fsecret');
  check('F2 encoded traversal flag', r.json?.flag?.startsWith('CSPT{encoded'), r.json);
  r = await req('GET', '/api/helpdesk/notes/....//....//admin//notes');
  check('F3 normalization flag', r.json?.flag?.startsWith('CSPT{normalization'), r.json);

  r = await req('GET', '/api/shop/reviews/50');
  check('shop intended review', !!r.json?.body, r.json);
  r = await req('GET', '/api/shop/reviews/../internal/orders/1001');
  check('F4 IDOR flag', r.json?.flag?.startsWith('CSPT{cspt_to_idop'), r.json);
  r = await req('GET', '/api/shop/reviews/../internal/draft/preview');
  check('F5 XSS payload body present', /onerror=/.test(r.json?.body || ''), r.json);
  r = await req('GET', '/api/shop/avatar/proxy/../../internal/session/rotate/1001');
  check('F6 ATO token flag', r.json?.token?.startsWith('CSPT{multistep_cspt_chain'), r.json);

  r = await req('GET', '/api/metrics/widget/../internal/metadata/latest');
  check('F7 SSRF metadata flag', r.json?.flag?.startsWith('CSPT{cspt_to_ssrf'), r.json);

  // CDN poisoning: poison via traversal+query-key, then read public
  const poison = await req('GET', '/api/cache/asset/private/report?key=banner');
  const read = await req('GET', '/api/cache/asset/public/banner?key=banner');
  check('F8 cache poisoning flag', read.json?.body?.flag?.startsWith('CSPT{cspt_poisons'), { poison: poison.json, read: read.json });

  r = await req('POST', '/api/bank/profile/../internal/transfer/confirm');
  check('F9 CSRF flag', r.json?.flag?.startsWith('CSPT{cspt_to_csrf'), r.json);

  r = await req('GET', '/api/gw/route/../internal/services');
  check('GW stage1 registry lists vault', /vault/.test(r.raw), r.json);
  r = await req('GET', '/api/gw/route/../internal/services/vault');
  check('F10 vault flag', r.json?.flag?.startsWith('CSPT{multistep_discovery'), r.json);

  // ---- Platform flow ----
  console.log('\n[Platform] auth + submit + gating');
  r = await req('POST', '/auth/register', { body: { username: 'tester1', password: 'pass123' } });
  const cookie = r.setCookie?.[0]?.split(';')[0];
  check('register sets session', !!cookie, r.json);

  r = await req('GET', '/api2/challenges', { cookie });
  const meds = r.json.challenges.filter((c) => c.difficulty === 'Medium');
  check('medium locked initially', meds.every((c) => !c.unlocked), meds.map((c) => c.unlocked));

  // submit wrong flag
  r = await req('POST', '/api2/submit/hd-1', { cookie, body: { flag: 'CSPT{wrong}' } });
  check('wrong flag rejected', r.json?.correct === false, r.json);
  // submit right flag
  r = await req('POST', '/api2/submit/hd-1', { cookie, body: { flag: 'CSPT{basic_traversal_breaks_the_ticket_path}' } });
  check('correct flag awards points', r.json?.correct === true && r.json?.points === 100, r.json);
  // duplicate
  r = await req('POST', '/api2/submit/hd-1', { cookie, body: { flag: 'CSPT{basic_traversal_breaks_the_ticket_path}' } });
  check('duplicate gives no points', r.json?.duplicate === true, r.json);

  // medium now unlocked
  r = await req('GET', '/api2/challenges', { cookie });
  const medsNow = r.json.challenges.filter((c) => c.difficulty === 'Medium');
  check('medium unlocked after 1 easy', medsNow.every((c) => c.unlocked), medsNow.map((c) => c.unlocked));
  const hardNow = r.json.challenges.filter((c) => c.difficulty === 'Hard');
  check('hard still locked', hardNow.every((c) => !c.unlocked), hardNow.map((c) => c.unlocked));

  // CTF style: challenge detail never exposes hints or a public writeup
  r = await req('GET', '/api2/challenge/sf-1', { cookie });
  check('no public writeup field', r.json?.writeup === undefined, { keys: Object.keys(r.json || {}) });
  check('no public hints field', r.json?.hints === undefined, { keys: Object.keys(r.json || {}) });
  check('public detail has description', typeof r.json?.description === 'string' && r.json.description.length > 0, r.json);
  check('public detail hides flag', r.json?.flag === undefined, r.json);
  // hint endpoint removed entirely
  r = await req('POST', '/api2/hint/sf-1', { cookie, body: { index: 0 } });
  check('hint endpoint is gone (404)', r.status === 404, r.status);
  // non-admin cannot read private writeups
  r = await req('GET', '/api2/admin/writeups', { cookie });
  check('non-admin blocked from writeups', r.status === 403, r.status);
  // solve sf-1 (solved state still tracked, but no writeup is returned to players)
  await req('POST', '/api2/submit/sf-1', { cookie, body: { flag: 'CSPT{cspt_to_idop_internal_orders_exposed}' } });
  r = await req('GET', '/api2/challenge/sf-1', { cookie });
  check('solved state reflected, still no writeup', r.json?.solved === true && r.json?.writeup === undefined, r.json);

  // leaderboard reflects score
  r = await req('GET', '/api2/leaderboard');
  const me = r.json.leaderboard.find((u) => u.username === 'tester1');
  check('leaderboard shows score', me && me.score === 350, me);

  // profile
  r = await req('GET', '/api2/profile', { cookie });
  check('profile completion correct', r.json?.solvedCount === 2 && r.json?.completion === 20, r.json);

  // admin gating
  r = await req('GET', '/api2/admin/users', { cookie });
  check('non-admin blocked from admin', r.status === 403, r.status);

  // admin CAN read private writeups (with full detail + references)
  const adminLogin = await req('POST', '/auth/login', { body: { username: 'admin', password: 'admin12345' } });
  const adminCookie = adminLogin.setCookie?.[0]?.split(';')[0];
  r = await req('GET', '/api2/admin/writeups', { cookie: adminCookie });
  const wlist = r.json?.writeups || [];
  check('admin gets 10 private writeups', wlist.length === 10, { n: wlist.length });
  const sample = wlist.find((w) => w.id === 'sf-1');
  check('private writeup has solution + references', !!sample?.privateWriteup?.solution && Array.isArray(sample?.privateWriteup?.references) && sample.privateWriteup.references.length > 0, sample?.privateWriteup);
  check('private writeup includes the flag', sample?.flag === 'CSPT{cspt_to_idop_internal_orders_exposed}', { flag: sample?.flag });

  // ---- Admin-driven password reset ----
  console.log('\n[Auth] admin password reset + forced change');
  // make a victim user
  let vr = await req('POST', '/auth/register', { body: { username: 'victim1', password: 'origpass1' } });
  const victimCookie0 = vr.setCookie?.[0]?.split(';')[0];
  check('victim registered', vr.status === 200 && !!victimCookie0, vr.json);
  // find victim id from admin user list
  r = await req('GET', '/api2/admin/users', { cookie: adminCookie });
  const victim = (r.json.users || []).find((u) => u.username === 'victim1');
  check('admin sees victim in users', !!victim, victim);

  // non-admin cannot search or set-password
  r = await req('GET', '/api2/admin/search?q=victim', { cookie: victimCookie0 });
  check('non-admin blocked from admin search', r.status === 403, r.status);
  r = await req('POST', '/api2/admin/set-password/' + victim.id, { cookie: victimCookie0, body: { newPassword: 'hacked123' } });
  check('non-admin blocked from set-password', r.status === 403, r.status);

  // admin search finds the victim
  r = await req('GET', '/api2/admin/search?q=vic', { cookie: adminCookie });
  check('admin search finds victim', (r.json.users || []).some((u) => u.username === 'victim1'), r.json);

  // admin sets an explicit new password with force-change
  r = await req('POST', '/api2/admin/set-password/' + victim.id, { cookie: adminCookie, body: { newPassword: 'adminset123', forceChange: true } });
  check('admin set explicit password ok', r.json?.ok === true && r.json?.newPassword === 'adminset123' && r.json?.forceChange === true, r.json);

  // old password no longer works; new password works and reports mustChangePassword
  r = await req('POST', '/auth/login', { body: { username: 'victim1', password: 'origpass1' } });
  check('old password rejected after reset', r.status === 401, r.status);
  r = await req('POST', '/auth/login', { body: { username: 'victim1', password: 'adminset123' } });
  const victimCookie1 = r.setCookie?.[0]?.split(';')[0];
  check('new password works', r.status === 200 && !!victimCookie1, r.json);
  check('login flags mustChangePassword', r.json?.user?.mustChangePassword === true, r.json?.user);
  // /auth/me also reflects it
  r = await req('GET', '/auth/me', { cookie: victimCookie1 });
  check('me reflects mustChangePassword', r.json?.user?.mustChangePassword === true, r.json?.user);

  // while forced, user can change WITHOUT supplying current password
  r = await req('POST', '/auth/change-password', { cookie: victimCookie1, body: { newPassword: 'victimnew1' } });
  check('forced change accepted without current pw', r.json?.ok === true, r.json);
  // flag cleared now
  r = await req('GET', '/auth/me', { cookie: victimCookie1 });
  check('mustChangePassword cleared after change', r.json?.user?.mustChangePassword === false, r.json?.user);
  // the changed password authenticates
  r = await req('POST', '/auth/login', { body: { username: 'victim1', password: 'victimnew1' } });
  const victimCookie2 = r.setCookie?.[0]?.split(';')[0];
  check('changed password authenticates', r.status === 200, r.json);

  // a normal (non-forced) change requires the correct current password
  r = await req('POST', '/auth/change-password', { cookie: victimCookie2, body: { currentPassword: 'wrong', newPassword: 'whatever1' } });
  check('non-forced change rejects wrong current pw', r.status === 403, r.status);
  r = await req('POST', '/auth/change-password', { cookie: victimCookie2, body: { currentPassword: 'victimnew1', newPassword: 'victimfinal1' } });
  check('non-forced change accepts correct current pw', r.json?.ok === true, r.json);

  // admin can GENERATE a password (no newPassword provided)
  r = await req('POST', '/api2/admin/set-password/' + victim.id, { cookie: adminCookie, body: { generate: true, forceChange: false } });
  check('admin generated a password', r.json?.ok === true && r.json?.generated === true && typeof r.json?.newPassword === 'string' && r.json.newPassword.length >= 12, { p: r.json?.newPassword });
  check('generated reset without force does not set flag', r.json?.forceChange === false, r.json);
  // generated password actually logs in and is not forced
  r = await req('POST', '/auth/login', { body: { username: 'victim1', password: r.json.newPassword } });
  check('generated password authenticates, not forced', r.status === 200 && r.json?.user?.mustChangePassword === false, r.json?.user);

  // set-password on a missing user 404s
  r = await req('POST', '/api2/admin/set-password/999999', { cookie: adminCookie, body: { newPassword: 'whatever1' } });
  check('set-password on missing user 404s', r.status === 404, r.status);
  // short password rejected
  r = await req('POST', '/api2/admin/set-password/' + victim.id, { cookie: adminCookie, body: { newPassword: '123' } });
  check('short explicit password rejected', r.status === 400, r.status);

  console.log(`\nRESULT: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
