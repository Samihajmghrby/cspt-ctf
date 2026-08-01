'use strict';
// Browser test for the admin-driven password reset feature and the forced
// change-password flow, driven entirely through the real UI.

const { chromium } = require('playwright');
const BASE = process.env.BASE || 'http://localhost:3000';
const CHROME = '/opt/pw-browsers/chromium-1194/chrome-linux/chrome';

let pass = 0, fail = 0;
const ok = (n, c, x) => { if (c) { pass++; console.log('  PASS', n); } else { fail++; console.log('  FAIL', n, x !== undefined ? JSON.stringify(x).slice(0, 200) : ''); } };

async function register(page, username, password) {
  await page.goto(BASE + '/#/login', { waitUntil: 'domcontentloaded' });
  await page.evaluate(() => sessionStorage.setItem('cspt_booted', '1'));
  await page.goto(BASE + '/#/login', { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#tab-reg', { timeout: 8000 });
  await page.click('#tab-reg');
  await page.fill('#au-user', username);
  await page.fill('#au-pass', password);
  await page.click('#au-submit');
  await page.waitForSelector('.topbar:not(.hidden)', { timeout: 8000 });
}
async function login(page, username, password) {
  await page.goto(BASE + '/#/login', { waitUntil: 'domcontentloaded' });
  await page.evaluate(() => sessionStorage.setItem('cspt_booted', '1'));
  await page.goto(BASE + '/#/login', { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#au-user', { timeout: 8000 });
  await page.fill('#au-user', username);
  await page.fill('#au-pass', password);
  await page.click('#au-submit');
}

(async () => {
  const browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] });
  const victimName = 'pwvictim_' + Date.now();

  // 1) Login page shows the forgot-password message
  const p0 = await browser.newPage();
  await p0.goto(BASE + '/#/login', { waitUntil: 'domcontentloaded' });
  await p0.evaluate(() => sessionStorage.setItem('cspt_booted', '1'));
  await p0.goto(BASE + '/#/login', { waitUntil: 'domcontentloaded' });
  await p0.waitForSelector('#au-forgot', { timeout: 8000 });
  const forgot = await p0.textContent('#au-forgot');
  ok('login shows "Contact the administrator" message', /contact the administrator/i.test(forgot), { forgot });

  // 2) Register a victim user
  await register(p0, victimName, 'origpass1');
  ok('victim registered + logged in', true);
  await p0.close();

  // 3) Admin logs in and resets the victim's password through the dashboard UI
  const pa = await browser.newContext().then((c) => c.newPage());
  await login(pa, 'admin', 'admin12345');
  await pa.waitForSelector('.topbar:not(.hidden)', { timeout: 8000 });
  await pa.goto(BASE + '/#/admin', { waitUntil: 'domcontentloaded' });
  await pa.waitForSelector('#pr-search', { timeout: 8000 });
  // search
  await pa.fill('#pr-search', victimName.slice(0, 8));
  await pa.click('#pr-search-btn');
  await pa.waitForFunction((u) => document.getElementById('pr-results').textContent.includes(u), victimName, { timeout: 8000 });
  ok('admin search lists the victim', true);
  // open reset form for that user
  await pa.click('.pr-pick');
  await pa.waitForSelector('#pr-pass', { timeout: 8000 });
  // set an explicit password, keep force-change checked (default)
  await pa.fill('#pr-pass', 'reset_pw_99');
  await pa.click('#pr-save');
  await pa.waitForFunction(() => /new password/i.test(document.getElementById('pr-result').textContent), { timeout: 8000 });
  const result = await pa.textContent('#pr-result');
  ok('admin UI confirms new password shown once', /reset_pw_99/.test(result), { sample: result.slice(0, 120) });
  ok('admin UI states force-change is on', /user must change at next login/i.test(result), { sample: result.slice(0, 200) });
  await pa.close();

  // 4) Victim: old password fails, new password works and forces a change
  const pv = await browser.newContext().then((c) => c.newPage());
  await login(pv, victimName, 'origpass1');
  await pv.waitForSelector('#au-err', { timeout: 8000 });
  await pv.waitForFunction(() => /invalid credentials/i.test(document.getElementById('au-err').textContent), { timeout: 8000 }).catch(() => {});
  const err = await pv.textContent('#au-err');
  ok('victim old password rejected', /invalid credentials/i.test(err), { err });

  // login with the admin-set password -> should land on forced change-password screen
  await login(pv, victimName, 'reset_pw_99');
  await pv.waitForFunction(() => location.hash === '#/change-password', { timeout: 8000 });
  await pv.waitForSelector('#cp-new', { timeout: 8000 });
  ok('victim is forced to change-password screen', true);
  // forced screen should NOT ask for current password
  const hasCur = await pv.$('#cp-cur');
  ok('forced screen omits current-password field', !hasCur);
  // try mismatch first
  await pv.fill('#cp-new', 'finalpass1');
  await pv.fill('#cp-confirm', 'different1');
  await pv.click('#cp-submit');
  await pv.waitForFunction(() => /do not match/i.test(document.getElementById('cp-err').textContent), { timeout: 8000 });
  ok('mismatch is rejected client-side', true);
  // now set a valid matching password
  await pv.fill('#cp-new', 'finalpass1');
  await pv.fill('#cp-confirm', 'finalpass1');
  await pv.click('#cp-submit');
  await pv.waitForFunction(() => location.hash === '#/' || location.hash === '', { timeout: 8000 });
  await pv.waitForSelector('.topbar:not(.hidden)', { timeout: 8000 });
  ok('after change, victim reaches the console', true);
  await pv.close();

  // 5) Victim can log in with the new password, and is no longer forced
  const pv2 = await browser.newContext().then((c) => c.newPage());
  await login(pv2, victimName, 'finalpass1');
  await pv2.waitForSelector('.topbar:not(.hidden)', { timeout: 8000 });
  const onChange = await pv2.evaluate(() => location.hash === '#/change-password');
  ok('victim no longer forced to change', !onChange);
  await pv2.close();

  await browser.close();
  console.log(`\nRESULT: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.log('HARNESS ERROR', e.stack || e); process.exit(2); });
