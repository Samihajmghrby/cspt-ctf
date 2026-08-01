'use strict';

const State = { user: null };
const appEl = () => document.getElementById('app');

// ---------------- routing ----------------
function route() {
  const hash = location.hash || '#/';
  const [path, ...rest] = hash.slice(1).split('/').filter(Boolean);
  // require auth for everything except the auth page
  if (!State.user && path !== 'login') { location.hash = '#/login'; return; }
  if (State.user && path === 'login') { location.hash = '#/'; return; }
  // If the admin forced a password change, the user must complete it before anything else.
  if (State.user && State.user.mustChangePassword && path !== 'change-password') {
    location.hash = '#/change-password'; return;
  }

  renderChrome();
  setActiveNav(hash);

  switch (path) {
    case undefined: return viewHome();
    case 'challenges': return viewChallenges();
    case 'challenge': return viewChallenge(rest[0]);
    case 'leaderboard': return viewLeaderboard();
    case 'profile': return viewProfile();
    case 'admin': return viewAdmin();
    case 'change-password': return viewChangePassword();
    case 'login': return viewAuth();
    default: appEl().innerHTML = `<p class="dim">Unknown route.</p>`;
  }
}
window.addEventListener('hashchange', route);

function setActiveNav(hash) {
  document.querySelectorAll('#nav a').forEach((a) => {
    a.classList.toggle('active', a.getAttribute('href') === hash ||
      (hash.startsWith('#/challenge/') && a.getAttribute('href') === '#/challenges'));
  });
}

function renderChrome() {
  const top = document.getElementById('topbar');
  const nav = document.getElementById('nav');
  const nu = document.getElementById('nav-user');
  if (!State.user) { top.classList.add('hidden'); return; }
  top.classList.remove('hidden');
  let links = `
    <a href="#/">Console</a>
    <a href="#/challenges">Challenges</a>
    <a href="#/leaderboard">Leaderboard</a>
    <a href="#/profile">Profile</a>`;
  if (State.user.is_admin) links += `<a href="#/admin">Admin</a>`;
  nav.innerHTML = links;
  nu.innerHTML = `<span class="uname">${UI.esc(State.user.username)}</span>
    <a href="#/change-password" class="tag" style="margin-right:4px">change password</a>
    <button id="logout-btn">logout</button>`;
  document.getElementById('logout-btn').onclick = async () => {
    await API.logout(); State.user = null; location.hash = '#/login'; route();
  };
}

// ---------------- auth view ----------------
function viewAuth() {
  document.getElementById('topbar').classList.add('hidden');
  appEl().innerHTML = `
    <div class="auth-wrap">
      <div class="eyebrow">cspt ctf // access</div>
      <h1 style="margin:12px 0 6px">Authenticate</h1>
      <p class="dim" style="margin-bottom:26px">Every operator needs an account. Progress, score, and solved flags are tracked per user.</p>
      <div class="auth-tabs">
        <button id="tab-login" class="active">login</button>
        <button id="tab-reg">register</button>
      </div>
      <div class="field"><label>username</label><input id="au-user" autocomplete="username" placeholder="operator handle"></div>
      <div class="field"><label>password</label><input id="au-pass" type="password" autocomplete="current-password" placeholder="••••••"></div>
      <button id="au-submit" class="primary" style="width:100%">login</button>
      <div id="au-err" class="err"></div>
      <p class="tag" id="au-forgot" style="margin-top:16px">Forgot your password? Contact the administrator to have it reset.</p>
    </div>`;
  let mode = 'login';
  const setMode = (m) => {
    mode = m;
    document.getElementById('tab-login').classList.toggle('active', m === 'login');
    document.getElementById('tab-reg').classList.toggle('active', m === 'register');
    document.getElementById('au-submit').textContent = m;
    document.getElementById('au-forgot').style.display = m === 'login' ? '' : 'none';
  };
  document.getElementById('tab-login').onclick = () => setMode('login');
  document.getElementById('tab-reg').onclick = () => setMode('register');
  const submit = async () => {
    const u = document.getElementById('au-user').value.trim();
    const p = document.getElementById('au-pass').value;
    const errEl = document.getElementById('au-err'); errEl.textContent = '';
    const res = mode === 'login' ? await API.login(u, p) : await API.register(u, p);
    if (!res.ok) { errEl.textContent = res.data?.error || 'Request failed.'; return; }
    State.user = res.data.user;
    // If the admin forced a password change, route to the change-password screen.
    if (State.user.mustChangePassword) { location.hash = '#/change-password'; route(); return; }
    location.hash = '#/'; route();
  };
  document.getElementById('au-submit').onclick = submit;
  ['au-user', 'au-pass'].forEach((id) =>
    document.getElementById(id).addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); }));
}

// Forced/voluntary password change screen.
function viewChangePassword() {
  const forced = !!(State.user && State.user.mustChangePassword);
  document.getElementById('topbar').classList.toggle('hidden', forced);
  appEl().innerHTML = `
    <div class="auth-wrap">
      <div class="eyebrow">cspt ctf // account</div>
      <h1 style="margin:12px 0 6px">${forced ? 'Set a new password' : 'Change password'}</h1>
      <p class="dim" style="margin-bottom:24px">${forced
        ? 'Your password was reset by an administrator. Choose a new password to continue.'
        : 'Update the password for your account.'}</p>
      ${forced ? '' : `<div class="field"><label>current password</label><input id="cp-cur" type="password" autocomplete="current-password" placeholder="••••••"></div>`}
      <div class="field"><label>new password</label><input id="cp-new" type="password" autocomplete="new-password" placeholder="at least 6 characters"></div>
      <div class="field"><label>confirm new password</label><input id="cp-confirm" type="password" autocomplete="new-password" placeholder="repeat new password"></div>
      <button id="cp-submit" class="primary" style="width:100%">save new password</button>
      <div id="cp-err" class="err"></div>
    </div>`;
  const submit = async () => {
    const cur = forced ? '' : document.getElementById('cp-cur').value;
    const np = document.getElementById('cp-new').value;
    const cf = document.getElementById('cp-confirm').value;
    const errEl = document.getElementById('cp-err'); errEl.textContent = '';
    if (np.length < 6) { errEl.textContent = 'New password must be at least 6 characters.'; return; }
    if (np !== cf) { errEl.textContent = 'Passwords do not match.'; return; }
    const res = await API.changePassword(cur, np);
    if (!res.ok) { errEl.textContent = res.data?.error || 'Could not change password.'; return; }
    if (State.user) State.user.mustChangePassword = false;
    UI.toast('Password updated', 'Your new password is now active.');
    location.hash = '#/'; route();
  };
  document.getElementById('cp-submit').onclick = submit;
  ['cp-cur', 'cp-new', 'cp-confirm'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
  });
}

// ---------------- home / console ----------------
async function viewHome() {
  const a = appEl();
  a.innerHTML = `
    <div class="hero">
      <div class="eyebrow">cspt ctf // web exploitation</div>
      <h1>Six targets. Ten flags. No hints.</h1>
      <p class="lead">A competitive web-exploitation CTF. Every flag is hidden behind a real vulnerability in a running application, obtainable only through investigation and exploitation. Read the traffic, map the app, find the way through. Easy unlocks Medium; Medium unlocks Hard.</p>
      <div class="hero-cta">
        <a class="btn primary" href="#/challenges">Start hacking</a>
        <a class="btn" href="#/leaderboard">View leaderboard</a>
      </div>
      <div class="resolver" id="resolver">
        <div class="rh"><span class="dot"></span><span class="dot"></span><span class="dot"></span><span style="margin-left:8px">console</span></div>
        <div class="rb"><div class="pline" id="pline"></div></div>
      </div>
    </div>
    <div class="row">
      <div class="col" style="flex:2; min-width:300px">
        <div class="stats" id="home-stats"></div>
        <div class="spacer-l"></div>
        <div class="panel">
          <div class="panel-h"><span>your progress</span><a href="#/challenges" class="tag">open challenges →</a></div>
          <div class="panel-b" id="home-progress">loading…</div>
        </div>
      </div>
      <div class="col" style="min-width:280px">
        <div class="panel">
          <div class="panel-h"><span>recent solves</span></div>
          <div class="panel-b"><ul class="feed" id="home-feed"><li class="mute">loading…</li></ul></div>
        </div>
      </div>
    </div>`;

  animateResolver();

  const [chRes, lbRes, profRes] = await Promise.all([API.challenges(), API.leaderboard(), API.profile()]);
  const challenges = chRes.data?.challenges || [];
  const prof = profRes.data || {};
  const solved = challenges.filter((c) => c.solved).length;

  document.getElementById('home-stats').innerHTML = `
    <div class="stat"><div class="v">${solved}/${challenges.length}</div><div class="k">flags captured</div></div>
    <div class="stat"><div class="v">${prof.score ?? 0}</div><div class="k">points</div></div>
    <div class="stat"><div class="v">${prof.rank ? '#' + prof.rank : '—'}</div><div class="k">global rank</div></div>
    <div class="stat"><div class="v">${prof.completion ?? 0}%</div><div class="k">completion</div></div>`;

  // progress by tier
  const tiers = ['Easy', 'Medium', 'Hard'];
  document.getElementById('home-progress').innerHTML = tiers.map((t) => {
    const tc = challenges.filter((c) => c.difficulty === t);
    const ts = tc.filter((c) => c.solved).length;
    const pct = tc.length ? Math.round((ts / tc.length) * 100) : 0;
    return `<div style="margin-bottom:14px">
      <div style="display:flex;justify-content:space-between;margin-bottom:6px">
        <span class="badge ${t.toLowerCase()}">${t}</span>
        <span class="tag">${ts}/${tc.length}</span>
      </div>
      <div class="bar"><i style="width:${pct}%"></i></div>
    </div>`;
  }).join('');

  const feed = lbRes.data?.recent || [];
  document.getElementById('home-feed').innerHTML = feed.length
    ? feed.map((f) => `<li><span class="who">${UI.esc(f.username)}</span>
        <span class="what">${UI.esc(f.challenge_id)}</span>
        <span class="pts">+${f.points}</span></li>`).join('')
    : `<li class="mute">No solves yet. Be the first.</li>`;
}

// signature animation: a path with ../ collapsing to an internal endpoint
function animateResolver() {
  const target = document.getElementById('pline');
  if (!target) return;
  const lines = [
    { p: '$ ', t: 'whoami', c: 'op' },
    { p: '> ', t: 'enumerating targets ......... 6 online', c: 'ok' },
    { p: '> ', t: 'flags available ............. 10', c: 'ok' },
    { p: '> ', t: 'hints ....................... none', c: 'warn' },
    { p: '$ ', t: 'begin', c: 'op' },
  ];
  let li = 0, ci = 0, buf = '';
  function render(active) {
    target.innerHTML = buf + active + '<span class="cursor">█</span>';
  }
  function type() {
    if (!document.getElementById('pline')) return;
    if (li >= lines.length) { setTimeout(reset, 3000); return; }
    const line = lines[li];
    if (ci <= line.t.length) {
      const cls = line.c === 'warn' ? 'seg-up' : (line.c === 'ok' ? 'seg-out' : 'seg-dot');
      render('<span class="mute">' + line.p + '</span><span class="' + cls + '">' + UI.esc(line.t.slice(0, ci)) + '</span>');
      ci++;
      setTimeout(type, 26);
    } else {
      const cls = line.c === 'warn' ? 'seg-up' : (line.c === 'ok' ? 'seg-out' : 'seg-dot');
      buf += '<span class="mute">' + line.p + '</span><span class="' + cls + '">' + UI.esc(line.t) + '</span>\n';
      li++; ci = 0;
      setTimeout(type, 320);
    }
  }
  function reset() {
    if (!document.getElementById('pline')) return;
    li = 0; ci = 0; buf = '';
    type();
  }
  type();
}

// ---------------- challenges list ----------------
async function viewChallenges() {
  const a = appEl();
  a.innerHTML = `<div class="eyebrow">cspt ctf // challenges</div>
    <h1 style="margin:12px 0 8px">Targets</h1>
    <p class="dim" style="margin-bottom:8px;max-width:680px">Each target hides one or more flags. Capture an Easy flag to unlock Medium; capture a Medium to unlock Hard. No hints — investigate and exploit.</p>
    <div id="ch-list"><p class="mute">loading…</p></div>`;
  const res = await API.challenges();
  const challenges = res.data?.challenges || [];
  // group by app, preserve order
  const groups = {};
  const order = [];
  for (const c of challenges) { if (!groups[c.app]) { groups[c.app] = []; order.push(c.app); } groups[c.app].push(c); }

  const html = order.map((app) => {
    const items = groups[app].sort((x, y) => x.order - y.order);
    const solvedN = items.filter((c) => c.solved).length;
    return `<div class="app-group">
      <div class="app-group-h">
        <span class="name">${UI.esc(app)}</span>
        <span class="meta">${items.length} flag${items.length > 1 ? 's' : ''} · ${solvedN} solved</span>
      </div>
      <div class="grid">
        ${items.map(cardHtml).join('')}
      </div>
    </div>`;
  }).join('');
  document.getElementById('ch-list').innerHTML = html;

  document.querySelectorAll('.card[data-id]').forEach((card) => {
    card.onclick = () => {
      if (card.classList.contains('is-locked')) {
        UI.toast('Locked', 'Solve earlier tiers to unlock this challenge.', true); return;
      }
      location.hash = '#/challenge/' + card.dataset.id;
    };
  });
}

function cardHtml(c) {
  const locked = !c.unlocked;
  const statusBadge = c.solved ? `<span class="badge solved">solved</span>`
    : locked ? `<span class="badge locked">locked</span>` : '';
  return `<div class="card ${locked ? 'is-locked' : ''}" data-id="${UI.esc(c.id)}">
    <div class="ctop">
      <span class="badge ${c.difficulty.toLowerCase()}">${c.difficulty}</span>
      ${statusBadge}
    </div>
    <div class="ctitle">${UI.esc(c.title)}</div>
    <div class="cobj">${UI.esc(c.description)}</div>
    <div class="cfoot">
      <span class="tag">${UI.esc(c.id)}</span>
      <span class="pts">${c.points} pts</span>
    </div>
  </div>`;
}

// ---------------- challenge detail ----------------
async function viewChallenge(id) {
  const a = appEl();
  a.innerHTML = `<a class="back" href="#/challenges">← challenges</a><p class="mute">loading…</p>`;
  const res = await API.challenge(id);
  if (!res.ok) { a.innerHTML = `<a class="back" href="#/challenges">← challenges</a><p class="err">${UI.esc(res.data?.error || 'Unavailable.')}</p>`; return; }
  const c = res.data;
  renderChallenge(c);
}

function renderChallenge(c) {
  const a = appEl();
  const diff = c.difficulty.toLowerCase();
  a.innerHTML = `
    <a class="back" href="#/challenges">← challenges</a>
    <div class="cd-head">
      <div>
        <div class="eyebrow">${UI.esc(c.category || 'Web')} // ${UI.esc(c.app)}</div>
        <h1 style="margin-top:10px">${UI.esc(c.title)}</h1>
      </div>
    </div>
    <div class="cd-meta">
      <span class="badge ${diff}">${c.difficulty}</span>
      <span class="pts mono" style="color:var(--accent)">${c.points} pts</span>
      ${c.solved ? '<span class="badge solved">solved</span>' : ''}
    </div>

    <div class="row">
      <div class="col" style="flex:2;min-width:300px">
        <div class="section-label">Brief</div>
        <p>${UI.esc(c.description)}</p>
        ${c.target ? `<p style="margin-top:14px"><a class="btn primary" href="${UI.esc(c.target)}" target="_blank" rel="noopener">Launch target &nbsp;&#8599;</a>
          <span class="tag" style="margin-left:10px">opens the live application in a new tab</span></p>` : ''}

        <div class="section-label">Submit flag</div>
        <div class="flagbox">
          <input id="flag-input" placeholder="CSPT{...}" autocomplete="off" spellcheck="false">
          <button id="flag-submit" class="primary">submit</button>
        </div>
        <p class="tag" style="margin-top:8px">${c.solved
          ? 'You captured this flag.'
          : 'No hints. The flag is obtainable only by exploiting the application.'}</p>
      </div>

      <div class="col" style="min-width:260px">
        <div class="panel">
          <div class="panel-h"><span>status</span></div>
          <div class="panel-b">
            <div class="kv">
              <dt>category</dt><dd>${UI.esc(c.category || 'Web')}</dd>
              <dt>difficulty</dt><dd><span class="badge ${diff}">${c.difficulty}</span></dd>
              <dt>points</dt><dd class="mono" style="color:var(--accent)">${c.points}</dd>
              <dt>state</dt><dd>${c.solved ? '<span class="badge solved">solved</span>' : '<span class="tag">unsolved</span>'}</dd>
            </div>
          </div>
        </div>
      </div>
    </div>`;

  document.getElementById('flag-submit').onclick = () => submitFlag(c.id);
  document.getElementById('flag-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') submitFlag(c.id); });
}

async function submitFlag(id) {
  const input = document.getElementById('flag-input');
  const flag = input.value.trim();
  if (!flag) { UI.toast('Empty', 'Enter a flag first.', true); return; }
  const res = await API.submit(id, flag);
  if (!res.ok) { UI.toast('Error', res.data?.error || 'Submission failed.', true); return; }
  if (!res.data.correct) { UI.toast('Incorrect', res.data.message || 'Keep digging.', true); return; }
  if (res.data.duplicate) { UI.toast('Already solved', 'No duplicate points awarded.'); return; }
  UI.toast('Flag captured', `+${res.data.points} points awarded.`);
  // refresh detail to update solved state + user score
  const fresh = await API.challenge(id);
  if (fresh.ok) renderChallenge(fresh.data);
}

// ---------------- leaderboard ----------------
async function viewLeaderboard() {
  const a = appEl();
  a.innerHTML = `<div class="eyebrow">range // leaderboard</div>
    <h1 style="margin:12px 0 20px">Global Rankings</h1>
    <div class="row">
      <div class="col" style="flex:2;min-width:320px">
        <div class="panel"><div class="panel-h"><span>operators</span><span class="tag" id="lb-count"></span></div>
        <div id="lb-table"><p class="panel-b mute">loading…</p></div></div>
      </div>
      <div class="col" style="min-width:280px">
        <div class="panel"><div class="panel-h"><span>recent solves</span></div>
        <div class="panel-b"><ul class="feed" id="lb-feed"><li class="mute">loading…</li></ul></div></div>
      </div>
    </div>`;
  const res = await API.leaderboard();
  const board = res.data?.leaderboard || [];
  const recent = res.data?.recent || [];
  document.getElementById('lb-count').textContent = board.length + ' total';
  document.getElementById('lb-table').innerHTML = board.length ? `
    <table>
      <thead><tr><th>rank</th><th>operator</th><th>flags</th><th>last solve</th><th style="text-align:right">score</th></tr></thead>
      <tbody>${board.map((u, i) => {
        const me = State.user && u.username === State.user.username;
        return `<tr class="${me ? 'me-row' : ''}">
          <td class="rank r${i + 1}">${String(i + 1).padStart(2, '0')}</td>
          <td>${UI.esc(u.username)}${me ? ' <span class="tag">(you)</span>' : ''}</td>
          <td class="mono dim">${u.solved_count}</td>
          <td class="tag">${UI.fmtTime(u.last_solve)}</td>
          <td class="score-c">${u.score}</td>
        </tr>`;
      }).join('')}</tbody>
    </table>` : `<p class="panel-b mute">No operators ranked yet.</p>`;
  document.getElementById('lb-feed').innerHTML = recent.length
    ? recent.map((f) => `<li><span class="who">${UI.esc(f.username)}</span>
        <span class="what">${UI.esc(f.challenge_id)}</span><span class="pts">+${f.points}</span></li>`).join('')
    : `<li class="mute">No solves yet.</li>`;
}

// ---------------- profile ----------------
async function viewProfile() {
  const a = appEl();
  const res = await API.profile();
  if (!res.ok) { a.innerHTML = `<p class="err">Could not load profile.</p>`; return; }
  const p = res.data;
  const badges = computeBadges(p);
  a.innerHTML = `
    <div class="eyebrow">operator // profile</div>
    <h1 style="margin:12px 0 6px">${UI.esc(p.username)}</h1>
    <p class="dim mono" style="margin-bottom:24px">global rank ${p.rank ? '#' + p.rank : '—'}</p>
    <div class="stats">
      <div class="stat"><div class="v">${p.score}</div><div class="k">total score</div></div>
      <div class="stat"><div class="v">${p.solvedCount}/${p.total}</div><div class="k">flags captured</div></div>
      <div class="stat"><div class="v">${p.completion}%</div><div class="k">completion</div></div>
      <div class="stat"><div class="v">${p.rank ? '#' + p.rank : '—'}</div><div class="k">rank</div></div>
    </div>
    <div class="spacer-l"></div>
    <div class="row">
      <div class="col" style="flex:2;min-width:300px">
        <div class="section-label">Solved challenges</div>
        ${p.solved.length ? `<div class="grid">${p.solved.map((c) => `
          <div class="card" onclick="location.hash='#/challenge/${UI.esc(c.id)}'">
            <div class="ctop"><span class="badge ${c.difficulty.toLowerCase()}">${c.difficulty}</span><span class="badge solved">solved</span></div>
            <div class="ctitle">${UI.esc(c.title)}</div>
            <div class="cfoot"><span class="tag">${UI.esc(c.app)}</span><span class="pts">${c.points} pts</span></div>
          </div>`).join('')}</div>`
        : `<p class="mute">No flags captured yet. <a href="#/challenges" style="color:var(--accent)">Start solving →</a></p>`}
      </div>
      <div class="col" style="min-width:260px">
        <div class="section-label">Achievement badges</div>
        <div class="panel"><div class="panel-b">
          ${badges.map((b) => `<div style="display:flex;gap:10px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line)">
            <span class="badge ${b.earned ? 'solved' : 'locked'}">${b.earned ? 'earned' : 'locked'}</span>
            <div><div class="mono" style="font-size:13px;color:${b.earned ? 'var(--text)' : 'var(--text-mute)'}">${UI.esc(b.name)}</div>
            <div class="tag">${UI.esc(b.desc)}</div></div>
          </div>`).join('')}
        </div></div>
      </div>
    </div>`;
}

function computeBadges(p) {
  const byDiff = (d) => p.solved.filter((c) => c.difficulty === d).length;
  return [
    { name: 'First Blood', desc: 'Capture your first flag', earned: p.solvedCount >= 1 },
    { name: 'Traversal Initiate', desc: 'Solve all Easy challenges', earned: byDiff('Easy') >= 3 },
    { name: 'Chain Builder', desc: 'Solve 2+ Medium challenges', earned: byDiff('Medium') >= 2 },
    { name: 'Deep Diver', desc: 'Solve a Hard challenge', earned: byDiff('Hard') >= 1 },
    { name: 'Range Cleared', desc: 'Capture every flag', earned: p.completion === 100 },
  ];
}

// ---------------- admin ----------------
async function viewAdmin() {
  const a = appEl();
  if (!State.user?.is_admin) { a.innerHTML = `<p class="err">Admin access required.</p>`; return; }
  a.innerHTML = `<div class="eyebrow">cspt ctf // admin</div>
    <h1 style="margin:12px 0 20px">Admin Dashboard</h1>

    <div class="panel" style="margin-bottom:24px">
      <div class="panel-h"><span>password reset</span><span class="tag">scrypt + per-user salt</span></div>
      <div class="panel-b">
        <p class="dim small" style="margin-top:0">Search for a user, then set a new password or generate one. The new password is shown once so you can relay it to the user out-of-band.</p>
        <div class="row" style="margin-bottom:12px">
          <div style="flex:1"><label>search username</label><input id="pr-search" placeholder="type a username…" autocomplete="off"></div>
          <div class="narrow" style="flex:0 0 auto"><label>&nbsp;</label><button id="pr-search-btn">search</button></div>
        </div>
        <div id="pr-results"></div>
        <div id="pr-form" style="display:none"></div>
      </div>
    </div>

    <div class="panel" style="margin-bottom:24px"><div class="panel-h"><span>registered users</span><span class="tag" id="ad-count"></span></div>
    <div id="ad-table"><p class="panel-b mute">loading…</p></div></div>
    <div class="section-label">Private writeups (admin only)</div>
    <p class="dim" style="margin-bottom:14px;max-width:680px">Intended solution path, root cause, flag placement, detection, and mitigation for every challenge. Players never see this.</p>
    <div id="ad-writeups"><p class="mute">loading…</p></div>`;
  wirePasswordReset();
  await loadAdmin();
  await loadWriteups();
}

// ---- admin password reset UI ----
function wirePasswordReset() {
  const run = async () => {
    const q = document.getElementById('pr-search').value.trim();
    const res = await API.adminSearch(q);
    const users = res.data?.users || [];
    const box = document.getElementById('pr-results');
    if (!users.length) { box.innerHTML = `<p class="tag">No matching users.</p>`; return; }
    box.innerHTML = `<ul class="list" style="margin-bottom:0">${users.map((u) => `
      <li data-uid="${u.id}" data-uname="${UI.esc(u.username)}">
        <span style="flex:1">${UI.esc(u.username)} ${u.is_admin ? '<span class="pill">admin</span>' : ''} ${u.must_change_password ? '<span class="pill">must change</span>' : ''}</span>
        <button class="pr-pick ghost" data-uid="${u.id}" data-uname="${UI.esc(u.username)}">set password</button>
      </li>`).join('')}</ul>`;
    document.querySelectorAll('.pr-pick').forEach((b) => {
      b.onclick = () => openResetForm(b.dataset.uid, b.dataset.uname);
    });
  };
  document.getElementById('pr-search-btn').onclick = run;
  document.getElementById('pr-search').addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
}

function openResetForm(uid, uname) {
  const form = document.getElementById('pr-form');
  form.style.display = '';
  form.innerHTML = `
    <div class="panel" style="margin-top:14px;background:var(--bg-1)">
      <div class="panel-h"><span>set password for ${UI.esc(uname)}</span></div>
      <div class="panel-b">
        <div class="row" style="margin-bottom:10px">
          <div style="flex:1"><label>new password (leave blank to generate)</label>
            <input id="pr-pass" placeholder="at least 6 characters, or blank to auto-generate" autocomplete="off"></div>
        </div>
        <label style="display:flex;align-items:center;gap:8px;cursor:pointer;margin-bottom:14px">
          <input type="checkbox" id="pr-force" checked style="width:auto">
          <span class="small">Require this user to change the password on next login</span>
        </label>
        <div class="row">
          <div class="narrow" style="flex:0 0 auto"><button id="pr-save">save new password</button></div>
          <div class="narrow" style="flex:0 0 auto"><button id="pr-cancel" class="ghost">cancel</button></div>
        </div>
        <div id="pr-result" style="margin-top:14px"></div>
      </div>
    </div>`;
  document.getElementById('pr-cancel').onclick = () => { form.style.display = 'none'; form.innerHTML = ''; };
  document.getElementById('pr-save').onclick = async () => {
    const pass = document.getElementById('pr-pass').value;
    const force = document.getElementById('pr-force').checked;
    const opts = { forceChange: force };
    if (pass.trim() === '') opts.generate = true; else opts.newPassword = pass;
    const res = await API.adminSetPassword(uid, opts);
    const out = document.getElementById('pr-result');
    if (!res.ok) { out.innerHTML = `<p class="err">${UI.esc(res.data?.error || 'Failed to set password.')}</p>`; return; }
    out.innerHTML = `
      <div class="panel" style="border-color:var(--accent-dim)"><div class="panel-b">
        <p style="margin-top:0"><strong style="color:var(--accent)">Password updated for ${UI.esc(res.data.username)}.</strong></p>
        <div class="kv">
          <dt>new password</dt><dd class="mono" style="color:var(--accent)">${UI.esc(res.data.newPassword)}</dd>
          <dt>generated</dt><dd>${res.data.generated ? 'yes (auto)' : 'no (admin-supplied)'}</dd>
          <dt>force change</dt><dd>${res.data.forceChange ? 'yes — user must change at next login' : 'no'}</dd>
        </div>
        <p class="tag" style="margin-top:10px">Relay this password to the user securely. It is shown only once.</p>
      </div></div>`;
    UI.toast('Password reset', `New password set for ${res.data.username}.`);
    loadAdmin();
  };
}

async function loadWriteups() {
  const res = await API.adminWriteups();
  const w = res.data?.writeups || [];
  document.getElementById('ad-writeups').innerHTML = w.map((c) => {
    const pw = c.privateWriteup || {};
    const refs = (pw.references || []).map((r) => `<li>${UI.esc(r)}</li>`).join('');
    return `<div class="panel" style="margin-bottom:12px">
      <div class="panel-h">
        <span>${UI.esc(c.title)} <span class="tag">${UI.esc(c.id)}</span></span>
        <span class="badge ${c.difficulty.toLowerCase()}">${c.difficulty}</span>
      </div>
      <div class="panel-b">
        <div class="kv">
          <dt>flag</dt><dd class="mono" style="color:var(--accent)">${UI.esc(c.flag)}</dd>
          <dt>solution</dt><dd>${UI.esc(pw.solution || '')}</dd>
          <dt>root cause</dt><dd>${UI.esc(pw.rootCause || '')}</dd>
          <dt>flag placement</dt><dd>${UI.esc(pw.flagPlacement || '')}</dd>
          <dt>detection</dt><dd>${UI.esc(pw.detection || '')}</dd>
          <dt>mitigation</dt><dd>${UI.esc(pw.mitigation || '')}</dd>
        </div>
        <div class="section-label" style="margin-top:14px">References</div>
        <ul class="refs">${refs}</ul>
      </div>
    </div>`;
  }).join('');
}

async function loadAdmin() {
  const res = await API.adminUsers();
  const users = res.data?.users || [];
  document.getElementById('ad-count').textContent = users.length + ' total';
  document.getElementById('ad-table').innerHTML = `
    <table>
      <thead><tr><th>id</th><th>username</th><th>role</th><th>flags</th><th>score</th><th>joined</th><th></th></tr></thead>
      <tbody>${users.map((u) => `<tr>
        <td class="mono dim">${u.id}</td>
        <td>${UI.esc(u.username)}</td>
        <td>${u.is_admin ? '<span class="badge solved">admin</span>' : '<span class="tag">user</span>'}</td>
        <td class="mono dim">${u.solved_count}</td>
        <td class="score-c">${u.score}</td>
        <td class="tag">${UI.esc((u.created_at || '').split(' ')[0])}</td>
        <td>${u.is_admin ? '' : `<button class="ad-setpass ghost" data-id="${u.id}" data-name="${UI.esc(u.username)}">set password</button> <button class="ad-reset" data-id="${u.id}" data-name="${UI.esc(u.username)}">reset</button>`}</td>
      </tr>`).join('')}</tbody>
    </table>`;
  document.querySelectorAll('.ad-setpass').forEach((btn) => {
    btn.onclick = () => {
      openResetForm(btn.dataset.id, btn.dataset.name);
      document.getElementById('pr-form').scrollIntoView({ behavior: 'smooth', block: 'center' });
    };
  });
  document.querySelectorAll('.ad-reset').forEach((btn) => {
    btn.onclick = async () => {
      if (!confirm(`Reset all progress for "${btn.dataset.name}"? This clears their solves.`)) return;
      const r = await API.adminReset(btn.dataset.id);
      if (r.ok) { UI.toast('User reset', `${btn.dataset.name} progress cleared.`); loadAdmin(); }
      else UI.toast('Error', r.data?.error || 'Reset failed.', true);
    };
  });
}

// ---------------- bootstrap ----------------
(async function init() {
  const me = await API.me();
  State.user = me.data?.user || null;
  const start = () => { route(); };
  // run boot animation only once per tab session
  if (!sessionStorage.getItem('cspt_booted')) {
    sessionStorage.setItem('cspt_booted', '1');
    runBoot(start);
  } else {
    const b = document.getElementById('boot'); if (b) b.remove();
    start();
  }
})();
