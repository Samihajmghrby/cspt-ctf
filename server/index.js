'use strict';
const express = require('express');
const path = require('path');
const crypto = require('crypto');
const D = require('./db');
const { CHALLENGES, byId, publicMeta, adminMeta, TIER } = require('./challenges');
const labs = require('./labs');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.CSPT_SECRET || 'dev-secret-change-me';

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// ---------- tiny signed-cookie session ----------
function sign(value) {
  const mac = crypto.createHmac('sha256', SECRET).update(value).digest('hex');
  return `${value}.${mac}`;
}
function unsign(signed) {
  if (!signed) return null;
  const i = signed.lastIndexOf('.');
  if (i < 0) return null;
  const value = signed.slice(0, i), mac = signed.slice(i + 1);
  const expect = crypto.createHmac('sha256', SECRET).update(value).digest('hex');
  const a = Buffer.from(mac), b = Buffer.from(expect);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return value;
}
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((c) => {
    const idx = c.indexOf('=');
    if (idx > -1) out[c.slice(0, idx).trim()] = decodeURIComponent(c.slice(idx + 1).trim());
  });
  return out;
}
function setSession(res, userId) {
  const token = sign(String(userId));
  res.setHeader('Set-Cookie', `cspt_sid=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/`);
}
function clearSession(res) {
  res.setHeader('Set-Cookie', 'cspt_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
}
app.use((req, res, next) => {
  const cookies = parseCookies(req);
  const raw = cookies['cspt_sid'];
  const uid = raw ? unsign(raw) : null;
  req.user = uid ? D.getUserById(Number(uid)) : null;
  next();
});
function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Authentication required.' });
  next();
}
function requireAdmin(req, res, next) {
  if (!req.user || !req.user.is_admin) return res.status(403).json({ error: 'Admin only.' });
  next();
}

// ============================================================
// VULNERABLE LABS  (mounted under /api so same-origin fetch works)
// ============================================================
app.use('/api', labs);

// ============================================================
// AUTH
// ============================================================
app.post('/auth/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Username and password required.' });
  if (!/^[A-Za-z0-9_]{3,24}$/.test(username))
    return res.status(400).json({ error: 'Username must be 3-24 chars: letters, numbers, underscore.' });
  if (String(password).length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  if (D.getUserByName(username)) return res.status(409).json({ error: 'Username already taken.' });
  const u = D.createUser(username, password, 0);
  setSession(res, u.id);
  res.json({ ok: true, user: { username: u.username, is_admin: !!u.is_admin, mustChangePassword: false } });
});
app.post('/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const u = D.authenticate(username, password);
  if (!u) return res.status(401).json({ error: 'Invalid credentials.' });
  setSession(res, u.id);
  res.json({ ok: true, user: { username: u.username, is_admin: !!u.is_admin, mustChangePassword: !!u.must_change_password } });
});
app.post('/auth/logout', (req, res) => { clearSession(res); res.json({ ok: true }); });
app.get('/auth/me', (req, res) => {
  if (!req.user) return res.json({ user: null });
  res.json({ user: { username: req.user.username, is_admin: !!req.user.is_admin, mustChangePassword: !!req.user.must_change_password } });
});

// A logged-in user sets a new password for themselves. Used both for the normal
// "change my password" action and to satisfy a forced change after an admin reset.
app.post('/auth/change-password', requireAuth, (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!newPassword || String(newPassword).length < 6)
    return res.status(400).json({ error: 'New password must be at least 6 characters.' });
  // If the account is NOT in forced-change state, require the current password.
  if (!req.user.must_change_password) {
    if (!currentPassword || !D.authenticate(req.user.username, currentPassword))
      return res.status(403).json({ error: 'Current password is incorrect.' });
  }
  D.setPassword(req.user.id, newPassword, false); // clears must_change_password
  res.json({ ok: true });
});

// ============================================================
// PLATFORM API
// ============================================================

// Which tiers are unlocked for this user (Easy always; Medium after >=1 Easy solved; Hard after >=1 Medium solved)
function unlockedTiers(userId) {
  const solved = new Set(D.getSolves(userId).map((s) => s.challenge_id));
  let easySolved = 0, medSolved = 0;
  for (const c of CHALLENGES) {
    if (!solved.has(c.id)) continue;
    if (c.difficulty === 'Easy') easySolved++;
    if (c.difficulty === 'Medium') medSolved++;
  }
  return { Easy: true, Medium: easySolved >= 1, Hard: medSolved >= 1 };
}

app.get('/api2/challenges', requireAuth, (req, res) => {
  const solved = new Set(D.getSolves(req.user.id).map((s) => s.challenge_id));
  const tiers = unlockedTiers(req.user.id);
  const list = CHALLENGES.map((c) => ({
    ...publicMeta(c),
    solved: solved.has(c.id),
    unlocked: tiers[c.difficulty],
  }));
  res.json({ challenges: list, tiers });
});

app.get('/api2/challenge/:id', requireAuth, (req, res) => {
  const c = byId[req.params.id];
  if (!c) return res.status(404).json({ error: 'No such challenge.' });
  const tiers = unlockedTiers(req.user.id);
  if (!tiers[c.difficulty]) return res.status(403).json({ error: 'This challenge is locked. Solve earlier tiers first.' });
  const solved = D.hasSolved(req.user.id, c.id);
  // Competitive CTF: no hints, no public writeup. Players get only the brief
  // and their own solved status. (Admins read the private writeup via the
  // admin endpoint below.)
  res.json({
    ...publicMeta(c),
    solved,
  });
});

// Admin-only: the private writeup (intended solution, root cause, references,
// detection, mitigation) plus the flag, for every challenge.
app.get('/api2/admin/writeups', requireAdmin, (req, res) => {
  res.json({ writeups: CHALLENGES.map(adminMeta) });
});
app.get('/api2/admin/writeup/:id', requireAdmin, (req, res) => {
  const c = byId[req.params.id];
  if (!c) return res.status(404).json({ error: 'No such challenge.' });
  res.json(adminMeta(c));
});

app.post('/api2/submit/:id', requireAuth, (req, res) => {
  const c = byId[req.params.id];
  if (!c) return res.status(404).json({ error: 'No such challenge.' });
  const tiers = unlockedTiers(req.user.id);
  if (!tiers[c.difficulty]) return res.status(403).json({ error: 'This challenge is locked.' });
  const flag = String(req.body?.flag || '').trim();
  if (!flag) return res.status(400).json({ error: 'Provide a flag.' });
  if (flag !== c.flag) return res.status(200).json({ correct: false, message: 'Incorrect flag. Keep digging.' });
  const isNew = D.recordSolve(req.user.id, c.id, c.points);
  res.json({
    correct: true,
    duplicate: !isNew,
    points: c.points,
    message: isNew ? `Flag captured. +${c.points} points awarded.` : 'Already solved — no duplicate points.',
  });
});

app.get('/api2/leaderboard', (req, res) => {
  res.json({ leaderboard: D.leaderboard(), recent: D.recentSolves(12) });
});

app.get('/api2/profile', requireAuth, (req, res) => {
  const solves = D.getSolves(req.user.id);
  const solvedIds = new Set(solves.map((s) => s.challenge_id));
  const total = CHALLENGES.length;
  const score = solves.reduce((a, s) => a + s.points, 0);
  const board = D.leaderboard();
  const rank = board.findIndex((u) => u.username === req.user.username) + 1;
  res.json({
    username: req.user.username,
    score,
    solvedCount: solves.length,
    total,
    completion: Math.round((solves.length / total) * 100),
    rank: rank || null,
    solved: CHALLENGES.filter((c) => solvedIds.has(c.id)).map((c) => ({
      id: c.id, title: c.title, app: c.app, difficulty: c.difficulty, points: c.points,
    })),
  });
});

// ============================================================
// ADMIN
// ============================================================
app.get('/api2/admin/users', requireAdmin, (req, res) => res.json({ users: D.allUsers() }));

// Admin: search users by partial username (case-insensitive).
app.get('/api2/admin/search', requireAdmin, (req, res) => {
  const term = String(req.query.q || '').trim();
  const users = term ? D.searchUsers(term) : D.allUsers().slice(0, 20).map((u) => ({
    id: u.id, username: u.username, is_admin: u.is_admin, created_at: u.created_at, must_change_password: u.must_change_password,
  }));
  res.json({ users });
});

app.post('/api2/admin/reset/:id', requireAdmin, (req, res) => {
  const target = D.getUserById(Number(req.params.id));
  if (!target) return res.status(404).json({ error: 'User not found.' });
  D.resetUser(target.id);
  res.json({ ok: true, reset: target.username });
});

// Admin: set a new password for a user (scrypt + fresh per-user salt), with an
// optional flag forcing the user to change it on next login.
function generatePassword() {
  // 12 chars, URL-safe, avoids ambiguous characters.
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  const bytes = crypto.randomBytes(12);
  let out = '';
  for (let i = 0; i < 12; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}
app.post('/api2/admin/set-password/:id', requireAdmin, (req, res) => {
  const target = D.getUserById(Number(req.params.id));
  if (!target) return res.status(404).json({ error: 'User not found.' });
  const body = req.body || {};
  const forceChange = body.forceChange !== false; // default: true
  let newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
  let generated = false;
  if (body.generate || !newPassword) {
    newPassword = generatePassword();
    generated = true;
  }
  if (String(newPassword).length < 6)
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  const okSet = D.setPassword(target.id, newPassword, forceChange);
  if (!okSet) return res.status(500).json({ error: 'Could not update password.' });
  // Return the new password ONCE so the admin can relay it to the user out-of-band.
  res.json({
    ok: true,
    username: target.username,
    newPassword,
    generated,
    forceChange: !!forceChange,
  });
});

// ============================================================
// STATIC
// ============================================================
app.use(express.static(path.join(__dirname, '..', 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, '..', 'public', 'index.html')));

app.listen(PORT, () => {
  console.log(`CSPT CTF running at http://localhost:${PORT}`);
});
