'use strict';
const { DatabaseSync } = require('node:sqlite');
const path = require('path');
const crypto = require('crypto');

const DB_PATH = process.env.CSPT_DB || path.join(__dirname, '..', 'db', 'cspt.db');
const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;

  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    pass_hash     TEXT NOT NULL,
    pass_salt     TEXT NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS solves (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL,
    challenge_id  TEXT NOT NULL,
    points        INTEGER NOT NULL,
    solved_at     TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(user_id, challenge_id),
    FOREIGN KEY(user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS hint_unlocks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL,
    challenge_id  TEXT NOT NULL,
    hint_index    INTEGER NOT NULL,
    UNIQUE(user_id, challenge_id, hint_index),
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
`);

// ---- migrations (idempotent; safe on pre-existing databases) ----
// Add must_change_password if an older database predates this column.
(() => {
  const cols = db.prepare(`PRAGMA table_info(users)`).all().map((c) => c.name);
  if (!cols.includes('must_change_password')) {
    db.exec(`ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0`);
  }
})();

// ---- password helpers (pure node crypto, scrypt) ----
function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash, salt };
}
function verifyPassword(password, salt, expected) {
  const { hash } = hashPassword(password, salt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(expected, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---- user ops ----
function createUser(username, password, isAdmin = 0) {
  const { hash, salt } = hashPassword(password);
  const stmt = db.prepare(
    'INSERT INTO users (username, pass_hash, pass_salt, is_admin) VALUES (?, ?, ?, ?)'
  );
  const info = stmt.run(username, hash, salt, isAdmin ? 1 : 0);
  return getUserById(info.lastInsertRowid);
}
function getUserByName(username) {
  return db.prepare('SELECT * FROM users WHERE username = ?').get(username);
}
function getUserById(id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}
function authenticate(username, password) {
  const u = getUserByName(username);
  if (!u) return null;
  if (!verifyPassword(password, u.pass_salt, u.pass_hash)) return null;
  return u;
}

// ---- solve ops ----
function recordSolve(userId, challengeId, points) {
  try {
    db.prepare(
      'INSERT INTO solves (user_id, challenge_id, points) VALUES (?, ?, ?)'
    ).run(userId, challengeId, points);
    return true; // newly solved
  } catch (e) {
    if (String(e.message).includes('UNIQUE')) return false; // duplicate
    throw e;
  }
}
function getSolves(userId) {
  return db
    .prepare('SELECT challenge_id, points, solved_at FROM solves WHERE user_id = ? ORDER BY solved_at')
    .all(userId);
}
function hasSolved(userId, challengeId) {
  return !!db
    .prepare('SELECT 1 FROM solves WHERE user_id = ? AND challenge_id = ?')
    .get(userId, challengeId);
}

// ---- hint ops ----
function unlockHint(userId, challengeId, hintIndex) {
  try {
    db.prepare(
      'INSERT INTO hint_unlocks (user_id, challenge_id, hint_index) VALUES (?, ?, ?)'
    ).run(userId, challengeId, hintIndex);
  } catch (e) { /* already unlocked */ }
}
function getUnlockedHints(userId, challengeId) {
  return db
    .prepare('SELECT hint_index FROM hint_unlocks WHERE user_id = ? AND challenge_id = ?')
    .all(userId, challengeId)
    .map((r) => r.hint_index);
}

// ---- leaderboard / stats ----
function leaderboard() {
  return db.prepare(`
    SELECT u.id, u.username,
           COALESCE(SUM(s.points), 0) AS score,
           COUNT(s.id) AS solved_count,
           MAX(s.solved_at) AS last_solve
    FROM users u
    LEFT JOIN solves s ON s.user_id = u.id
    WHERE u.is_admin = 0
    GROUP BY u.id
    ORDER BY score DESC, last_solve ASC, u.username ASC
  `).all();
}
function recentSolves(limit = 12) {
  return db.prepare(`
    SELECT u.username, s.challenge_id, s.points, s.solved_at
    FROM solves s JOIN users u ON u.id = s.user_id
    WHERE u.is_admin = 0
    ORDER BY s.solved_at DESC
    LIMIT ?
  `).all(limit);
}

// ---- admin ----
function allUsers() {
  return db.prepare(`
    SELECT u.id, u.username, u.is_admin, u.created_at, u.must_change_password,
           COALESCE(SUM(s.points),0) AS score, COUNT(s.id) AS solved_count
    FROM users u LEFT JOIN solves s ON s.user_id = u.id
    GROUP BY u.id ORDER BY u.id
  `).all();
}
function resetUser(userId) {
  db.prepare('DELETE FROM solves WHERE user_id = ?').run(userId);
  db.prepare('DELETE FROM hint_unlocks WHERE user_id = ?').run(userId);
}

// ---- password administration ----
// Re-hash a new password with the SAME mechanism used everywhere (scrypt + a
// freshly generated per-user salt) and optionally require the user to change it
// at next login.
function setPassword(userId, newPassword, forceChange) {
  const { hash, salt } = hashPassword(newPassword); // new random salt
  const info = db.prepare(
    'UPDATE users SET pass_hash = ?, pass_salt = ?, must_change_password = ? WHERE id = ?'
  ).run(hash, salt, forceChange ? 1 : 0, userId);
  return info.changes > 0;
}
// Clear the force-change flag (used after the user sets their own new password).
function clearMustChange(userId) {
  db.prepare('UPDATE users SET must_change_password = 0 WHERE id = ?').run(userId);
}
// Search users by (partial) username, case-insensitive.
function searchUsers(term, limit = 20) {
  return db.prepare(`
    SELECT id, username, is_admin, created_at, must_change_password
    FROM users
    WHERE username LIKE ? COLLATE NOCASE
    ORDER BY username
    LIMIT ?
  `).all('%' + term + '%', limit);
}

module.exports = {
  db, hashPassword, verifyPassword,
  createUser, getUserByName, getUserById, authenticate,
  recordSolve, getSolves, hasSolved,
  unlockHint, getUnlockedHints,
  leaderboard, recentSolves, allUsers, resetUser,
  setPassword, clearMustChange, searchUsers,
};
