'use strict';
const API = {
  async _req(method, path, body) {
    const opts = { method, headers: {}, credentials: 'same-origin' };
    if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
    const res = await fetch(path, opts);
    let data = null; try { data = await res.json(); } catch {}
    return { ok: res.ok, status: res.status, data };
  },
  get(p) { return this._req('GET', p); },
  post(p, b) { return this._req('POST', p, b); },

  me() { return this.get('/auth/me'); },
  register(username, password) { return this.post('/auth/register', { username, password }); },
  login(username, password) { return this.post('/auth/login', { username, password }); },
  logout() { return this.post('/auth/logout'); },
  changePassword(currentPassword, newPassword) { return this.post('/auth/change-password', { currentPassword, newPassword }); },

  challenges() { return this.get('/api2/challenges'); },
  challenge(id) { return this.get('/api2/challenge/' + encodeURIComponent(id)); },
  adminWriteups() { return this.get('/api2/admin/writeups'); },
  submit(id, flag) { return this.post('/api2/submit/' + encodeURIComponent(id), { flag }); },
  leaderboard() { return this.get('/api2/leaderboard'); },
  profile() { return this.get('/api2/profile'); },
  adminUsers() { return this.get('/api2/admin/users'); },
  adminSearch(q) { return this.get('/api2/admin/search?q=' + encodeURIComponent(q || '')); },
  adminReset(id) { return this.post('/api2/admin/reset/' + id); },
  adminSetPassword(id, opts) { return this.post('/api2/admin/set-password/' + id, opts || {}); },
};
