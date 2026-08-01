'use strict';
const UI = {
  esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  },
  el(html) { const t = document.createElement('template'); t.innerHTML = html.trim(); return t.content.firstElementChild; },
  toast(title, msg, isErr) {
    const wrap = document.getElementById('toast-wrap');
    const t = UI.el(`<div class="toast ${isErr ? 'err' : ''}"><div class="t">${UI.esc(title)}</div><div>${UI.esc(msg || '')}</div></div>`);
    wrap.appendChild(t);
    setTimeout(() => { t.style.transition = 'opacity .3s'; t.style.opacity = '0'; setTimeout(() => t.remove(), 320); }, 3400);
  },
  // minimal, safe markdown: **bold**, `code`, paragraphs. Input is escaped first.
  md(text) {
    const safe = UI.esc(text);
    return safe.split(/\n\n+/).map((para) => {
      let p = para
        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
        .replace(/`([^`]+)`/g, '<code>$1</code>')
        .replace(/\n/g, '<br>');
      return `<p>${p}</p>`;
    }).join('');
  },
  diffClass(d) { return d.toLowerCase(); },
  fmtTime(s) {
    if (!s) return '—';
    const d = new Date(s.replace(' ', 'T') + 'Z');
    if (isNaN(d)) return s;
    const diff = (Date.now() - d.getTime()) / 1000;
    if (diff < 60) return 'just now';
    if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
    if (diff < 86400) return Math.floor(diff / 3600) + 'h ago';
    return Math.floor(diff / 86400) + 'd ago';
  },
};

// Boot sequence — typed terminal lines, runs once.
function runBoot(done) {
  const boot = document.getElementById('boot');
  const lines = [
    '[ cspt-ctf ] initializing competition environment',
    '[ ok ] mounting target applications ........ 6 targets',
    '[ ok ] loading flag registry ............... 10 flags',
    '[ ok ] difficulty tiers .................... easy / medium / hard',
    '[ ok ] scoring + leaderboard service',
    '[ ok ] session authenticator',
    '',
    'cspt ctf ready.',
    'authenticate to begin.',
  ];
  let i = 0, txt = '';
  function step() {
    if (i < lines.length) {
      txt += lines[i] + '\n';
      boot.textContent = txt + '_';
      i++;
      setTimeout(step, i < 7 ? 120 : 260);
    } else {
      setTimeout(() => { boot.classList.add('done'); setTimeout(() => { boot.remove(); done(); }, 480); }, 350);
    }
  }
  step();
}
