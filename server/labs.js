'use strict';
// Target application backends.
//
// Each target mounts a router on its own prefix. The applications construct
// request URLs on the client from user-influenced values; this server resolves
// those requests as a permissive router would.
//
// Discovery design: responses, errors, and small debug/registry artifacts leak
// the EXISTENCE of internal namespaces the way a real backend leaks them in
// assessments (HAL-style _links, service registries, verbose 404s, a debug
// route index). A researcher enumerates from those breadcrumbs to the target;
// no endpoint requires blind-guessing a random word.

const express = require('express');
const { byId } = require('./challenges');

const router = express.Router();
const F = (id) => byId[id].flag;

function resolveSegments(rawAfterPrefix) {
  let decoded;
  try { decoded = decodeURIComponent(rawAfterPrefix); } catch { decoded = rawAfterPrefix; }
  return resolveAfterStrip(decoded);
}
function resolveAfterStrip(decoded) {
  const parts = decoded.split('/').filter((s) => s.length > 0);
  const stack = [];
  for (const p of parts) {
    if (p === '.') continue;
    if (p === '..') { stack.pop(); continue; }
    stack.push(p);
  }
  return stack;
}
function json(res, code, obj) { res.status(code).json(obj); }

// ============================================================
// Helpdesk
// ============================================================
router.use('/helpdesk', (req, res) => {
  const rawAfter = req.url.replace(/^\//, '');
  let decoded;
  try { decoded = decodeURIComponent(rawAfter); } catch { decoded = rawAfter; }
  const firstSeg = decoded.split('/').filter(Boolean)[0];

  // Each loader has its own (flawed) handling AND its own backend service scope.
  // The internal namespaces are NOT shared: the ticket loader can only reach the
  // config service, the search loader only the audit service, the notes loader only
  // the admin service. This is why each loader's specific filter is the real
  // obstacle — you cannot reach the audit secret through the unfiltered ticket loader.
  let segs;
  let loader;
  if (firstSeg === 'search') {
    loader = 'search';
    // Blocklist rejects a literal "../" in the raw input. Percent-encoding survives
    // because decoding happens during resolution.
    if (rawAfter.includes('../')) return json(res, 400, { error: 'Invalid query.' });
    segs = resolveAfterStrip(decoded);
  } else if (firstSeg === 'notes') {
    loader = 'notes';
    // Single-pass (non-recursive) strip of "../".
    const oncePass = decoded.split('../').join('');
    segs = resolveAfterStrip(oncePass);
  } else {
    loader = 'tickets';
    segs = resolveAfterStrip(decoded);
  }
  const [a, b] = segs;

  // Service root: a small API index (discoverable by hitting the app's API base).
  if (!a) {
    return json(res, 200, {
      service: 'helpdesk-api', version: '2.14.3',
      _links: { tickets: '/api/helpdesk/tickets/{id}', search: '/api/helpdesk/search/{q}', notes: '/api/helpdesk/notes/{slug}' },
    });
  }

  if (a === 'tickets') {
    const tickets = {
      '1': { id: 1, subject: 'Cannot reset password', status: 'open', body: 'User locked out after 3 attempts.' },
      '2': { id: 2, subject: 'Email not syncing', status: 'resolved', body: 'Re-added IMAP profile.' },
      '4': {
        id: 4, subject: 'VPN drops every hour', status: 'investigating',
        body: 'Tunnel renegotiation failing. Region/build pulled from the service config during triage.',
        diagnostics: { source: 'config', scope: 'internal' },
      },
    };
    if (b && tickets[b]) return json(res, 200, { ticket: tickets[b] });
    return json(res, 404, { error: 'Ticket not found.', collection: 'tickets' });
  }

  if (a === 'search') {
    // The search response advertises the indexes it can query; "audit" is one of
    // them, so a researcher learns an audit namespace exists and probes it.
    return json(res, 200, {
      query: b || '',
      indexes: ['articles', 'policies', 'audit'],
      results: ['How to reset your VPN', 'Password policy', 'Email setup guide'],
    });
  }

  if (a === 'notes') {
    const notes = {
      'welcome': { slug: 'welcome', title: 'Welcome', body: 'Knowledge base home.' },
      'sla': { slug: 'sla', title: 'Service levels', body: 'P1 within 1 hour.' },
      // A published changelog note mentions that internal notes moved under an admin area.
      'changelog': { slug: 'changelog', title: 'Changelog', body: 'Internal notes were migrated under the admin area; public slugs are unchanged.' },
    };
    if (b && notes[b]) return json(res, 200, notes[b]);
    return json(res, 404, { error: 'Note not found.', collection: 'notes' });
  }

  // ---- internal services, each scoped to the loader that can reach it ----
  // config/* : only reachable from the ticket loader.
  if (loader === 'tickets' && a === 'config' && b === 'internal') {
    return json(res, 200, { service: 'helpdesk', region: 'eu-west-1', build: '2.14.3', flag: F('hd-1') });
  }
  if (loader === 'tickets' && a === 'config') {
    return json(res, 200, { index: 'config', entries: ['public', 'internal'] });
  }
  // audit/* : only reachable from the search loader (so encoding is required).
  if (loader === 'search' && a === 'audit' && b === 'secret') {
    return json(res, 200, { audit: 'enabled', retention_days: 90, flag: F('hd-2') });
  }
  if (loader === 'search' && a === 'audit') {
    return json(res, 200, { index: 'audit', entries: ['summary', 'secret'] });
  }
  // admin/* : only reachable from the notes loader (so the normalization bypass is required).
  if (loader === 'notes' && a === 'admin' && b === 'notes') {
    return json(res, 200, { area: 'admin', entries: 2, flag: F('hd-3') });
  }
  if (loader === 'notes' && a === 'admin') {
    return json(res, 200, { index: 'admin', entries: ['notes'] });
  }
  return json(res, 404, { error: 'Not found.', hint: 'See /api/helpdesk for the service index.' });
});

// ============================================================
// ShopFront
// ============================================================
router.use('/shop', (req, res) => {
  const segs = resolveSegments(req.url.replace(/^\//, ''));
  const [a, b, c, d] = segs;

  if (!a) {
    return json(res, 200, {
      service: 'shopfront-api',
      _links: { reviews: '/api/shop/reviews/{productId}', avatar: '/api/shop/avatar/proxy/{path}' },
    });
  }

  if (a === 'reviews') {
    const reviews = {
      // Reviews reference the order they came from; that exposes the internal
      // orders namespace and a concrete order id (1001).
      '50': { product: 50, rating: 5, body: 'Solid build quality. Would buy again.', _links: { verifiedOrder: 'internal/orders/1001' } },
      '51': { product: 51, rating: 3, body: 'Shipping was slow but product is fine.' },
      '52': { product: 52, rating: 4, body: 'Good value.' },
    };
    if (b && reviews[b]) return json(res, 200, reviews[b]);
    return json(res, 404, { error: 'No reviews for that product.', collection: 'reviews' });
  }

  if (a === 'avatar' && b === 'proxy') {
    // The proxy echoes the upstream base it forwards to, exposing the internal tree.
    return json(res, 200, {
      proxied: '/' + segs.slice(2).join('/'),
      upstreamBase: 'internal/media',
      contentType: 'image/png',
      body: 'avatar metadata: 64x64 png',
    });
  }

  if (a === 'internal' && !b) {
    // Internal index reachable once you cross into internal/* — lists subservices.
    return json(res, 200, {
      index: 'internal',
      services: ['orders', 'draft', 'session', 'media'],
      _links: {
        orders: 'internal/orders/{id}',
        draft: 'internal/draft/preview',
        session: 'internal/session/rotate/{userId}',
      },
    });
  }
  if (a === 'internal' && b === 'orders') {
    const orders = { '1001': { order: 1001, customer: 'A. Customer', items: ['Laptop', 'Dock'], note: 'leave at door', flag: F('sf-1') } };
    if (c && orders[c]) return json(res, 200, orders[c]);
    return json(res, 404, { error: 'Order not found.', collection: 'internal/orders' });
  }
  if (a === 'internal' && b === 'draft' && c === 'preview') {
    return json(res, 200, { product: 'draft', body: `<img src=x onerror="window.__cspt_xss && window.__cspt_xss('${F('sf-2')}')">` });
  }
  if (a === 'internal' && b === 'draft') {
    return json(res, 200, { index: 'draft', _links: { preview: 'internal/draft/preview' } });
  }
  if (a === 'internal' && b === 'session' && c === 'rotate') {
    if (d === '1001') return json(res, 200, { rotated: true, user: 1001, token: F('sf-3') });
    return json(res, 404, { error: 'Unknown user.', collection: 'internal/session/rotate' });
  }
  if (a === 'internal' && b === 'session') {
    return json(res, 200, { index: 'session', _links: { rotate: 'internal/session/rotate/{userId}' }, note: 'Use a valid account id (see internal/orders).' });
  }
  return json(res, 404, { error: 'Not found.', hint: 'See /api/shop for the service index.' });
});

// ============================================================
// MetricsHub
// ============================================================
router.use('/metrics', (req, res) => {
  const segs = resolveSegments(req.url.replace(/^\//, ''));
  const [a, b, c] = segs;

  if (!a) {
    return json(res, 200, { service: 'metricshub-api', _links: { widget: '/api/metrics/widget/{name}' } });
  }

  if (a === 'widget') {
    const widgets = {
      'cpu': { widget: 'cpu', config: { unit: '%', refresh: 5 } },
      'sales': { widget: 'sales', config: { unit: 'USD', refresh: 60 } },
      // The latency widget pulls from an internal source — its config names it.
      'latency': { widget: 'latency', config: { unit: 'ms', refresh: 10 }, source: 'internal/metadata/latest' },
    };
    if (b && widgets[b]) return json(res, 200, widgets[b]);
    // Verbose 404 lists known widgets and notes the internal source loader.
    return json(res, 404, { error: 'Unknown widget.', known: ['cpu', 'sales', 'latency'], note: 'Some widgets load from internal sources via the same loader.' });
  }
  if (a === 'internal' && b === 'metadata' && c === 'latest') {
    return json(res, 200, { service: 'instance-metadata', 'instance-id': 'i-0a7f3c9b21e4d88', region: 'eu-west-1', flag: F('mh-1') });
  }
  if (a === 'internal' && b === 'metadata') {
    return json(res, 200, { index: 'metadata', _links: { latest: 'internal/metadata/latest' } });
  }
  return json(res, 404, { error: 'Not found.', hint: 'See /api/metrics for the service index.' });
});

// ============================================================
// CDN Edge
// ============================================================
const edgeCache = new Map();
router.use('/cache', (req, res) => {
  const qIdx = req.url.indexOf('?');
  const pathPart = (qIdx === -1 ? req.url : req.url.slice(0, qIdx)).replace(/^\//, '');
  const query = qIdx === -1 ? '' : req.url.slice(qIdx + 1);
  const keyParam = new URLSearchParams(query).get('key');

  const segs = resolveSegments(pathPart);

  // Asset manifest at the cache root: lists the namespaces the edge serves,
  // including the private report — discoverable, not guessed.
  if (!segs[0]) {
    return json(res, 200, {
      service: 'edge-cache',
      namespaces: ['public', 'private'],
      manifest: {
        'public/banner': { visibility: 'public' },
        'public/logo': { visibility: 'public' },
        'private/report': { visibility: 'private', note: 'origin-only; must not be cached under a public key' },
      },
      hint: 'Asset paths look like /api/cache/asset/{scope}/{name}. List a scope at /api/cache/asset/{scope}.',
    });
  }
  if (segs[0] !== 'asset') return json(res, 404, { error: 'Not found.', hint: 'See /api/cache for the asset manifest.' });
  const [scope, name] = segs.slice(1);

  // Listing a scope (no specific asset) returns its directory — so enumerating
  // /asset/public or /asset/private reveals the asset names that exist.
  if (scope && !name) {
    if (scope === 'public') return json(res, 200, { scope: 'public', assets: ['banner', 'logo'] });
    if (scope === 'private') return json(res, 200, { scope: 'private', assets: ['report'], note: 'private assets are origin-only and must not be cached under a public key' });
    return json(res, 404, { error: 'Unknown scope.', scopes: ['public', 'private'] });
  }

  if (scope === 'public') {
    const cacheKey = 'public/' + (keyParam || name);
    if (edgeCache.has(cacheKey)) return json(res, 200, { servedFrom: 'cache', key: cacheKey, body: edgeCache.get(cacheKey) });
    return json(res, 200, { servedFrom: 'origin', key: cacheKey, body: `Public asset: ${name}` });
  }
  if (scope === 'private' && name === 'report') {
    const privateBody = { confidential: true, flag: F('cdn-1') };
    if (keyParam) {
      edgeCache.set('public/' + keyParam, privateBody);
      return json(res, 200, { servedFrom: 'origin', key: 'public/' + keyParam, cached: true });
    }
    return json(res, 403, { error: 'Forbidden: private assets are origin-only.' });
  }
  return json(res, 404, { error: 'Asset not found.', hint: 'List a scope at /api/cache/asset/{scope}. See /api/cache for the manifest.' });
});

// ============================================================
// BankPortal
// ============================================================
router.use('/bank', (req, res) => {
  const segs = resolveSegments(req.url.replace(/^\//, ''));
  const [a, b, c] = segs;
  const isPost = req.method === 'POST';

  if (!a) {
    return json(res, 200, { service: 'bankportal-api', _links: { profile: 'POST /api/bank/profile/{section}' } });
  }

  if (a === 'profile') {
    if (!isPost) {
      // GET on the profile collection documents its sections and notes that an
      // internal money-movement namespace shares this service prefix.
      return json(res, 200, {
        sections: ['contact', 'preferences', 'notifications'],
        csrf: 'required (x-csrf-token) for profile writes',
        siblingNamespaces: ['internal/transfer'],
      });
    }
    if (req.get('x-csrf-token') !== 'profile-csrf-ok') return json(res, 403, { error: 'Invalid token.' });
    return json(res, 200, { updated: b || '(none)' });
  }
  if (a === 'internal' && b === 'transfer' && c === 'confirm') {
    if (!isPost) return json(res, 405, { error: 'Method not allowed.', note: 'POST to confirm.' });
    return json(res, 200, { transfer: 'confirmed', amount: 9999, flag: F('bp-1') });
  }
  if (a === 'internal' && b === 'transfer') {
    return json(res, 200, { index: 'transfer', _links: { confirm: 'internal/transfer/confirm (POST)' } });
  }
  if (a === 'internal') {
    return json(res, 200, { index: 'internal', _links: { transfer: 'internal/transfer/confirm' } });
  }
  return json(res, 404, { error: 'Not found.', hint: 'See /api/bank for the service index.' });
});

// ============================================================
// Gateway
// ============================================================
router.use('/gw', (req, res) => {
  const segs = resolveSegments(req.url.replace(/^\//, ''));
  const [a, b, c] = segs;

  if (!a) {
    return json(res, 200, { service: 'gateway-api', _links: { route: '/api/gw/route/{name}' }, note: 'Routing table available to internal services via internal/services.' });
  }

  if (a === 'route') {
    const routes = { 'ping': { ok: true }, 'health': { status: 'green' } };
    if (b && routes[b]) return json(res, 200, routes[b]);
    // Verbose 404 from the router points at the internal service registry.
    return json(res, 404, { error: 'Unknown route.', known: ['ping', 'health'], note: 'Service registry is at internal/services.' });
  }
  if (a === 'internal' && b === 'services' && !c) {
    return json(res, 200, {
      services: [
        { name: 'auth', path: 'internal/services/auth' },
        { name: 'registry', path: 'internal/services/registry' },
        { name: 'vault', path: 'internal/services/vault' },
      ],
    });
  }
  if (a === 'internal' && b === 'services' && c === 'vault') {
    return json(res, 200, { service: 'vault', sealed: false, flag: F('gw-1') });
  }
  if (a === 'internal' && b === 'services' && c === 'auth') {
    return json(res, 200, { service: 'auth', status: 'ok' });
  }
  if (a === 'internal' && b === 'services' && c === 'registry') {
    return json(res, 200, { service: 'registry', entries: 3 });
  }
  if (a === 'internal' && !b) {
    return json(res, 200, { index: 'internal', _links: { services: 'internal/services' } });
  }
  return json(res, 404, { error: 'Not found.', hint: 'See /api/gw for the service index.' });
});

module.exports = router;
