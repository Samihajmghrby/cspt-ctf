# CSPT Range — Challenge Design

Each lab is a real frontend that builds a fetch URL from user-controlled input.
The traversal is genuinely processed by the browser/fetch; flags live at endpoints
the UI never intends to call. No reveal buttons. Flag only returned by the unintended endpoint.

## Core mechanic
Vulnerable pattern:  fetch(`/api/app/<BASE>/${userInput}`)
where userInput like `../../admin/secret` traverses out of <BASE> to a privileged route.
Server mounts both intended + unintended routes under same prefix so `../` resolves server-side.

---

### APP 1 — "Helpdesk" (multi-flag, teaches fundamentals) — Easy x3
Frontend: a ticket viewer. Calls /api/helpdesk/tickets/<id> where id is user-controlled.
- FLAG 1 (Easy, 100) Basic traversal: id=`../config/internal` -> internal config endpoint exposes flag.
  Concept: client-side path traversal basics.
- FLAG 2 (Easy, 100) Encoded traversal: filter blocks literal `../`, but `%2e%2e%2f` (browser/fetch
  decodes) reaches /api/helpdesk/audit/secret.  Concept: encoded traversal bypass.
- FLAG 3 (Easy, 150) URL normalization: app strips one `../`; use `....//` or `..%2f` collapse
  to still escape to /api/helpdesk/admin/notes. Concept: normalization bypass.

### APP 2 — "ShopFront" (multi-flag, chains) — Medium x2 + Hard x1
Frontend: product page fetches reviews + an avatar-proxy + applies returned JSON to DOM.
- FLAG 4 (Medium, 250) CSPT -> sensitive API: traverse from /reviews/<id> to /internal/orders
  exposing another customer's order containing flag.  Concept: CSPT to broken access / IDOR via traversal.
- FLAG 5 (Medium, 250) CSPT -> XSS: the review-loader injects fetched JSON `.html` into innerHTML.
  Point fetch at an attacker-controlled-shaped internal endpoint (/internal/draft) whose content
  contains a marker; reflecting it executes a sink that reveals flag (DOM marker set by script).
  Concept: CSPT to XSS (sink reached via traversal-controlled data source).
- FLAG 6 (Hard, 400) CSPT -> account takeover chain: avatar proxy fetch is reused to hit
  /internal/session/reset which, when reached via traversal with the victim id, rotates a token
  the client then displays -> flag. Concept: multi-step CSPT chain to ATO.

### APP 3 — "MetricsHub" (single rich app) — Medium x1
Frontend: dashboard loads widget config via fetch(`/api/metrics/widget/<name>`).
- FLAG 7 (Medium, 250) CSPT -> SSRF-style internal access: traverse to /internal/metadata
  (simulated cloud metadata 169.254 style endpoint served internally) returns flag.
  Concept: CSPT to SSRF (server-side fetch on behalf, reached via client-controlled path).

### APP 4 — "CDN Edge" (single) — Hard x1
Frontend: image/cache loader fetch(`/cache/asset/<path>`) with a cache key derived from path.
- FLAG 8 (Hard, 400) CSPT -> cache poisoning: traversal makes the cache store a privileged
  response under a public key; second request serves it -> flag. Concept: CSPT to cache poisoning.

### APP 5 — "BankPortal" (single) — Hard, CSRF — Hard x1
Frontend: settings page does fetch(`/api/bank/profile/<section>`, {method:POST}) state-changing,
no CSRF token on the traversed route.
- FLAG 9 (Hard, 400) CSPT -> CSRF: traverse the POST to /internal/transfer/confirm which is a
  state-changing route lacking CSRF protection; success returns flag. Concept: CSPT to CSRF.

### APP 6 — "Gateway" (single, capstone) — Medium
- FLAG 10 (Medium, 300) Multi-step: chain traversal through /api/gw/route/<x> -> discover
  /internal/services list -> traverse again to /internal/services/vault. Two-stage discovery.
  Concept: multi-step CSPT chain.

TOTAL: 10 flags. 3 Easy / 4 Medium / 3 Hard. (Easy:1,2,3 Medium:4,5,7,10 Hard:6,8,9)
Wait recount difficulty: Easy=F1,F2,F3 (3). Medium=F4,F5,F7,F10 (4). Hard=F6,F8,F9 (3). Correct.

Each app page has: mission objective, learning outcome, difficulty badge, points, flag submit box,
3 progressive hints, full writeup (locked until solved).
