'use strict';
// CSPT CTF — challenge definitions.
//
// Competitive-CTF style: the PUBLIC view exposes only a terse, non-revealing brief
// (title, category, difficulty, points, short description). It never names the
// vulnerability class, never lists a payload or target endpoint, and offers no hints.
// Players discover and exploit each bug themselves.
//
// Everything sensitive — intended solution path, root cause, references, detection,
// and mitigation — lives in `privateWriteup` and is served ONLY to admin accounts
// (see server/index.js). Flags live here and are returned by the lab endpoints
// (server/labs.js) ONLY when a genuine exploitation actually reaches the target.

const CHALLENGES = [
  // ----------------------------------------------------------------
  {
    id: 'hd-1',
    app: 'Helpdesk',
    category: 'Web',
    title: 'Ticket Viewer',
    difficulty: 'Easy',
    points: 100,
    order: 1,
    flag: 'CSPT{basic_traversal_breaks_the_ticket_path}',
    description:
      'The helpdesk retrieves support tickets by ID. See what else it can be made to retrieve.',
    privateWriteup: {
      solution:
        'The ticket view issues fetch(`/api/helpdesk/tickets/${id}`) with the ID taken straight from the URL and concatenated into the request path with no validation. A relative segment in the ID escapes the tickets collection and resolves to a sibling route the UI never calls. Enumerating those sibling routes surfaces an internal configuration endpoint that returns the flag in its JSON body.',
      rootCause:
        'User-controlled input concatenated into a request path that is then resolved (by the browser and a permissive router) before reaching the server. The developer assumed the ID was always numeric and treated the constructed URL as trusted.',
      flagPlacement: 'Internal configuration endpoint under the same API prefix as the ticket loader.',
      detection:
        'Look for fetch/XHR URLs built by string concatenation of route or query parameters. In testing, fuzz path parameters with ../ and encoded variants and diff the responses. Doyensec\u2019s CSPT Burp extension flags post-serving fetches with attacker-influenced path input.',
      mitigation:
        'Validate IDs against their expected type (numeric allowlist), pass them as query parameters or body fields rather than path segments, and encode with encodeURIComponent. Server-side, do not co-mount internal routes under a user-reachable prefix.',
      references: [
        'Doyensec — Exploiting Client-Side Path Traversal (CSPT2CSRF), blog.doyensec.com/2024/07/02/cspt2csrf.html',
        'PortSwigger Web Security Academy — Path traversal',
        'PayloadsAllTheThings — Client Side Path Traversal',
      ],
    },
  },

  // ----------------------------------------------------------------
  {
    id: 'hd-2',
    app: 'Helpdesk',
    category: 'Web',
    title: 'Knowledge Base Search',
    difficulty: 'Easy',
    points: 100,
    order: 2,
    flag: 'CSPT{encoded_traversal_walks_right_past_the_filter}',
    description:
      'The knowledge base search was recently hardened against tampering. Audit it.',
    privateWriteup: {
      solution:
        'The search loader builds its request from the query term and rejects a literal ../ in the raw input. The check runs on the raw string, but the value is decoded during URL resolution, so a percent-encoded relative sequence passes the filter and still resolves to a sibling route — an internal audit endpoint holding the flag.',
      rootCause:
        'Input filtering performed on a different representation (the raw string) than the one that actually matters (the decoded, resolved path). Blocklists that match a literal substring are trivially bypassed by encoding.',
      flagPlacement: 'Internal audit endpoint under the same API prefix as the search loader.',
      detection:
        'Test path parameters with multiple encoding levels (%2e%2e%2f, double-encoding). Matan Berson\u2019s "Bypassing WAFs to Exploit CSPT Using Encoding Levels" documents the technique. Decode-then-compare in your proxy.',
      mitigation:
        'Decode fully, then validate against an allowlist; reject anything that changes under normalization. Prefer not to place user input in the path at all.',
      references: [
        'Matan Berson — Bypassing WAFs to Exploit CSPT Using Encoding Levels (2024)',
        'PortSwigger Web Security Academy — Path traversal (encoding bypasses)',
        'OWASP — Path Traversal',
      ],
    },
  },

  // ----------------------------------------------------------------
  {
    id: 'hd-3',
    app: 'Helpdesk',
    category: 'Web',
    title: 'Release Notes',
    difficulty: 'Easy',
    points: 150,
    order: 3,
    flag: 'CSPT{normalization_strip_once_is_not_enough}',
    description:
      'The notes viewer sanitizes its input before fetching. Sanitization is hard to get right.',
    privateWriteup: {
      solution:
        'The notes loader sanitizes by removing the relative sequence exactly once (non-recursive). An overlapping input collapses, after that single pass, back into a valid traversal sequence, which then resolves to an internal admin notes endpoint containing the flag.',
      rootCause:
        'Non-recursive sanitization. A single replace pass does not reach a fixed point, so crafted overlapping sequences survive.',
      flagPlacement: 'Internal admin notes endpoint under the same API prefix as the notes loader.',
      detection:
        'Test sanitizers with overlapping and nested sequences; verify the output is stable (idempotent) under repeated normalization. Flag any sanitizer that rewrites input instead of rejecting it.',
      mitigation:
        'Canonicalize to a fixed point (loop until no change) and then validate, or reject inputs that change under normalization. Avoid placing user input in the path.',
      references: [
        'PortSwigger Web Security Academy — Path traversal (non-recursive stripping bypass)',
        'Doyensec — CSPT Resources, blog.doyensec.com/2025/03/27/cspt-resources.html',
        'PayloadsAllTheThings — Client Side Path Traversal',
      ],
    },
  },

  // ----------------------------------------------------------------
  {
    id: 'sf-1',
    app: 'ShopFront',
    category: 'Web',
    title: 'Product Reviews',
    difficulty: 'Medium',
    points: 250,
    order: 4,
    flag: 'CSPT{cspt_to_idop_internal_orders_exposed}',
    description:
      'The product page loads reviews for the item you are viewing. Reviews are not the only thing it can reach.',
    privateWriteup: {
      solution:
        'The reviews widget fetches by product ID taken from the URL. Escaping the reviews namespace reaches an internal orders collection that performs no per-object authorization; requesting another customer\u2019s order ID returns their record, with the flag embedded.',
      rootCause:
        'Traversable client-side request path combined with a missing object-level authorization check on the internal endpoint it can reach.',
      flagPlacement: 'Internal orders record (object-level), reachable from the reviews loader\u2019s prefix.',
      detection:
        'Map every client-constructed request and the routes that share its prefix. Test for IDOR on each reachable internal route independently of how it is reached.',
      mitigation:
        'Enforce authorization on every endpoint regardless of caller path; validate the resource ID against its type; segregate internal routes onto a prefix never derived from user input.',
      references: [
        'Alvaro Balada — The Power of Client-Side Path Traversal: How I Found and Escalated 2 Bugs',
        'PortSwigger Web Security Academy — Access control vulnerabilities (IDOR)',
        'Doyensec — Exploiting Client-Side Path Traversal',
      ],
    },
  },

  // ----------------------------------------------------------------
  {
    id: 'sf-2',
    app: 'ShopFront',
    category: 'Web',
    title: 'Review Renderer',
    difficulty: 'Medium',
    points: 250,
    order: 5,
    flag: 'CSPT{cspt_controls_the_source_that_feeds_the_sink}',
    description:
      'Reviews are rendered with their formatting intact. Consider where the rendered content comes from.',
    privateWriteup: {
      solution:
        'The widget writes the fetched review body into the DOM as markup (an innerHTML-style sink). Because the data source is selected by a traversable path, the attacker redirects it to an internal draft-preview endpoint whose body contains an active markup payload. When that body is written to the sink, the payload executes and yields the flag (exposed to the executing script context).',
      rootCause:
        'A dangerous DOM sink was considered safe because its intended source was trusted. CSPT breaks the binding between "the endpoint we meant to read" and "the endpoint that feeds the sink" — a CSPT2XSS chain.',
      flagPlacement: 'Internal draft-preview endpoint whose body carries the payload; the flag is delivered to the executing script.',
      detection:
        'Inventory innerHTML / insertAdjacentHTML / framework HTML-binding sinks and trace each back to whether its data source path is influenced by user input. Doyensec\u2019s CSPTPlayground demonstrates CSPT2XSS gadgets.',
      mitigation:
        'Use textContent or a vetted sanitizer (DOMPurify) for untrusted content; constrain the data source so it cannot be redirected; apply a strict CSP that blocks inline event handlers.',
      references: [
        'Doyensec — CSPTPlayground (CSPT2XSS), github.com/doyensec/CSPTPlayground',
        'PortSwigger Web Security Academy — DOM-based XSS',
        'Doyensec — Exploiting Client-Side Path Traversal',
      ],
    },
  },

  // ----------------------------------------------------------------
  {
    id: 'sf-3',
    app: 'ShopFront',
    category: 'Web',
    title: 'Avatar Service',
    difficulty: 'Hard',
    points: 400,
    order: 6,
    flag: 'CSPT{multistep_cspt_chain_to_account_takeover}',
    description:
      'Profile avatars are loaded through a small proxy. Proxies forward more than images if you let them.',
    privateWriteup: {
      solution:
        'The avatar proxy forwards a path to internal services and echoes the response to the page. It is meant for read-only image metadata, but the path is traversable, so it can be aimed at a state-changing internal session route. Targeting that route for the victim user rotates their session token, and the proxy reflects the new token back into the page — full account takeover. The leaked token is the flag.',
      rootCause:
        'A read-only-looking proxy wired to internal services with no allowlist, plus a sensitive state-changing route that trusts any caller reaching it and returns a secret in its body.',
      flagPlacement: 'Response body of an internal session-rotation route, reached through the proxy; the rotated token is the flag.',
      detection:
        'Treat every client-reachable proxy as a request-forgery primitive: enumerate what it can reach and whether any reachable route is state-changing or secret-bearing.',
      mitigation:
        'Allowlist proxy targets and forbid traversal; require auth/authz and anti-CSRF on state-changing routes; never return session tokens in a body reachable cross-context.',
      references: [
        'Doyensec — Exploiting Client-Side Path Traversal: CSRF is Dead, Long Live CSRF (whitepaper, 2024)',
        'CVE-2025-4123 — Grafana client-side path traversal chained to account takeover',
        'PortSwigger Web Security Academy — Account takeover via chained requests',
      ],
    },
  },

  // ----------------------------------------------------------------
  {
    id: 'mh-1',
    app: 'MetricsHub',
    category: 'Web',
    title: 'Dashboard Widgets',
    difficulty: 'Medium',
    points: 250,
    order: 7,
    flag: 'CSPT{cspt_to_ssrf_cloud_metadata_reached}',
    description:
      'The dashboard loads widget configuration by name. The server fetches it for you.',
    privateWriteup: {
      solution:
        'The widget loader passes a client-supplied name that the server resolves and fetches server-side. Traversing the name redirects that server-side fetch to an internal-only service modeled on a cloud instance-metadata endpoint, which returns the flag (standing in for instance credentials).',
      rootCause:
        'A client-controlled selector used to build a server-side request — the textbook SSRF precondition — triggered here through client-side path traversal.',
      flagPlacement: 'Internal metadata service reachable only from the server-side fetch.',
      detection:
        'Identify any server-side fetch whose target is derived from client input; test for internal/link-local reachability. CSPT feeding SSRF is documented in the Grafana chain.',
      mitigation:
        'Resolve names through a strict allowlist (never path interpolation), block link-local/internal ranges, require auth on internal services, and apply egress controls.',
      references: [
        'CVE-2025-4123 — Grafana CSPT + open redirect escalating to full-read SSRF',
        'Doyensec — Exploiting Client-Side Path Traversal',
        'OWASP — Server-Side Request Forgery',
      ],
    },
  },

  // ----------------------------------------------------------------
  {
    id: 'cdn-1',
    app: 'CDN Edge',
    category: 'Web',
    title: 'Asset Cache',
    difficulty: 'Hard',
    points: 400,
    order: 8,
    flag: 'CSPT{cspt_poisons_the_cache_for_everyone}',
    description:
      'A caching edge serves public assets quickly. What it serves and what it remembers may not agree.',
    privateWriteup: {
      solution:
        'The edge derives its cache key from a request parameter while serving content from the request path. Path normalization does not affect the parameter, so a single request can resolve (in the path) to a private resource while still being keyed as a public one. That stores the private body under the public key; a normal subsequent request for the public asset then serves the poisoned private body containing the flag.',
      rootCause:
        'Cache key derived from a different input than the content identity (key vs. value mismatch), weaponized by traversal that affects only one of the two.',
      flagPlacement: 'Private report body, cached under a public key after the poisoning request.',
      detection:
        'Compare the resource used for the cache key against the resource actually served, post-normalization. Web cache poisoning methodology applies.',
      mitigation:
        'Key the cache by the fully canonicalized, post-resolution resource identity; never cache when keyed and served resources differ; separate public and private origins.',
      references: [
        'PortSwigger Web Security Academy — Web cache poisoning',
        'PortSwigger Research — Practical Web Cache Poisoning (James Kettle)',
        'Doyensec — CSPT Resources',
      ],
    },
  },

  // ----------------------------------------------------------------
  {
    id: 'bp-1',
    app: 'BankPortal',
    category: 'Web',
    title: 'Account Settings',
    difficulty: 'Hard',
    points: 400,
    order: 9,
    flag: 'CSPT{cspt_to_csrf_unprotected_state_change}',
    description:
      'Saving a settings section sends a protected request. Protection that is scoped can be escaped.',
    privateWriteup: {
      solution:
        'Saving a profile section issues a state-changing POST whose path includes a traversable section name. The anti-CSRF protection is applied only to the known profile routes. Traversing the section name reaches an internal state-changing route that shares the prefix but was never given CSRF protection, and the action executes — returning the flag. This is the CSPT2CSRF pattern.',
      rootCause:
        'CSRF defenses scoped to a known route set, while CSPT reaches unprotected sibling routes through the same authenticated origin.',
      flagPlacement: 'Response of an internal state-changing route lacking CSRF protection.',
      detection:
        'For each state-changing client request, enumerate sibling routes reachable by traversal and verify each independently enforces anti-CSRF. Doyensec\u2019s CSPT2CSRF research and Burp extension target exactly this.',
      mitigation:
        'Apply CSRF protection globally (and/or SameSite cookies + per-request tokens) so every state-changing route is covered regardless of how it is reached; validate the route segment.',
      references: [
        'Doyensec — Introducing CSPT2CSRF (Maxence Schmitt, 2024), blog.doyensec.com/2024/07/02/cspt2csrf.html',
        'CVE-2023-5123 — CSPT2CSRF in Grafana\u2019s JSON API Plugin',
        'OWASP — Cross-Site Request Forgery',
      ],
    },
  },

  // ----------------------------------------------------------------
  {
    id: 'gw-1',
    app: 'Gateway',
    category: 'Web',
    title: 'Service Gateway',
    difficulty: 'Medium',
    points: 300,
    order: 10,
    flag: 'CSPT{multistep_discovery_then_traverse_to_vault}',
    description:
      'An internal gateway routes requests between services. Find your way in, then find your way through.',
    privateWriteup: {
      solution:
        'The gateway router builds requests from a traversable segment. There is no single magic path: a first traversal reaches an internal service registry that lists the available services and their paths, including a vault. Using the path learned from the registry, a second traversal reaches the vault, which returns the flag. Enumerate, then pivot.',
      rootCause:
        'A service-discovery endpoint left reachable, plus a gateway that trusts its routing input — information disclosure chained with traversal.',
      flagPlacement: 'Internal vault service, whose path is discovered from the internal registry.',
      detection:
        'Watch for traversal that returns listings/registries; treat any internal index as sensitive and a stepping stone for further pivoting.',
      mitigation:
        'Remove service-discovery endpoints from production, authenticate internal routes, and route via a fixed allowlist rather than interpolating user input.',
      references: [
        'Doyensec — CSPT Resources (multi-step chains)',
        'Vitor Falcao — Automating Client-Side Path Traversals Discovery (2024)',
        'PortSwigger Web Security Academy — Path traversal',
      ],
    },
  },
];

const byId = Object.fromEntries(CHALLENGES.map((c) => [c.id, c]));

// Map each target application to its interactive front-end (served statically).
const TARGET_URL = {
  Helpdesk: '/targets/helpdesk/',
  ShopFront: '/targets/shopfront/',
  MetricsHub: '/targets/metricshub/',
  'CDN Edge': '/targets/cdnedge/',
  BankPortal: '/targets/bankportal/',
  Gateway: '/targets/gateway/',
};

// PUBLIC view — terse competitive-CTF brief. No vulnerability class, no hints,
// no payloads, no endpoints, no references. Just enough to start hunting.
function publicMeta(c) {
  return {
    id: c.id,
    app: c.app,
    category: c.category,
    title: c.title,
    difficulty: c.difficulty,
    points: c.points,
    order: c.order,
    description: c.description,
    target: TARGET_URL[c.app] || null,
  };
}

// ADMIN-only view — full brief plus the private writeup.
function adminMeta(c) {
  return {
    ...publicMeta(c),
    flag: c.flag,
    privateWriteup: c.privateWriteup,
  };
}

// Difficulty tiers (used for gating).
const TIER = { Easy: 0, Medium: 1, Hard: 2 };

module.exports = { CHALLENGES, byId, publicMeta, adminMeta, TIER };
