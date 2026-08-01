# CSPT CTF — Private Writeups (Admin / Organizer Only)

> Do not distribute to players. Intended solution, root cause, flag placement, detection, mitigation, and references for every challenge.

Total: 10 flags, 2600 points.

---

## Ticket Viewer  
**ID:** `hd-1`  ·  **Target:** Helpdesk  ·  **Category:** Web  ·  **Difficulty:** Easy  ·  **Points:** 100

**Public brief:** The helpdesk retrieves support tickets by ID. See what else it can be made to retrieve.

**Flag:** `CSPT{basic_traversal_breaks_the_ticket_path}`

**Flag placement:** Internal configuration endpoint under the same API prefix as the ticket loader.

**Intended solution:** The ticket view issues fetch(`/api/helpdesk/tickets/${id}`) with the ID taken straight from the URL and concatenated into the request path with no validation. A relative segment in the ID escapes the tickets collection and resolves to a sibling route the UI never calls. Enumerating those sibling routes surfaces an internal configuration endpoint that returns the flag in its JSON body.

**Root cause:** User-controlled input concatenated into a request path that is then resolved (by the browser and a permissive router) before reaching the server. The developer assumed the ID was always numeric and treated the constructed URL as trusted.

**Detection:** Look for fetch/XHR URLs built by string concatenation of route or query parameters. In testing, fuzz path parameters with ../ and encoded variants and diff the responses. Doyensec’s CSPT Burp extension flags post-serving fetches with attacker-influenced path input.

**Mitigation:** Validate IDs against their expected type (numeric allowlist), pass them as query parameters or body fields rather than path segments, and encode with encodeURIComponent. Server-side, do not co-mount internal routes under a user-reachable prefix.

**References:**
- Doyensec — Exploiting Client-Side Path Traversal (CSPT2CSRF), blog.doyensec.com/2024/07/02/cspt2csrf.html
- PortSwigger Web Security Academy — Path traversal
- PayloadsAllTheThings — Client Side Path Traversal

---

## Knowledge Base Search  
**ID:** `hd-2`  ·  **Target:** Helpdesk  ·  **Category:** Web  ·  **Difficulty:** Easy  ·  **Points:** 100

**Public brief:** The knowledge base search was recently hardened against tampering. Audit it.

**Flag:** `CSPT{encoded_traversal_walks_right_past_the_filter}`

**Flag placement:** Internal audit endpoint under the same API prefix as the search loader.

**Intended solution:** The search loader builds its request from the query term and rejects a literal ../ in the raw input. The check runs on the raw string, but the value is decoded during URL resolution, so a percent-encoded relative sequence passes the filter and still resolves to a sibling route — an internal audit endpoint holding the flag.

**Root cause:** Input filtering performed on a different representation (the raw string) than the one that actually matters (the decoded, resolved path). Blocklists that match a literal substring are trivially bypassed by encoding.

**Detection:** Test path parameters with multiple encoding levels (%2e%2e%2f, double-encoding). Matan Berson’s "Bypassing WAFs to Exploit CSPT Using Encoding Levels" documents the technique. Decode-then-compare in your proxy.

**Mitigation:** Decode fully, then validate against an allowlist; reject anything that changes under normalization. Prefer not to place user input in the path at all.

**References:**
- Matan Berson — Bypassing WAFs to Exploit CSPT Using Encoding Levels (2024)
- PortSwigger Web Security Academy — Path traversal (encoding bypasses)
- OWASP — Path Traversal

---

## Release Notes  
**ID:** `hd-3`  ·  **Target:** Helpdesk  ·  **Category:** Web  ·  **Difficulty:** Easy  ·  **Points:** 150

**Public brief:** The notes viewer sanitizes its input before fetching. Sanitization is hard to get right.

**Flag:** `CSPT{normalization_strip_once_is_not_enough}`

**Flag placement:** Internal admin notes endpoint under the same API prefix as the notes loader.

**Intended solution:** The notes loader sanitizes by removing the relative sequence exactly once (non-recursive). An overlapping input collapses, after that single pass, back into a valid traversal sequence, which then resolves to an internal admin notes endpoint containing the flag.

**Root cause:** Non-recursive sanitization. A single replace pass does not reach a fixed point, so crafted overlapping sequences survive.

**Detection:** Test sanitizers with overlapping and nested sequences; verify the output is stable (idempotent) under repeated normalization. Flag any sanitizer that rewrites input instead of rejecting it.

**Mitigation:** Canonicalize to a fixed point (loop until no change) and then validate, or reject inputs that change under normalization. Avoid placing user input in the path.

**References:**
- PortSwigger Web Security Academy — Path traversal (non-recursive stripping bypass)
- Doyensec — CSPT Resources, blog.doyensec.com/2025/03/27/cspt-resources.html
- PayloadsAllTheThings — Client Side Path Traversal

---

## Product Reviews  
**ID:** `sf-1`  ·  **Target:** ShopFront  ·  **Category:** Web  ·  **Difficulty:** Medium  ·  **Points:** 250

**Public brief:** The product page loads reviews for the item you are viewing. Reviews are not the only thing it can reach.

**Flag:** `CSPT{cspt_to_idop_internal_orders_exposed}`

**Flag placement:** Internal orders record (object-level), reachable from the reviews loader’s prefix.

**Intended solution:** The reviews widget fetches by product ID taken from the URL. Escaping the reviews namespace reaches an internal orders collection that performs no per-object authorization; requesting another customer’s order ID returns their record, with the flag embedded.

**Root cause:** Traversable client-side request path combined with a missing object-level authorization check on the internal endpoint it can reach.

**Detection:** Map every client-constructed request and the routes that share its prefix. Test for IDOR on each reachable internal route independently of how it is reached.

**Mitigation:** Enforce authorization on every endpoint regardless of caller path; validate the resource ID against its type; segregate internal routes onto a prefix never derived from user input.

**References:**
- Alvaro Balada — The Power of Client-Side Path Traversal: How I Found and Escalated 2 Bugs
- PortSwigger Web Security Academy — Access control vulnerabilities (IDOR)
- Doyensec — Exploiting Client-Side Path Traversal

---

## Review Renderer  
**ID:** `sf-2`  ·  **Target:** ShopFront  ·  **Category:** Web  ·  **Difficulty:** Medium  ·  **Points:** 250

**Public brief:** Reviews are rendered with their formatting intact. Consider where the rendered content comes from.

**Flag:** `CSPT{cspt_controls_the_source_that_feeds_the_sink}`

**Flag placement:** Internal draft-preview endpoint whose body carries the payload; the flag is delivered to the executing script.

**Intended solution:** The widget writes the fetched review body into the DOM as markup (an innerHTML-style sink). Because the data source is selected by a traversable path, the attacker redirects it to an internal draft-preview endpoint whose body contains an active markup payload. When that body is written to the sink, the payload executes and yields the flag (exposed to the executing script context).

**Root cause:** A dangerous DOM sink was considered safe because its intended source was trusted. CSPT breaks the binding between "the endpoint we meant to read" and "the endpoint that feeds the sink" — a CSPT2XSS chain.

**Detection:** Inventory innerHTML / insertAdjacentHTML / framework HTML-binding sinks and trace each back to whether its data source path is influenced by user input. Doyensec’s CSPTPlayground demonstrates CSPT2XSS gadgets.

**Mitigation:** Use textContent or a vetted sanitizer (DOMPurify) for untrusted content; constrain the data source so it cannot be redirected; apply a strict CSP that blocks inline event handlers.

**References:**
- Doyensec — CSPTPlayground (CSPT2XSS), github.com/doyensec/CSPTPlayground
- PortSwigger Web Security Academy — DOM-based XSS
- Doyensec — Exploiting Client-Side Path Traversal

---

## Avatar Service  
**ID:** `sf-3`  ·  **Target:** ShopFront  ·  **Category:** Web  ·  **Difficulty:** Hard  ·  **Points:** 400

**Public brief:** Profile avatars are loaded through a small proxy. Proxies forward more than images if you let them.

**Flag:** `CSPT{multistep_cspt_chain_to_account_takeover}`

**Flag placement:** Response body of an internal session-rotation route, reached through the proxy; the rotated token is the flag.

**Intended solution:** The avatar proxy forwards a path to internal services and echoes the response to the page. It is meant for read-only image metadata, but the path is traversable, so it can be aimed at a state-changing internal session route. Targeting that route for the victim user rotates their session token, and the proxy reflects the new token back into the page — full account takeover. The leaked token is the flag.

**Root cause:** A read-only-looking proxy wired to internal services with no allowlist, plus a sensitive state-changing route that trusts any caller reaching it and returns a secret in its body.

**Detection:** Treat every client-reachable proxy as a request-forgery primitive: enumerate what it can reach and whether any reachable route is state-changing or secret-bearing.

**Mitigation:** Allowlist proxy targets and forbid traversal; require auth/authz and anti-CSRF on state-changing routes; never return session tokens in a body reachable cross-context.

**References:**
- Doyensec — Exploiting Client-Side Path Traversal: CSRF is Dead, Long Live CSRF (whitepaper, 2024)
- CVE-2025-4123 — Grafana client-side path traversal chained to account takeover
- PortSwigger Web Security Academy — Account takeover via chained requests

---

## Dashboard Widgets  
**ID:** `mh-1`  ·  **Target:** MetricsHub  ·  **Category:** Web  ·  **Difficulty:** Medium  ·  **Points:** 250

**Public brief:** The dashboard loads widget configuration by name. The server fetches it for you.

**Flag:** `CSPT{cspt_to_ssrf_cloud_metadata_reached}`

**Flag placement:** Internal metadata service reachable only from the server-side fetch.

**Intended solution:** The widget loader passes a client-supplied name that the server resolves and fetches server-side. Traversing the name redirects that server-side fetch to an internal-only service modeled on a cloud instance-metadata endpoint, which returns the flag (standing in for instance credentials).

**Root cause:** A client-controlled selector used to build a server-side request — the textbook SSRF precondition — triggered here through client-side path traversal.

**Detection:** Identify any server-side fetch whose target is derived from client input; test for internal/link-local reachability. CSPT feeding SSRF is documented in the Grafana chain.

**Mitigation:** Resolve names through a strict allowlist (never path interpolation), block link-local/internal ranges, require auth on internal services, and apply egress controls.

**References:**
- CVE-2025-4123 — Grafana CSPT + open redirect escalating to full-read SSRF
- Doyensec — Exploiting Client-Side Path Traversal
- OWASP — Server-Side Request Forgery

---

## Asset Cache  
**ID:** `cdn-1`  ·  **Target:** CDN Edge  ·  **Category:** Web  ·  **Difficulty:** Hard  ·  **Points:** 400

**Public brief:** A caching edge serves public assets quickly. What it serves and what it remembers may not agree.

**Flag:** `CSPT{cspt_poisons_the_cache_for_everyone}`

**Flag placement:** Private report body, cached under a public key after the poisoning request.

**Intended solution:** The edge derives its cache key from a request parameter while serving content from the request path. Path normalization does not affect the parameter, so a single request can resolve (in the path) to a private resource while still being keyed as a public one. That stores the private body under the public key; a normal subsequent request for the public asset then serves the poisoned private body containing the flag.

**Root cause:** Cache key derived from a different input than the content identity (key vs. value mismatch), weaponized by traversal that affects only one of the two.

**Detection:** Compare the resource used for the cache key against the resource actually served, post-normalization. Web cache poisoning methodology applies.

**Mitigation:** Key the cache by the fully canonicalized, post-resolution resource identity; never cache when keyed and served resources differ; separate public and private origins.

**References:**
- PortSwigger Web Security Academy — Web cache poisoning
- PortSwigger Research — Practical Web Cache Poisoning (James Kettle)
- Doyensec — CSPT Resources

---

## Account Settings  
**ID:** `bp-1`  ·  **Target:** BankPortal  ·  **Category:** Web  ·  **Difficulty:** Hard  ·  **Points:** 400

**Public brief:** Saving a settings section sends a protected request. Protection that is scoped can be escaped.

**Flag:** `CSPT{cspt_to_csrf_unprotected_state_change}`

**Flag placement:** Response of an internal state-changing route lacking CSRF protection.

**Intended solution:** Saving a profile section issues a state-changing POST whose path includes a traversable section name. The anti-CSRF protection is applied only to the known profile routes. Traversing the section name reaches an internal state-changing route that shares the prefix but was never given CSRF protection, and the action executes — returning the flag. This is the CSPT2CSRF pattern.

**Root cause:** CSRF defenses scoped to a known route set, while CSPT reaches unprotected sibling routes through the same authenticated origin.

**Detection:** For each state-changing client request, enumerate sibling routes reachable by traversal and verify each independently enforces anti-CSRF. Doyensec’s CSPT2CSRF research and Burp extension target exactly this.

**Mitigation:** Apply CSRF protection globally (and/or SameSite cookies + per-request tokens) so every state-changing route is covered regardless of how it is reached; validate the route segment.

**References:**
- Doyensec — Introducing CSPT2CSRF (Maxence Schmitt, 2024), blog.doyensec.com/2024/07/02/cspt2csrf.html
- CVE-2023-5123 — CSPT2CSRF in Grafana’s JSON API Plugin
- OWASP — Cross-Site Request Forgery

---

## Service Gateway  
**ID:** `gw-1`  ·  **Target:** Gateway  ·  **Category:** Web  ·  **Difficulty:** Medium  ·  **Points:** 300

**Public brief:** An internal gateway routes requests between services. Find your way in, then find your way through.

**Flag:** `CSPT{multistep_discovery_then_traverse_to_vault}`

**Flag placement:** Internal vault service, whose path is discovered from the internal registry.

**Intended solution:** The gateway router builds requests from a traversable segment. There is no single magic path: a first traversal reaches an internal service registry that lists the available services and their paths, including a vault. Using the path learned from the registry, a second traversal reaches the vault, which returns the flag. Enumerate, then pivot.

**Root cause:** A service-discovery endpoint left reachable, plus a gateway that trusts its routing input — information disclosure chained with traversal.

**Detection:** Watch for traversal that returns listings/registries; treat any internal index as sensitive and a stepping stone for further pivoting.

**Mitigation:** Remove service-discovery endpoints from production, authenticate internal routes, and route via a fixed allowlist rather than interpolating user input.

**References:**
- Doyensec — CSPT Resources (multi-step chains)
- Vitor Falcao — Automating Client-Side Path Traversals Discovery (2024)
- PortSwigger Web Security Academy — Path traversal

---

