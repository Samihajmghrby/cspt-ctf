# CSPT CTF

A self-contained, competitive **capture-the-flag** platform for web exploitation. Six
deliberately vulnerable target applications hide **ten flags** across three difficulty tiers.
Every flag is obtainable **only through exploitation** — no hints, no reveal buttons, no flags
hardcoded in the frontend. Players investigate the running applications, read the traffic,
enumerate, chain bugs, and capture flags the way they would in a real engagement.

The platform ships with accounts, a live leaderboard, scoring, solved-history, profiles,
difficulty-gated progression, and an admin dashboard with private writeups.

> **Spoiler policy.** Player-facing challenge briefs are intentionally minimal. They never
> name the vulnerability class, never show payloads, and never reveal endpoints. The full
> intended-solution writeups (root cause, references, detection, mitigation) live in the
> **admin dashboard only**.

## Stack

- **Backend:** Node.js **22** (built-in `node:sqlite`) + Express. No native build steps.
- **Frontend:** vanilla JS single-page app, dark security-console aesthetic.
- **Storage:** a single SQLite database, persisted via a Docker volume (`/data/cspt.db`).

> **Node version note.** This project uses `node:sqlite`, available only in **Node 22+**.
> On Node 20 or earlier you will see
> `Error [ERR_UNKNOWN_BUILTIN_MODULE]: No such built-in module: node:sqlite`.
> Running in Docker (below) uses Node 22 inside the container, so **your host Node version
> does not matter** — no local Node install or change is required.

## Quick start with Docker (recommended)

From a clean machine with Docker installed:

```bash
docker compose build
docker compose up
```

(or simply `docker compose up --build`)

Then open **http://localhost:3000**, register an account, and start hacking.

That brings up everything:
1. Builds the image on **Node 22** (`node:22-slim`).
2. Runs `npm install` for the one runtime dependency (Express).
3. Initializes the SQLite database and seeds the admin account (idempotent).
4. Starts the platform on **port 3000**, exposed to the host as `http://localhost:3000`.

Database data persists in the named Docker volume **`cspt-data`** (mounted at `/data`), so
accounts, solves, and scores survive `docker compose down` and restarts. To wipe all data:

```bash
docker compose down -v      # -v removes the cspt-data volume
docker compose up --build
```

Other useful commands:

```bash
docker compose up -d        # start detached
docker compose logs -f      # follow logs
docker compose down         # stop (keeps the volume/data)
```

**Default admin:** `admin` / `admin12345` (seeded on first run). Override via
`CSPT_ADMIN_USER` / `CSPT_ADMIN_PASS` in `docker-compose.yml`, and set a strong `CSPT_SECRET`
(it signs session cookies) before any real deployment.

This is intentionally vulnerable software — run it locally, never expose it to the internet.

## Run without Docker (requires Node 22+)

```bash
mkdir -p db
npm install
node server/initdb.js     # creates the SQLite DB + seeds admin
npm start                 # http://localhost:3000
```

`PORT` sets the port, `CSPT_DB` the database path.

## How to play

Each challenge is backed by a **fully functional target application** you interact with in the
browser. From a challenge page, click **Launch target** to open the live app in a new tab. There
are no hints and no payloads in the brief: open the app, use it, watch the **Network** tab in
DevTools, inspect how requests are built, manipulate them, and discover the way to each flag
yourself. Submit captured flags back on the challenge page to score.

The six target apps live under `/targets/` (Helpdesk, ShopFront, MetricsHub, CDN Edge, BankPortal,
Service Gateway). They are deliberately ordinary-looking applications — the vulnerabilities are
real and reachable only through exploitation, never by reading text.

**Discovery, not guessing.** No internal route has to be brute-forced. Each target leaks the
*existence* of its internal namespaces the way real applications do during an assessment — through
service indexes and HAL-style `_links` in API responses, parent-collection listings, verbose 404s,
a cache manifest, a service registry, and leftover developer comments in the app's JavaScript. A
researcher observes the app, reads responses in DevTools, inspects source, and follows those
breadcrumbs to each internal route, then works out the traversal to reach it. The clues reveal
*what exists*; they never reveal the payload or name the vulnerability class.

## Platform features

- **Accounts** — registration, login/logout; passwords hashed with scrypt (per-user salt);
  sessions are signed HttpOnly cookies.
- **Challenges** — ten flags across six targets, grouped by application, with difficulty badges
  and a category. Briefs are deliberately terse.
- **Tiered progression** — Easy is open from the start; capturing any Easy flag unlocks Medium;
  capturing any Medium unlocks Hard.
- **Scoring** — points awarded once per challenge per user (no duplicate scoring). Solves are
  stored in the database.
- **Leaderboard** — updates automatically on each solve; sorted by score then earliest last-solve;
  shows rank, username, score, number of solves, and last-solve time; highlights the current user.
- **Profiles** — score, rank, completion %, solved challenges, and achievement badges.
- **Admin dashboard** — list users, view per-user solves/score, reset a user's progress, read the
  **private writeups** (intended solution, root cause, flag placement, detection, mitigation,
  references) for every challenge, and **reset user passwords**.

## Password reset (admin-driven)

There is no email system. Password recovery is handled by an administrator, which suits a
self-hosted CTF with no mail server:

- The login page shows **"Forgot your password? Contact the administrator to have it reset."**
- In the admin dashboard, an admin can **search for a user**, then **set a new password** (typed in)
  or **generate** a strong one. The password is hashed with the same mechanism used everywhere
  (scrypt + a fresh per-user salt) and shown **once** so the admin can relay it out-of-band.
- The admin can tick **"Require this user to change the password on next login."** When set, the
  user's next login lands on a forced change-password screen (no current password required) before
  they can use the platform. Normal voluntary password changes (via the "change password" link in
  the header) do require the current password.

Existing databases are migrated automatically: a `must_change_password` column is added on startup
if absent, with no data loss.

## Challenges

Ten flags — 3 Easy / 4 Medium / 3 Hard, 2600 points total — spread across:

| Target      | Flags | Tiers              |
|-------------|-------|--------------------|
| Helpdesk    | 3     | Easy, Easy, Easy   |
| ShopFront   | 3     | Medium, Medium, Hard |
| MetricsHub  | 1     | Medium             |
| Gateway     | 1     | Medium             |
| CDN Edge    | 1     | Hard               |
| BankPortal  | 1     | Hard               |

All challenges are based on realistic **Client-Side Path Traversal** exploitation patterns and
chains (internal-API access, IDOR, CSPT2XSS, SSRF, cache poisoning, CSPT2CSRF, account-takeover
chains, and multi-step discovery-then-pivot). The intended solution for each is documented in the
admin-only writeups, which cite real, verifiable research and CVEs (Doyensec CSPT2CSRF, PortSwigger
Web Security Academy, CVE-2025-4123, CVE-2023-5123, and others).

## Project layout

```
Dockerfile           Node 22 production image
docker-compose.yml   one-command startup + persisted volume (port 3000)
docker-entrypoint.sh initializes the DB (seeds admin), then starts the server
.dockerignore
server/
  index.js        Express app: auth, sessions, platform API, admin, static, labs mount
  labs.js         the six vulnerable target applications (the exploitable routes)
  challenges.js   challenge briefs (public) + private admin writeups + flags
  db.js           SQLite schema + queries (node:sqlite)
  initdb.js       DB initialization + admin seed
public/
  index.html      SPA shell
  css/app.css     security-console theme
  js/             api.js (client) · ui.js (helpers + boot) · app.js (views + routing)
  targets/        the six interactive vulnerable applications (one folder each)
test.js            integration tests (53 checks, incl. admin password reset)
discovery.js       discovery-chain tests: every flag reachable via observable clues, not guessing (26 checks)
e2e.js             end-to-end exploit->submit + privacy model (29 checks)
playwright-e2e.js  real-browser platform test: all 10 flags + spoiler/privacy checks (44 checks)
playwright-targets.js real-browser test that captures every flag through the target app UIs (13 checks)
playwright-pwreset.js real-browser test of admin password reset + forced change (11 checks)
DESIGN.md          internal challenge design notes
```

## Tests

```bash
node test.js      # integration: every flag reachable, gating, scoring, privacy model, admin writeups
node e2e.js       # end-to-end: register, exploit all 10, submit, verify state + privacy
```

Both run an in-process server on an ephemeral port and exit with a pass/fail summary. A real-browser
suite (`playwright-e2e.js`) drives Chromium through registration, in-browser exploitation of every
flag, scoring/leaderboard/profile, persistence, and admin writeup access.

## Database

SQLite, with tables for users, solves (unique per user+challenge), and per-user hint-unlock records
(retained for compatibility). The users table includes a `must_change_password` flag used by the
admin password-reset flow. Leaderboard and profile views are computed with aggregate queries.
The database file lives on the persisted Docker volume.

## Security note

These applications are intentionally vulnerable for training and competition. Do not deploy this on
the public internet or alongside anything sensitive. Run it locally.
