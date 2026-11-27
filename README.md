# PathHunt

A hands-on web security CTF. Investigate ten deliberately insecure pages, capture their flags, and uncover a map of the target’s paths. Learn source inspection, encodings, crawler reconnaissance, directory guessing, HTTP headers, cookies, APIs, client-side authentication and fragment reassembly.

The platform is a separate, authenticated application. Accounts, sessions, flag verification, hints, scoring and progress live on the server. **Every player gets their own flags**, so a copied flag never scores and is reported to admins.

## Quick start

Use **Node.js 24 or newer** and npm 11. No database service, compiler or Docker installation is needed for the core track.

```powershell
npm install
npm start
```

Open **http://localhost:3000**, create an account and start your survey. The challenge site runs at **http://127.0.0.1:4000**. Use the hostname shown for each app; substituting one for the other is rejected. Stop with Ctrl+C.

```powershell
npm test                 # Integration, security and automated solver tests
npm run dev              # Restart the servers when source files change
npm run test:browser     # Optional local Chromium/Edge/Chrome UI checks
npm run admin -- grant <username>   # Make an account an admin (also: revoke, list)
npm run backup           # Consistent database copy in data/backups/, safe while running
```

`test:browser` uses a temporary browser profile, ephemeral app ports and an in-memory database. It requires an installed Chromium-family browser; set `BROWSER_EXECUTABLE` to its full path if it is not detected. It checks 360px and 1440px in light and dark, saves screenshots and a report in ignored `artifacts/browser/`, and exercises normal forms and JavaScript enhancements. It uses Node’s WebSocket support and adds no browser automation dependencies.

## Architecture

One Node process launches two Express 5 applications. Both bind to `127.0.0.1` by default.

| Application | Default origin | Responsibilities |
| --- | --- | --- |
| Platform | `http://localhost:3000` | Accounts, briefings, hints, submissions, field map, scoreboard |
| Target | `http://127.0.0.1:4000` | Deliberately insecure challenge pages and resources |

**Cookies are scoped by hostname, not port.** The distinct hostnames keep the target’s editable `role` cookie away from platform sessions. Both apps reject the wrong hostname. Do not place them under the same hostname. A configured reverse proxy must preserve the expected Host header; forwarded IP headers are not trusted.

SQLite uses Node’s built-in `node:sqlite` `DatabaseSync` API. The schema is versioned through `PRAGMA user_version`. `data/pathhunt.db` contains users, hashed session tokens, solves, hint purchases and submission audit records. Anonymous sessions have a nullable user ID so registration and login forms can use synchronizer CSRF tokens too. Expired sessions are cleaned on requests.

The catalogue lives in `src/platform/challenges.js`. Score is calculated as captured challenge points minus purchased hint costs. There is no stored score counter. Unique composite keys make solves and hint purchases idempotent. A hint costs 10% or 25% of its challenge’s points, **rounded to the nearest integer**. Hints are charged independently and scores may be negative. Catalogue edits do not retroactively change recorded awards or purchases.

Scoreboards rank by score, then the earliest last solve. For equal scores, users without solves follow those with solves; remaining ties follow account creation time and ID. One helper derives named survey ranks from the fraction of challenges completed. The next challenge is always the first unsolved entry.

```text
server.js                      Entry point and startServers/listen exports
src/config.js                  Validated environment configuration
src/lib/                       Escaping, flags, passwords, tokens, rate limiter
src/platform/db.js             Schema migration and derived scores
src/platform/challenges.js     Catalogue and unlock/rank rules
src/platform/app.js            Platform factory and security middleware
src/platform/routes/           Authentication, challenge and lab routes
src/platform/views/            Escaped, server-rendered HTML
src/platform/lab.js            Optional Juice Shop import and verification
src/challenges/app.js          Target factory and dynamic challenge resources
src/challenges/pages/          Target page layout
public/css/                    Design tokens (light-dark), components, responsive layouts
public/js/                     Theme toggle, enhanced flag submission, copy address
scripts/                       Reset, lab import and optional browser QA
test/                          Integration and automated solver tests
```

`createPlatformApp({ db, config, secret, lab?, now? })` and `createChallengeApp({ config, secret })` return Express apps without opening listeners. Tests start them on port `0` with an in-memory database and controllable clocks. Production uses an on-disk database and a random installation key.

## Configuration

Set environment variables before starting Node. `.env` files are **not loaded automatically**.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind address for both apps |
| `ALERT_WEBHOOK_URL` | Unset | Optional Discord or Slack webhook for organizer alerts about flag sharing. Must be HTTPS (plain HTTP only for loopback). Keep it secret. |
| `TRUST_PROXY` | Off | Set when behind a reverse proxy so rate limits see each visitor’s IP: `loopback` (proxy on the same server), a hop count such as `1`, or proxy addresses/CIDRs. `true` is refused because it would let visitors spoof their IP. |
| `PLATFORM_PORT` | `3000` | Platform listener port |
| `CHALLENGE_PORT` | `4000` | Target listener port |
| `PLATFORM_URL` | `http://localhost:<PLATFORM_PORT>` | Platform origin and expected hostname |
| `CHALLENGE_URL` | `http://127.0.0.1:<CHALLENGE_PORT>` | Target origin and expected hostname |
| `UNLOCK_MODE` | `sequential` | `sequential` or `open` |
| `DATA_DIR` | `data/` | Database, key and lab-import directory, relative to repo root |
| `PATHHUNT_SECRET` | `data/instance.key` | Optional explicit instance secret; use a long random value |
| `LAB_URL` | Unset | Opt-in loopback Juice Shop origin, e.g. `http://127.0.0.1:3001` |
| `LAB_CTF_KEY` | Unset | Same secret as Juice Shop’s `CTF_KEY` |
| `BROWSER_EXECUTABLE` | Auto-detected | Browser executable for optional UI checks |

Origins must be HTTP(S) URLs without a path, credentials, query or fragment. HTTPS URLs assume TLS terminates at a reverse proxy in front of the app; Node’s listeners serve HTTP. An HTTPS `PLATFORM_URL` enables Secure session cookies. Custom local hostnames must resolve to the bind address and remain different across apps.

PowerShell example:

```powershell
$env:UNLOCK_MODE = 'open'
$env:PLATFORM_PORT = '3100'
$env:CHALLENGE_PORT = '4100'
npm start
```

Sequential mode unlocks each challenge after its predecessor is solved. Locked entries expose only their number, title and points; their paths, briefings, categories and hints do not appear in platform HTML or JSON. The target is intentionally discoverable, so players can explore its resources independently. The platform enforces unlocks when accepting flags or purchasing hints.

## Hosting a competition

PathHunt runs as one Node process behind a reverse proxy that handles HTTPS. These steps use a Linux server, [Caddy](https://caddyserver.com) for automatic certificates and systemd to keep it running. Ready-made files are in [`deploy/`](deploy/).

1. **DNS.** Point two hostnames at the server, for example `pathhunt.example.com` (platform) and `practice.example.com` (practice site). They must differ: cookies are scoped by hostname, which keeps players’ sessions away from the deliberately insecure practice site. Separate registrable domains are stronger still, but two subdomains work.
2. **Install.** Install Node.js 24 or newer, then:
   ```bash
   sudo useradd --system --home /opt/pathhunt pathhunt
   sudo git clone <your-repo-url> /opt/pathhunt && cd /opt/pathhunt
   sudo npm ci --omit=dev
   sudo mkdir -p data && sudo chown -R pathhunt:pathhunt data
   ```
3. **Configure.** `sudo cp deploy/pathhunt.env.example /etc/pathhunt.env`, set your two URLs, keep `TRUST_PROXY=loopback`, then `sudo chmod 600 /etc/pathhunt.env`.
4. **Run.** `sudo cp deploy/pathhunt.service /etc/systemd/system/` and `sudo systemctl enable --now pathhunt`. Check `journalctl -u pathhunt -f`; the startup lines print both URLs and the proxy setting.
5. **HTTPS.** Put your hostnames in [`deploy/Caddyfile`](deploy/Caddyfile), copy it to `/etc/caddy/Caddyfile` and `sudo systemctl reload caddy`. With `https://` URLs, PathHunt marks session cookies Secure and sends HSTS.
6. **First admin.** Create your account on the site, then on the server run `cd /opt/pathhunt && sudo -u pathhunt node scripts/admin.js grant <your-username>`. Admins can only be created from the command line.
7. **Set up the event** in **Admin → Settings**: start and end times (UTC), an optional scoreboard freeze, and whether registration is open.
8. **Monitor.** `GET /healthz` returns `ok` for uptime checks. Back up during the event with `sudo -u pathhunt node scripts/backup.js` (for example from cron every 15 minutes) and keep `data/instance.key` with your backups.

Before the event, solve every challenge once with an admin account (admins bypass the competition window and are hidden from the scoreboard), and check both hostnames load over HTTPS.

### Admin panel

Signed-in admins get an **Admin** link in the navigation.

- **Overview:** competition status, players, active players in the last hour, captures, 24-hour submissions and accuracy, per-challenge solve rate, attempts, hints and **first blood**, a live top five (live even while the public board is frozen) and recent admin actions.
- **Players:** search accounts, then **suspend** (signs them out, blocks sign-in and hides them from the board), **restore**, **reset progress**, **make or remove admin**, or **delete** an account. You can’t do these to your own account, and every action is logged.
- **Submissions:** the latest 200 flag attempts, filterable by player, challenge and result. Submitted text is never stored, only whether it was correct.
- **Settings:** open or close registration, set the start and end times, freeze the scoreboard and show an announcement banner to signed-in players.

**Flag-sharing alerts.** When a player submits another player's flag, every admin is notified:

- a red badge with the number of new incidents on the **Admin** link, cleared when that admin opens the overview or the shared-flag submissions;
- a pop-up on any PathHunt page an admin has open (checked every 20 seconds and whenever the tab regains focus), with a **Review** link;
- optional desktop notifications: **Admin → Overview → Turn on desktop alerts** (per browser);
- optional chat messages in Discord or Slack via `ALERT_WEBHOOK_URL`, even when nobody has PathHunt open. Retries of the same copied flag alert once per 10 minutes, at most 20 messages a minute, and messages never contain flags. **Admin → Settings → Send test alert** checks delivery.

During the window: before the start, players can sign in but challenges, the progress API and the practice site are closed. After the end, flags and hints close and the scoreboard shows the final standings. Clear the freeze time after the event to reveal live results.

## Data, flags and reset

The first start creates a random `data/instance.key`. Core flags are **per player**: HMAC-SHA256, keyed with that secret, of the challenge slug and the player's account (id plus creation time, so a recycled id never inherits old flags), shortened to a ten-hex-character suffix. Flags are case-sensitive; submissions trim surrounding whitespace.

### Per-player flags and the practice site

The practice site runs on its own hostname and never sees the platform session, so it learns who a player is from the **Open practice site** button: the link carries a signed entry token valid for two hours, which the practice site swaps for its own `ph_player` cookie (signed, HttpOnly, 30 days) and then removes from the address. Entry tokens and cookies use separate derived keys, so neither can stand in for the other. Visitors without a valid identity get a page asking them to open the challenge from their dashboard, and never see a flag. Players using `curl` or other tools send their `ph_player` cookie, which they can copy from the browser's developer tools.

When a wrong submission matches another player's flag for that challenge, it is rejected with an explanation and recorded with both names. Admins see these under **Admin → Overview → Flag sharing**, in the submissions log (filter **Shared flag**) and on each player's page as "Used shared flags" and "Flags leaked". Comparisons use fixed-length digests and `timingSafeEqual`. Raw submissions and raw session tokens are not persisted.

Back up the database **and its matching key** while the server is stopped. If you use `PATHHUNT_SECRET`, back up that configuration too. Changing the key changes flags but does not clear existing scores. Never publish or statically serve the ignored `data/` directory.

Account settings offer a confirmed progress reset. It clears that user’s solves and hints in both tracks, retaining the account and submission audit records so reset cannot bypass rate limits.

For a complete installation reset, **stop the server first**:

```powershell
npm run reset
npm start
```

This removes repository `data/`, including accounts, sessions, progress and lab imports, and generates a new key. The script refuses custom data directories and symlinked data directories. Manage custom `DATA_DIR` backups and deletion manually. An existing `PATHHUNT_SECRET` overrides the new file; change or unset it to rotate active flags.

## Add a core challenge

1. Append a definition in `src/platform/challenges.js`: stable slug, title, category, difficulty, points, target path, briefing, two hints and map nodes. IDs follow catalogue order; do not reorder or reuse existing IDs on a populated installation.
2. Add target/resource routes to `src/challenges/app.js`. Inject the visiting player's flag at request time with `flag(res, id)`, which calls `flagFor(secret, slug, res.locals.player)`. Limit deliberate secret exposure to the intended technique. Never place flags, hashes or the instance key in public platform assets.
3. Add a solver to `test/solvers.test.js` that reads the resources a player would inspect and submits the extracted flag. Test new trust boundaries and leak regressions.
4. Run `npm test` and `npm run test:browser`. Update learning copy and documentation if the curriculum changes. Completion counts and rank thresholds use catalogue length.

Templates use the auto-escaping `html` tagged template in `src/lib/html.js`, supporting nested templates and arrays. All interpolated strings are escaped. Do not add raw-HTML escape hatches or interpolate untrusted values into JavaScript/CSS. Platform scripts are external and update text nodes rather than `innerHTML`.

## Optional lab: OWASP Juice Shop

The core track works without Docker. For server-side exploitation practice, run an established training target separately. PathHunt imports Juice Shop’s challenge list and verifies its CTF codes using a shared key; it adds no exploitable server-side lessons to the platform.

Follow the official [Juice Shop CTF guide](https://pwning.owasp-juice.shop/companion-guide/latest/part4/ctf.html). Use a current image release, review compatibility, and pin your event to an image tag or digest. Each participant should use their own Juice Shop instance. This adapter supports one configured local target per PathHunt installation.

PowerShell example (Docker must already be installed):

```powershell
# Generate a private key once and keep it for the lifetime of this lab.
$labKey = node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
docker run --rm --name pathhunt-juice-shop -p 127.0.0.1:3001:3000 -e NODE_ENV=ctf -e "CTF_KEY=$labKey" bkimminich/juice-shop
```

In another PowerShell window, supply the same key:

```powershell
$env:LAB_URL = 'http://127.0.0.1:3001'
$env:LAB_CTF_KEY = '<the same private key supplied to Docker>'
npm run lab:import
npm start
```

The importer reads `/api/Challenges` from the loopback origin, validates the list, and writes only metadata to `data/lab-challenges.json`. Redirects are rejected. It does not import solutions. Start Juice Shop before importing. PathHunt then starts from cached metadata even if the target is stopped. Reimport and restart PathHunt when changing the target version; keep version, exact challenge names and CTF key consistent during an event.

The Lab page has its own score and scoreboard. Points are `difficulty × 100`; core hints do not apply. Juice Shop CTF codes are HMAC-SHA1 of the **exact challenge name** using the shared key, matching the [upstream implementation](https://github.com/juice-shop/juice-shop/blob/master/lib/utils.ts). Verification is server-side and constant-time. Neither key nor expected codes enter the Lab page. Core and lab submissions share a per-user rate limit.

For exports to other scoring systems, the official [juice-shop-ctf-cli](https://github.com/juice-shop/juice-shop-ctf) supports other frameworks’ challenge/flag formats. PathHunt imports directly from the same challenge-list API. It does **not** parse CTFd/RootTheBox export archives or install that CLI as a dependency.

Tests cover a known HMAC compatibility vector, metadata import fixtures and submissions. A live Docker/Juice Shop end-to-end run is not part of `npm test`.

## Security and accessibility

- The practice site is insecure by design: it discloses flags through browser-visible resources and trusts a tamperable cookie in one lesson. Those lessons only ever reveal flags. When hosting, serve the platform and practice site on separate hostnames over HTTPS through a reverse proxy, and keep the Node listeners bound to `127.0.0.1` behind it.
- Passwords use scrypt with independent random salts. Sessions use 32 random bytes; only SHA-256 token hashes are stored. Host-only cookies are HttpOnly and SameSite=Lax, expiring after seven days for authenticated users. Login and password changes rotate tokens; logout deletes them; password changes invalidate other sessions.
- Every platform POST requires CSRF protection, including authentication. Login allows 10 attempts per minute per IP plus normalized username, with an extra IP cap. Flag limits use persistent audit rows: 10 submissions per minute per user across both tracks. Login limits are in-memory and reset on process restart.
- Strict platform CSP disallows inline scripts/styles, embedding and external resources. Only explicit asset directories are served, with local fonts, `nosniff`, `same-origin` referrers and `no-store` responses.
- Normal forms work without JavaScript. JavaScript adds live flag feedback and a remembered theme; without it, the default dark theme is used. Browser-based target lessons remain inspectable through linked source files even without script execution.
- Semantic HTML, labelled inputs, visible keyboard focus, a skip link and live results support accessibility. Ambient motion (aurora drift, the floating layer stack, pulses) and the flag-planting animation are disabled under reduced-motion preferences.

Not yet included: email password recovery and rate-limit coordination across multiple processes (run a single PathHunt process). The Juice Shop lab track uses Juice Shop's own flag codes, which are the same for every player.

## Screenshots

<!-- Replace with selected images after reviewing artifacts/browser/. -->

Screenshot placeholders: landing, dashboard with site map, challenge page, scoreboard, mobile and dark theme. Run `npm run test:browser` to regenerate screenshots.

## License

Code remains under the [MIT License](LICENSE). The self-hosted Plus Jakarta Sans and JetBrains Mono fonts use the SIL Open Font License 1.1. Complete notices are in [licenses/Plus-Jakarta-Sans-OFL.txt](licenses/Plus-Jakarta-Sans-OFL.txt) and [licenses/JetBrains-Mono-OFL.txt](licenses/JetBrains-Mono-OFL.txt).
