<div align="center">

# PathHunt

**Look beneath the page. Follow the evidence. Capture the flag.**

A web security CTF with ten guided challenges, personal flags, a growing site map, and competition tools for organizers.

<p>
  <img src="https://img.shields.io/badge/Node.js-24%2B-2dd4bf?style=flat-square" alt="Node.js 24 or newer" />
  <img src="https://img.shields.io/badge/Express-5-94a3b8?style=flat-square" alt="Express 5" />
  <img src="https://img.shields.io/badge/Storage-SQLite-94a3b8?style=flat-square" alt="SQLite storage" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2dd4bf?style=flat-square" alt="MIT License" /></a>
</p>

<p>
  <a href="#quick-start">Quick start</a> ·
  <a href="#admin-panel">Admin panel</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#deployment">Deployment</a>
</p>

</div>

---

PathHunt separates the authenticated scoring platform from a deliberately insecure practice site. Players inspect browser-visible resources, submit their own flags, and uncover the target's paths as they progress. Organizers manage access, monitor activity, and control the competition from an admin panel.

The core track runs with **Node.js and npm**. SQLite is built into Node; no separate database service, Docker installation, or frontend build is required.

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Admin panel](#admin-panel)
- [Gameplay and challenges](#gameplay-and-challenges)
- [Screenshots](#screenshots)
- [Configuration](#configuration)
- [Development and testing](#development-and-testing)
- [Architecture](#architecture)
- [Deployment](#deployment)
- [Data and backups](#data-and-backups)
- [Optional Juice Shop lab](#optional-juice-shop-lab)
- [Security and accessibility](#security-and-accessibility)
- [Troubleshooting](#troubleshooting)
- [License](#license)

## Features

| For players | For organizers |
| --- | --- |
| Ten challenges from source inspection to fragment reassembly | Competition schedules, registration controls, and announcements |
| Personal core flags and server-verified scoring | Flag-sharing detection and optional chat alerts |
| Progressive unlocks or open exploration | Player suspension, role management, and session revocation |
| Paid hints, progress tracking, and an expanding site map | Analytics, activity filters, audit logs, and CSV reports |
| Separate core and optional lab scoreboards | Scoreboard freezes and submission pause/resume |
| Responsive layouts, dark/light themes, and local fonts | A persistent database with online backups |

## Quick start

### 1. Install and run

Install **Node.js 24 or newer** and npm, then clone or download this repository. From the project directory:

```sh
npm ci
npm start
```

| Application | Local address | Purpose |
| --- | --- | --- |
| Platform | [localhost:3000](http://localhost:3000) | Registration, challenges, submissions, scoreboards, and administration |
| Practice site | [127.0.0.1:4000](http://127.0.0.1:4000) | Challenge pages and resources |

> [!IMPORTANT]
> Use the exact hostname shown for each application. `localhost` and `127.0.0.1` intentionally separate their cookies; changing only the port does not provide that separation.

### 2. Start playing

1. Create an account on the platform.
2. Open a challenge from your dashboard.
3. Use **Open practice site** to establish your personal practice-site identity.
4. Investigate the page, find your flag, and submit it on the platform.

The first startup creates the database and an installation key in `data/`. Stop the server with **Ctrl+C**.

### 3. Create the first admin

Register a normal account first. In a second terminal, from the project directory, replace `your_username` with that account's username:

```sh
npm run admin -- grant your_username
```

Sign in to open the admin workspace automatically, or visit [localhost:3000/admin](http://localhost:3000/admin) directly. The first admin is granted from the command line; existing admins can manage other accounts' roles through the panel.

```sh
npm run admin -- list
npm run admin -- revoke your_username
```

If the server uses a custom `DATA_DIR`, set the same value when running admin or backup commands.

## Admin panel

Admins sign in to a dedicated workspace with a sidebar on desktop and a collapsible **Menu** on mobile. Players continue to land on their challenge dashboard. All admin pages require server-verified admin access; admin accounts are hidden from the standings.

Use **Player view** to visit the challenge dashboard and **Back to admin** to return. Your admin permissions remain active in player view, including competition testing privileges. **Account settings** opens your shared account page.

| Section | What you can do |
| --- | --- |
| **Overview** | Review competition status, player totals, recent submissions, challenge solve rates, first blood, flag-sharing alerts, and a live top five. |
| **Scoreboard** | View full live standings, podium positions, captures, and scores for the core track or optional lab. Open a player's management page, refresh results, or compare with the public scoreboard. |
| **Analytics** | Compare the last 24 hours, 7 days, or 30 days: submission trends, accuracy, captures, hint use, shared flags, and challenge performance. Export challenge statistics as CSV. |
| **Activity** | Filter registrations, correct/incorrect submissions, shared-flag attempts, and hint purchases by username, event, and time range. |
| **Players** | Search accounts; inspect progress, last activity, and sign-in sessions; sign out, suspend, restore, promote, demote, reset, or delete another account. |
| **Submissions** | Inspect the latest 200 attempts, filtered by player, challenge, and result. Submitted flag text is not stored. |
| **Audit log** | Search organizer actions and inspect before/after values for settings changes. Download matching records as CSV. |
| **Settings** | Control registration, start/end times, scoreboard freezing, announcements, and submission pausing. Test configured chat alerts. |

### Competition controls

- **Schedule:** admin time inputs use UTC. Before the start, player challenge access and the practice site are closed. After the end, player flag submissions and hint purchases close.
- **Pause submissions:** temporarily stop player flag submissions and hint purchases in both tracks. Browsing and practice access remain available. Pausing does not extend the scheduled end time.
- **Freeze standings:** hold the public scoreboard at a selected time. The admin overview and admin scoreboard retain live standings; clear the freeze to reveal final results. The public scoreboard stays frozen even when opened by an admin.
- **Sign out a player:** revoke all of their platform sessions while keeping their password and progress. The separate practice-site identity cookie is not revoked.

Admins can test platform challenges and submissions outside the competition window and while submissions are paused. The practice site still respects its scheduled opening time. Account actions cannot target the acting admin's own account; another admin must perform them.

### Reading activity reports

Analytics excludes admin testing and includes suspended players' historical activity. The Activity page includes admin testing. **Refresh** updates the reports; Activity and Audit log show 50 records per page, with CSV exports capped at the newest 10,000 matching records.

“Active in last 5m” means recent authenticated platform page activity with a valid session. Activity timestamps update at most once a minute; background progress and alert polling do not keep an idle browser active. An unexpired session alone does not mean someone is online. Existing accounts show **Not recorded** until activity is first observed.

Activity is derived from account, submission, and hint records. Deleting an account or resetting its hints removes the corresponding activity entries. Reports never expose passwords, session tokens, or submitted flag text.

### Flag-sharing alerts

Core flags are personal. Submitting another player's flag is rejected and recorded with both account names. Admins receive:

- A badge on **Overview** in the admin sidebar (or **Admin** in player navigation) and a pop-up on open platform pages, checked every 20 seconds and when the tab regains focus.
- Optional desktop notifications, enabled under **Admin → Overview**.
- Optional Discord/Slack webhook alerts through `ALERT_WEBHOOK_URL`, tested under **Admin → Settings**.

Reviewing the overview or shared-flag submissions clears that admin's badge. Repeated copies of the same flag by the same player trigger at most one webhook alert per 10 minutes; webhook delivery is capped at 20 messages per minute. Alert messages contain no flags.

## Gameplay and challenges

The core track contains **10 challenges worth 1,800 points before hint costs**.

| # | Challenge | Difficulty | Points |
| --- | --- | --- | ---: |
| 01 | HTML source | Beginner | 100 |
| 02 | CSS leak | Beginner | 100 |
| 03 | Base64 JavaScript | Intermediate | 150 |
| 04 | Robots recon | Intermediate | 150 |
| 05 | Directory guessing | Intermediate | 150 |
| 06 | HTTP headers | Intermediate | 200 |
| 07 | Cookie tampering | Intermediate | 200 |
| 08 | Hidden API | Intermediate | 200 |
| 09 | Client-side login | Advanced | 250 |
| 10 | Fragment reassembly | Advanced | 300 |

**Progression:** `UNLOCK_MODE=sequential` opens each challenge after its predecessor is solved. `UNLOCK_MODE=open` allows any order. Locked platform entries hide paths, briefings, categories, and hints; the practice site's resources remain independently discoverable.

**Scoring:** captured points minus purchased hints. The two hints cost 10% and 25% of challenge points, each rounded to the nearest integer. Hints are charged independently, so scores can be negative. Repeated correct submissions do not award additional points.

**Ranking:** higher score wins; ties use the earliest last solve, then account creation time and ID. Players without solves follow solved players on equal scores. Admins and suspended players are excluded from public standings.

## Screenshots

Previews use demonstration accounts from the browser checks. Click an image to view it at full size.

<table>
  <tr>
    <th width="50%">Player dashboard</th>
    <th width="50%">Admin analytics</th>
  </tr>
  <tr>
    <td valign="top"><a href="docs/images/dashboard-dark.png"><img src="docs/images/dashboard-dark.png" alt="Dark player dashboard with capture progress, challenge timeline, and discovered site map" width="100%" /></a></td>
    <td valign="top"><a href="docs/images/admin-analytics-dark.png"><img src="docs/images/admin-analytics-dark.png" alt="Dark admin analytics with activity totals, submission chart, and challenge statistics" width="100%" /></a></td>
  </tr>
</table>

Run `npm run test:browser` to regenerate the full screenshot set in `artifacts/browser/`. That directory is ignored by Git; the selected previews above live in `docs/images/`.

## Configuration

Set environment variables before starting the process. **`.env` files are not loaded automatically.** The production service reads its configured environment file through systemd.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind address for both apps. |
| `PLATFORM_PORT` | `3000` | Platform listener port. |
| `CHALLENGE_PORT` | `4000` | Practice-site listener port. |
| `PLATFORM_URL` | `http://localhost:<PLATFORM_PORT>` | Public platform origin and expected hostname. |
| `CHALLENGE_URL` | `http://127.0.0.1:<CHALLENGE_PORT>` | Public practice-site origin; must use a different hostname. |
| `TRUST_PROXY` | Off | Trusted proxy addresses/CIDRs, a hop count, or `loopback`. `true` is rejected. |
| `UNLOCK_MODE` | `sequential` | `sequential` or `open`. |
| `DATA_DIR` | `data/` | Storage location, resolved relative to the repository root. |
| `PATHHUNT_SECRET` | Generated `data/instance.key` | Override the installation key with a stable, private value. |
| `ALERT_WEBHOOK_URL` | Unset | Optional organizer chat alerts. HTTPS is required except for loopback testing. |
| `LAB_URL` | Unset | Optional Juice Shop loopback origin, such as `http://127.0.0.1:3001`. |
| `LAB_CTF_KEY` | Unset | The same private value as Juice Shop's `CTF_KEY`. |
| `BROWSER_EXECUTABLE` | Auto-detected | Chromium, Edge, or Chrome executable for browser checks. |

Origins must be HTTP(S) URLs without credentials, paths, queries, or fragments. HTTPS origins assume TLS terminates at a reverse proxy; Node's listeners serve HTTP. An HTTPS platform origin enables Secure session cookies. Custom hostnames must resolve to the listening host.

<details>
<summary><strong>Example: open progression on custom local ports</strong></summary>

PowerShell:

```powershell
$env:UNLOCK_MODE = 'open'
$env:PLATFORM_PORT = '3100'
$env:CHALLENGE_PORT = '4100'
npm start
```

Bash:

```bash
UNLOCK_MODE=open PLATFORM_PORT=3100 CHALLENGE_PORT=4100 npm start
```

These examples use derived local URLs. If you also set explicit `PLATFORM_URL` or `CHALLENGE_URL` values, update those to match.

</details>

## Development and testing

| Command | Purpose |
| --- | --- |
| `npm start` | Start both applications. |
| `npm run dev` | Start with Node's source-file watcher. |
| `npm test` | Run integration, security, persistence, monitoring, and challenge-solver tests. |
| `npm run test:browser` | Exercise real browser flows and responsive layouts. |
| `npm run admin -- list` | List admin accounts. |
| `npm run backup` | Create a consistent database snapshot. |
| `npm run lab:import` | Import configured Juice Shop challenge metadata. |
| `npm run reset` | Delete local installation data and generate a new key; see [resetting data](#resetting-data). |

Browser checks use an installed Chromium-family browser, a temporary profile, ephemeral ports, and an in-memory database. They cover 360px and 1440px layouts in light and dark themes, authentication, forms with and without JavaScript, submissions, hints, theme persistence, the admin workspace and scoreboards, mobile menu keyboard controls, and cookie isolation. Screenshots and a JSON report are written to `artifacts/browser/`; no browser automation dependency or browser download is required.

### Adding a core challenge

1. Append a definition to [`src/platform/challenges.js`](src/platform/challenges.js): stable slug, title, category, difficulty, points, target path, briefing, two hints, and map nodes. IDs follow catalogue order; do not reorder or reuse IDs on a populated installation.
2. Add practice-site routes in [`src/challenges/app.js`](src/challenges/app.js). Generate the visiting player's flag at request time using the existing `flag(res, id)` helper.
3. Add a solver to [`test/solvers.test.js`](test/solvers.test.js) that inspects the same resources a player would use. Cover new trust boundaries and unintended flag exposure.
4. Run the automated and browser checks, then update the curriculum documentation. Completion counts and rank thresholds follow catalogue length.

Templates use the escaping `html` tagged template in [`src/lib/html.js`](src/lib/html.js), including nested templates and arrays. Keep platform scripts external, update text nodes instead of `innerHTML`, and avoid interpolating untrusted values into JavaScript or CSS. Catalogue changes do not retroactively alter stored point awards or hint costs.

## Architecture

One Node process starts two Express applications. Both bind to loopback by default and share the installation's database and key.

```mermaid
flowchart LR
    Player[Player browser] --> Platform["Platform · localhost:3000"]
    Player --> Practice["Practice site · 127.0.0.1:4000"]
    Admin[Organizer browser] --> Platform
    Platform --> DB[(SQLite)]
    Practice --> DB
    Platform -. signed player entry link .-> Practice
```

The platform handles authentication, scoring, hints, competition controls, and reporting. The practice site renders deliberately insecure learning resources using a separate signed identity cookie. Both validate the expected hostname. Forwarded client IPs are ignored unless `TRUST_PROXY` explicitly trusts the proxy.

<details>
<summary><strong>Repository map and storage details</strong></summary>

```text
server.js                       Starts and stops both applications
src/config.js                   Validated environment configuration
src/lib/                        Escaping, authentication primitives, assets, rate limits
src/platform/app.js             Platform middleware and route composition
src/platform/db.js              SQLite migrations, progress, and standings
src/platform/challenges.js      Core challenge catalogue and unlock rules
src/platform/monitoring.js      Analytics, activity, audit queries, and CSV formatting
src/platform/settings.js        Competition settings and scheduling
src/platform/alerts.js          Optional organizer webhook alerts
src/platform/lab.js             Juice Shop import and code verification
src/platform/routes/           Authentication, challenges, lab, and admin endpoints
src/platform/views/            Server-rendered platform and admin pages
src/challenges/                 Practice-site routes and layout
public/                        Shared styles, themes, and browser enhancements
scripts/                       Admin CLI, backups, reset, lab import, browser checks
test/                          Integration, security, migration, and solver tests
deploy/                        Caddy, systemd, and environment examples
docs/images/                   Selected README screenshots
```

SQLite uses Node's built-in `DatabaseSync` API with versioned migrations. Scores are derived from solve and hint records rather than a mutable score counter. Unique keys make captures and hint purchases idempotent. The database stores hashed session tokens, account state, competition settings, submission history, and admin actions.

App factories return Express applications without opening listeners, allowing tests to use isolated databases and controllable clocks. Database upgrades run automatically on startup and preserve existing accounts and scores.

</details>

## Deployment

The supplied deployment uses one Node process behind Caddy with HTTPS and systemd. Start from [`deploy/pathhunt.env.example`](deploy/pathhunt.env.example), [`deploy/pathhunt.service`](deploy/pathhunt.service), and [`deploy/Caddyfile`](deploy/Caddyfile).

1. **Prepare the host.** Install Node.js 24+, npm, and Caddy on a Linux server. Point two different hostnames at it, such as `pathhunt.example.com` and `practice.example.com`.
2. **Install the app.** Create a `pathhunt` service user, place this repository at `/opt/pathhunt`, run `npm ci --omit=dev` there, and give that user write access to `/opt/pathhunt/data`.
3. **Configure origins.** Copy the environment example to `/etc/pathhunt.env`, set both HTTPS origins, keep `HOST=127.0.0.1`, and use `TRUST_PROXY=loopback` when Caddy runs on the same host. Restrict access to the environment file with `sudo chmod 600 /etc/pathhunt.env`.
4. **Start the service.** Install the service file, confirm its Node executable path, then run:

   ```bash
   sudo cp deploy/pathhunt.service /etc/systemd/system/pathhunt.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now pathhunt
   sudo journalctl -u pathhunt -f
   ```

5. **Enable HTTPS.** Replace the example hostnames in the Caddyfile, install it as `/etc/caddy/Caddyfile`, and reload Caddy. Keep the Node listeners private; the proxy must preserve the expected Host header.
6. **Create your admin.** Register on the public platform, then from `/opt/pathhunt` run `sudo -u pathhunt node scripts/admin.js grant your_username`. Use the server's `DATA_DIR` if customized.
7. **Prepare the competition.** Configure schedules, registration, and alerts in Admin. Verify both origins and test the challenge flow before setting a future opening time.
8. **Monitor and back up.** The platform's `GET /healthz` returns `ok`. Use the [backup command](#data-and-backups) during the event and retain the matching installation key.

> [!NOTE]
> The service file permits writes only to `/opt/pathhunt/data`. If you change `DATA_DIR`, update the service's `ReadWritePaths` and directory ownership too. CLI commands do not automatically read `/etc/pathhunt.env`.

Distinct hostnames are required because cookies are scoped by hostname, not port. Separate registrable domains offer stronger isolation than sibling subdomains. Run one PathHunt process: in-memory authentication limits are not coordinated across workers.

## Data and backups

| Location | Contents |
| --- | --- |
| `data/pathhunt.db` | Accounts, sessions, progress, hint purchases, submissions, settings, and admin history. |
| `data/instance.key` | Generated installation secret, unless overridden by `PATHHUNT_SECRET`. |
| `data/lab-challenges.json` | Optional cached Juice Shop challenge metadata. |
| `data/backups/` | Default destination for database snapshots. |

Create a consistent database snapshot **while the server is running**:

```sh
npm run backup
```

Choose a new output filename when needed:

```sh
npm run backup -- ./backups/event-snapshot.db
```

The command refuses to overwrite an existing file. Keep the matching `instance.key` or configured `PATHHUNT_SECRET` with the snapshot, along with lab configuration if used. The database backup command does not copy those files. Stop the server before restoring data or making a manual filesystem copy of a live installation. Never publish the ignored `data/` directory.

### Resetting data

For an individual player, use the confirmed progress reset in Account or Admin. It clears captured flags and hint purchases in both tracks while retaining the account and submission history.

> [!WARNING]
> A full reset deletes accounts, sessions, scores, admin settings, lab imports, and backups inside the repository's `data/` directory. Stop the server and keep any needed backup outside that directory first.

```sh
npm run reset
npm start
```

The reset script supports only the repository's `data/` directory and refuses symlinked or custom data locations. It generates a new installation key. An existing `PATHHUNT_SECRET` still overrides that key; change or unset the variable if you intend to rotate flags.

## Optional Juice Shop lab

The core track is independent of Docker. The optional adapter imports challenge metadata from a separately running OWASP Juice Shop instance and verifies its CTF codes with a shared key. It maintains a separate lab score and scoreboard.

This adapter accepts one configured **loopback** target per PathHunt installation; it does not provision per-player instances. `LAB_URL` must also use a different hostname from `PLATFORM_URL`.

<details>
<summary><strong>Configure a local Juice Shop lab with PowerShell</strong></summary>

Docker must already be installed. Review the [Juice Shop CTF guide](https://pwning.owasp-juice.shop/companion-guide/latest/part4/ctf.html) for target setup. Replace `YOUR_PINNED_TAG` with the image version selected for your event.

```powershell
$labKey = node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
$juiceImage = 'bkimminich/juice-shop:YOUR_PINNED_TAG'
docker run --rm --name pathhunt-juice-shop -p 127.0.0.1:3001:3000 -e NODE_ENV=ctf -e "CTF_KEY=$labKey" $juiceImage
```

Keep the generated key private. In another terminal, supply that same value:

```powershell
$env:LAB_URL = 'http://127.0.0.1:3001'
$env:LAB_CTF_KEY = 'the same private key supplied to Docker'
npm run lab:import
npm start
```

The importer reads `/api/Challenges`, rejects redirects, validates the response, and saves metadata without solutions. Juice Shop must be running during import. PathHunt can subsequently start from the cache; reimport and restart after changing the target version.

</details>

Lab points are `difficulty × 100`; core hints do not apply. Verification uses HMAC-SHA1 of the exact challenge name and the shared CTF key. Keep the version, names, and key consistent during an event. Unlike core flags, lab codes are not personalized per player. Both tracks share the platform's per-user submission limit.

The adapter does not parse CTFd/RootTheBox archives or depend on the [Juice Shop CTF CLI](https://github.com/juice-shop/juice-shop-ctf). Automated tests cover import fixtures and code verification; a live Docker/Juice Shop run is not part of `npm test`.

## Security and accessibility

| Area | Implementation |
| --- | --- |
| Passwords | scrypt with independent random salts. |
| Sessions | Random tokens stored as SHA-256 hashes; host-only, HttpOnly, SameSite=Lax cookies; authenticated sessions expire after seven days. |
| Session rotation | Login and password changes rotate tokens; password changes invalidate other sessions; logout deletes the current session. |
| Request protection | CSRF checks on every platform POST, hostname validation, strict CSP, `nosniff`, and `no-store` responses. |
| Rate limits | Ten flag attempts per minute per user across both tracks, backed by persistent submissions; authentication limits use in-memory IP/account counters. |
| Core flags | HMAC-SHA256 based on the installation key, challenge slug, and account identity. Comparisons use constant-time digest checks. |
| Interface | Labelled controls, keyboard focus, a skip link, live result announcements, dark/light themes, and reduced-motion support. |
| Progressive enhancement | Normal platform forms work without JavaScript; JavaScript adds live feedback, theme persistence, and other conveniences. |

The practice site intentionally demonstrates insecure behavior through browser-visible resources and a tamperable cookie. Keep it separate from the platform when hosting. Its signed player-entry link is valid for two hours and establishes a separate 30-day HttpOnly practice cookie; the entry token is removed from the redirected URL.

Flags are case-sensitive with surrounding submission whitespace trimmed. Raw submissions, raw session tokens, and the installation key are not exposed in admin reports or public platform assets. Fonts are served locally; platform scripts and styles are external.

Known limits: email password recovery and coordinated authentication rate limits across multiple processes are not implemented. The practice identity is independent of platform session revocation, and optional lab codes are shared across players using the same lab configuration.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `node:sqlite` is unavailable | Run `node --version` and use Node.js 24 or newer. |
| “Wrong hostname” | Open the configured URL exactly. Use `localhost` for the default platform and `127.0.0.1` for the default practice site. |
| Practice site asks you to open it from the dashboard | Follow **Open practice site** while signed in so it can establish your personal identity. |
| “No account named …” when granting admin | Register that username first and run the command against the server's `DATA_DIR`. |
| Many players hit the same login limit behind a proxy | Configure `TRUST_PROXY` for the actual proxy; use `loopback` for the supplied local Caddy setup. |
| Environment changes have no effect | Set them in the process environment and restart. `.env` is not loaded automatically. |
| Browser checks cannot find a browser | Install Chromium, Edge, or Chrome, or set `BROWSER_EXECUTABLE` to its executable path. |
| Lab will not start | Start Juice Shop, use matching keys, run `npm run lab:import`, then restart PathHunt. |

## License

PathHunt is released under the [MIT License](LICENSE).

Self-hosted Plus Jakarta Sans and JetBrains Mono fonts use the SIL Open Font License 1.1. Their complete notices are included in [Plus-Jakarta-Sans-OFL.txt](licenses/Plus-Jakarta-Sans-OFL.txt) and [JetBrains-Mono-OFL.txt](licenses/JetBrains-Mono-OFL.txt).

---

<p align="center"><a href="#pathhunt">Back to top</a></p>
