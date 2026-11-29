import { html } from "../../lib/html.js";
import { avatar, csrfField, timeTag, flagMark } from "./layout.js";
import { adminLayout } from "./admin-layout.js";
import { icon } from "./icons.js";
import { toUtcInput } from "../settings.js";

const pad = (id) => String(id).padStart(2, "0");
const fmt = (n) => Number(n).toLocaleString("en-US");
const when = (ms) =>
  ms ? timeTag(ms) : html`<span class="muted">Not recorded</span>`;

const PHASES = {
  open: ["Open", "No start or end time set. Challenges are always available."],
  upcoming: [
    "Upcoming",
    "Players can sign in, but challenges and the practice site stay closed until the start time.",
  ],
  live: ["Live", "The competition is running."],
  ended: [
    "Ended",
    "Flags and hints are closed. The scoreboard shows final results.",
  ],
};

const roleBadges = (u) =>
  html`${u.is_admin
    ? html`<span class="chip chip-small chip-accent">Admin</span>`
    : ""}${u.banned_at
    ? html`<span class="chip chip-small chip-danger">Suspended</span>`
    : ""}`;

export function shell(context, tab, { title, subtitle, actions = "" }, body) {
  return adminLayout(
    title,
    html`<section class="container page admin">
      <header class="page-header">
        <div>
          <p class="admin-kicker">${icon("shield")}Competition management</p>
          <h1>${title}</h1>
          <p class="muted">${subtitle}</p>
        </div>
        ${actions}
      </header>
      ${body}
    </section>`,
    context,
    tab,
  );
}

const noticeBox = (message) =>
  message
    ? html`<p class="notice is-success" role="status">
        ${icon("check")}<span>${message}</span>
      </p>`
    : "";

/* --------------------------------------------------------------- Overview */

export function adminOverview(
  context,
  { stats, rows, leaders, log, phase, sharing, newSince = 0, alerts },
) {
  const s = context.settings;
  const [phaseLabel, phaseText] = PHASES[phase];
  const accuracy = stats.submissions
    ? Math.round((stats.correct / stats.submissions) * 100)
    : 0;
  return shell(
    context,
    "overview",
    {
      title: "Competition overview",
      subtitle: "Watch the competition live and manage players.",
      actions: html`<a class="button button-ghost" href="/admin/scoreboard"
        >${icon("trophy")}View scoreboard</a
      >`,
    },
    html`<section class="glass card-pad status-card phase-${phase}">
        <div class="status-main">
          <span class="phase-badge"
            ><span class="phase-dot" aria-hidden="true"></span
            >${phaseLabel}</span
          >
          <p>${phaseText}</p>
          ${s.submissionsPaused
            ? html`<p class="chip chip-danger">
                Flag submissions and hint purchases are paused
              </p>`
            : ""}
        </div>
        <dl class="status-facts">
          <div>
            <dt>Starts</dt>
            <dd>${s.startsAt ? timeTag(s.startsAt) : "Not set"}</dd>
          </div>
          <div>
            <dt>Ends</dt>
            <dd>${s.endsAt ? timeTag(s.endsAt) : "Not set"}</dd>
          </div>
          <div>
            <dt>Registration</dt>
            <dd>${s.registrationOpen ? "Open" : "Closed"}</dd>
          </div>
          <div>
            <dt>Scoreboard</dt>
            <dd>
              ${s.freezeAt ? html`Freezes ${timeTag(s.freezeAt)}` : "Live"}
            </dd>
          </div>
        </dl>
        <a class="text-link small" href="/admin/settings"
          >Edit settings${icon("arrow-right")}</a
        >
      </section>
      <div class="admin-stats">
        <div class="glass stat-tile">
          <span class="stat-label">${icon("user")}Players</span
          ><strong>${fmt(stats.players)}</strong
          ><span class="stat-note">${stats.suspended} suspended</span>
        </div>
        <div class="glass stat-tile">
          <span class="stat-label">${icon("activity")}Active last hour</span
          ><strong>${fmt(stats.active)}</strong
          ><span class="stat-note">submitted a flag</span>
        </div>
        <div class="glass stat-tile">
          <span class="stat-label">${icon("flag")}Flags captured</span
          ><strong>${fmt(stats.captures)}</strong
          ><span class="stat-note">across all players</span>
        </div>
        <div class="glass stat-tile">
          <span class="stat-label">${icon("bolt")}Submissions, 24h</span
          ><strong>${fmt(stats.submissions)}</strong
          ><span class="stat-note">${accuracy}% correct</span>
        </div>
      </div>
      <section
        class="glass table-card admin-section"
        aria-labelledby="challenge-stats"
      >
        <div class="table-head">
          <h2 class="h5" id="challenge-stats">Challenges</h2>
          <p class="muted small">
            Players only; admin testing is left out. First blood is the first
            player to capture the flag.
          </p>
        </div>
        <table class="table">
          <thead>
            <tr>
              <th scope="col">Challenge</th>
              <th scope="col" class="col-num">Solves</th>
              <th scope="col">Solve rate</th>
              <th scope="col" class="col-hide-sm">First blood</th>
              <th scope="col" class="col-num col-hide-sm">Attempts</th>
              <th scope="col" class="col-num col-hide-sm">Hints</th>
            </tr>
          </thead>
          <tbody>
            ${rows.map(
              (r) =>
                html`<tr>
                  <th scope="row">
                    <span class="challenge-cell"
                      ><span class="row-id">${pad(r.c.id)}</span>${r.c
                        .title}</span
                    >
                  </th>
                  <td class="col-num">${r.solves}</td>
                  <td>
                    <span
                      class="meter"
                      role="img"
                      aria-label="${r.rate}% of players solved this"
                      ><span
                        class="meter-fill w${Math.round(r.rate / 10) * 10}"
                      ></span></span
                    ><span class="meter-text">${r.rate}%</span>
                  </td>
                  <td class="col-hide-sm">
                    ${r.first
                      ? html`<span class="first-blood"
                            >${flagMark()}<a
                              href="/admin/players/${r.first.user_id}"
                              >${r.first.username}</a
                            ></span
                          ><span class="muted small"
                            >${timeTag(r.first.at)}</span
                          >`
                      : html`<span class="muted">Not yet</span>`}
                  </td>
                  <td class="col-num col-hide-sm">${r.attempts}</td>
                  <td class="col-num col-hide-sm">${r.hints}</td>
                </tr>`,
            )}
          </tbody>
        </table>
      </section>
      <section
        class="glass card-pad admin-section sharing-card${sharing.total
          ? " has-alerts"
          : ""}"
        aria-labelledby="sharing-title"
      >
        <div class="card-title-row">
          <h2 class="card-label" id="sharing-title">
            ${icon("alert")}Flag sharing
          </h2>
          <div class="sharing-actions">
            <button
              class="button button-ghost button-small"
              type="button"
              data-desktop-alerts
              hidden
            >
              ${icon("bolt")}<span data-desktop-label
                >Turn on desktop alerts</span
              >
            </button>
            ${sharing.total
              ? html`<a
                  class="text-link small"
                  href="/admin/submissions?result=shared"
                  >See all ${sharing.total}${icon("arrow-right")}</a
                >`
              : ""}
          </div>
        </div>
        <p class="muted small alert-status">
          You’re alerted here as soon as it happens, with a badge on Admin and a
          pop-up on any open page.
          ${alerts.enabled
            ? html`Chat alerts are on (${alerts.host}).`
            : html`Set <code>ALERT_WEBHOOK_URL</code> to also get them in
                Discord or Slack.`}
        </p>
        ${sharing.recent.length
          ? html`<ul class="audit-list">
              ${sharing.recent.map(
                (row) =>
                  html`<li>
                    <span
                      >${row.id > newSince
                        ? html`<span
                            class="chip chip-small chip-danger new-chip"
                            >New</span
                          >`
                        : ""}<a href="/admin/players/${row.user_id}"
                        >${row.username}</a
                      >
                      submitted
                      ${row.owner
                        ? html`<a href="/admin/players/${row.shared_from}"
                              >${row.owner}</a
                            >’s`
                        : "another player’s"}
                      flag for ${row.title}</span
                    >${timeTag(row.submitted_at)}
                  </li>`,
              )}
            </ul>`
          : html`<p class="muted small">
              No shared flags detected. Every player has their own flags, so a
              copied flag is rejected and listed here with both names.
            </p>`}
      </section>
      <div class="admin-columns">
        <section class="glass card-pad" aria-labelledby="leaders">
          <h2 class="card-label" id="leaders">
            ${icon("trophy")}Live top five
          </h2>
          ${leaders.length
            ? html`<ol class="mini-board">
                ${leaders.map(
                  (row, i) =>
                    html`<li>
                      <span class="rank-badge${i < 3 ? ` rank-${i + 1}` : ""}"
                        >${i + 1}</span
                      ><a href="/admin/players/${row.id}">${row.username}</a
                      ><span class="muted small">${row.captured} flags</span
                      ><strong>${fmt(row.score)}</strong>
                    </li>`,
                )}
              </ol>`
            : html`<p class="muted small">No captures yet.</p>`}
          <p class="muted small">
            Always live, even while the public scoreboard is frozen.
          </p>
        </section>
        <section class="glass card-pad" aria-labelledby="audit">
          <h2 class="card-label" id="audit">
            ${icon("rotate")}Recent admin actions
          </h2>
          ${log.length
            ? html`<ul class="audit-list">
                ${log.map(
                  (row) =>
                    html`<li>
                      <span
                        ><strong>${row.username || "Deleted admin"}</strong>
                        ${row.action}
                        <span class="muted">${row.detail}</span></span
                      >${timeTag(row.created_at)}
                    </li>`,
                )}
              </ul>`
            : html`<p class="muted small">
                Nothing yet. Actions on players and settings are recorded here.
              </p>`}
        </section>
      </div>`,
  );
}

/* -------------------------------------------------------------- Scoreboard */

export function adminScoreboard(
  context,
  { rows, track, frozenUntil, updatedAt },
) {
  const top = rows.slice(0, 3);
  return shell(
    context,
    "scoreboard",
    {
      title: "Scoreboard",
      subtitle:
        "Live competition standings. Admins and suspended players are excluded.",
      actions: html`<a
        class="button button-ghost"
        href="/scoreboard${track === "lab" ? "?track=lab" : ""}"
        >${icon("external")}Public scoreboard</a
      >`,
    },
    html` <div class="admin-scoreboard-controls">
        ${context.lab
          ? html`<nav class="segmented" aria-label="Scoreboard track">
              <a
                href="/admin/scoreboard"
                ${track === "core" ? html` aria-current="page"` : ""}
                >Core</a
              ><a
                href="/admin/scoreboard?track=lab"
                ${track === "lab" ? html` aria-current="page"` : ""}
                >Juice Shop lab</a
              >
            </nav>`
          : html`<span class="chip">Core challenges</span>`}
        <a
          class="button button-ghost button-small"
          href="/admin/scoreboard${track === "lab" ? "?track=lab" : ""}"
          >${icon("rotate")}Refresh standings</a
        >
      </div>
      <p class="muted small report-period">
        Updated ${timeTag(updatedAt)}. Points earned, minus hints used.
      </p>
      ${frozenUntil
        ? html`<p class="notice notice-phase" role="status">
            ${icon("lock")}<span
              ><strong>The public scoreboard is frozen.</strong> Players see
              standings as of ${timeTag(frozenUntil)}. These admin standings
              remain live. <a href="/admin/settings">Manage freeze</a></span
            >
          </p>`
        : ""}
      <div class="admin-score-stats">
        <div class="glass stat-tile">
          <span class="stat-label">Ranked players</span
          ><strong>${fmt(rows.length)}</strong
          ><span class="stat-note">Eligible accounts in this track</span>
        </div>
        <div class="glass stat-tile">
          <span class="stat-label">Flags captured</span
          ><strong>${fmt(rows.reduce((sum, r) => sum + r.captured, 0))}</strong
          ><span class="stat-note">Across ranked players</span>
        </div>
        <div class="glass stat-tile">
          <span class="stat-label">Leading score</span
          ><strong>${rows.length ? fmt(rows[0].score) : "—"}</strong
          ><span class="stat-note"
            >${rows.length ? rows[0].username : "No ranked players yet"}</span
          >
        </div>
      </div>
      ${top.length
        ? html`<ol class="podium admin-score-podium" aria-label="Top players">
            ${top.map(
              (r, i) =>
                html`<li class="glass podium-spot place-${i + 1}">
                  <span class="podium-medal">${i + 1}</span>${avatar(
                    r.username,
                    "lg",
                  )}<a class="podium-name" href="/admin/players/${r.id}"
                    >${r.username}</a
                  ><span class="podium-score"
                    >${fmt(r.score)}<small> pts</small></span
                  ><span class="podium-flags"
                    >${flagMark()}${r.captured} flags</span
                  >
                </li>`,
            )}
          </ol>`
        : ""}
      <div class="glass table-card admin-section">
        <table class="table">
          <caption class="sr-only">
            Live ${track === "lab" ? "lab" : "core"} standings
          </caption>
          <thead>
            <tr>
              <th scope="col" class="col-rank">Rank</th>
              <th scope="col">Player</th>
              <th scope="col" class="col-num col-flags">Flags</th>
              <th scope="col" class="col-num">Score</th>
              <th scope="col" class="col-hide-sm">Last capture</th>
              <th scope="col" class="col-hide-sm">
                <span class="sr-only">Manage player</span>
              </th>
            </tr>
          </thead>
          <tbody>
            ${rows.length
              ? rows.map(
                  (r, i) =>
                    html`<tr>
                      <td class="col-rank">
                        <span class="rank-badge${i < 3 ? ` rank-${i + 1}` : ""}"
                          >${i + 1}</span
                        >
                      </td>
                      <th scope="row">
                        <a class="player-name" href="/admin/players/${r.id}"
                          >${r.username}</a
                        >
                      </th>
                      <td class="col-num col-flags">${r.captured}</td>
                      <td class="col-num"><strong>${fmt(r.score)}</strong></td>
                      <td class="col-hide-sm">
                        ${r.last_solve ? timeTag(r.last_solve) : "No captures"}
                      </td>
                      <td class="col-action col-hide-sm">
                        <a
                          class="button button-ghost button-small"
                          href="/admin/players/${r.id}"
                          >Manage<span class="sr-only"> ${r.username}</span></a
                        >
                      </td>
                    </tr>`,
                )
              : html`<tr>
                  <td colspan="6" class="table-empty">
                    No ranked players yet. Registered players will appear here.
                  </td>
                </tr>`}
          </tbody>
        </table>
      </div>
      <p class="muted small table-note">
        Ties go to the earliest last capture. Players without captures follow
        those with captures; remaining ties follow sign-up order.
      </p>`,
  );
}

/* ---------------------------------------------------------------- Players */

export function adminPlayers(context, { q, users, total, notice }) {
  return shell(
    context,
    "players",
    {
      title: "Players",
      subtitle: `${fmt(total)} accounts. Admins and suspended players are hidden from the public scoreboard.`,
    },
    html`${noticeBox(notice)}
      <form
        class="search-bar"
        method="get"
        action="/admin/players"
        role="search"
      >
        <label class="sr-only" for="player-search">Search players</label>
        <span class="search-field"
          >${icon("search")}<input
            class="input"
            id="player-search"
            name="q"
            value="${q}"
            placeholder="Search by username"
            maxlength="24"
            autocomplete="off"
        /></span>
        <button class="button button-ghost" type="submit">Search</button>
      </form>
      <div class="glass table-card">
        <table class="table">
          <thead>
            <tr>
              <th scope="col">Player</th>
              <th scope="col" class="col-num">Rank</th>
              <th scope="col" class="col-num col-flags">Flags</th>
              <th scope="col" class="col-num">Score</th>
              <th scope="col" class="col-hide-sm">Joined</th>
              <th scope="col" class="col-hide-sm">Last active</th>
              <th scope="col" class="col-hide-sm">
                <span class="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            ${users.length
              ? users.map(
                  (u) => html`<tr${u.banned_at ? html` class="is-muted"` : ""}>
                    <th scope="row"><span class="player">${avatar(u.username)}<a class="player-name" href="/admin/players/${u.id}">${u.username}</a>${roleBadges(u)}</span></th>
                    <td class="col-num">${u.rank ? `#${u.rank}` : "—"}</td>
                    <td class="col-num col-flags">${u.captured}</td>
                    <td class="col-num"><strong>${fmt(u.score)}</strong></td>
                    <td class="col-hide-sm">${timeTag(u.created_at)}</td>
                    <td class="col-hide-sm">${when(u.lastSeen)}</td>
                    <td class="col-action col-hide-sm"><a class="button button-ghost button-small" href="/admin/players/${u.id}">Manage<span class="sr-only"> ${u.username}</span></a></td>
                  </tr>`,
                )
              : html`<tr>
                  <td colspan="7" class="table-empty">
                    ${q ? `No players match “${q}”.` : "No players yet."}
                  </td>
                </tr>`}
          </tbody>
        </table>
      </div>`,
  );
}

export function adminPlayer(
  context,
  {
    u,
    isSelf,
    notice,
    error,
    score,
    rank,
    solves,
    hints,
    submissions,
    sharing,
    sessions = [],
  },
) {
  const post = (
    path,
    label,
    { tone = "button-ghost", fields = "", iconName = "" } = {},
  ) =>
    html`<form method="post" action="/admin/players/${u.id}/${path}">
      ${csrfField(context.session)}${fields}<button
        class="button ${tone}"
        type="submit"
      >
        ${iconName ? icon(iconName) : ""}${label}
      </button>
    </form>`;
  return shell(
    context,
    "players",
    {
      title: u.username,
      subtitle: html`Joined ${timeTag(u.created_at)}`,
      actions: html`<a class="button button-ghost" href="/admin/players"
        >${icon("arrow-left")}All players</a
      >`,
    },
    html`${noticeBox(notice)}${error ? html`<p class="notice is-error" role="alert">${icon("alert")}<span>${error}</span></p>` : ""}
      <div class="player-head glass card-pad">
        ${avatar(u.username, "xl")}
        <div class="player-id"><strong>${u.username}</strong><span class="chip-row">${roleBadges(u)}${!u.is_admin && !u.banned_at ? html`<span class="chip chip-small">Player</span>` : ""}</span></div>
        <dl class="player-facts">
          <div><dt>Score</dt><dd>${fmt(score)}</dd></div>
          <div><dt>Rank</dt><dd>${rank ? `#${rank}` : "Hidden"}</dd></div>
          <div><dt>Flags</dt><dd>${solves.filter((row) => !String(row.challenge_id).startsWith("lab:")).length}</dd></div>
          <div${sharing.used ? html` class="fact-alert"` : ""}><dt>Used shared flags</dt><dd>${sharing.used}</dd></div>
          <div${sharing.leaked ? html` class="fact-alert"` : ""}><dt>Flags leaked</dt><dd>${sharing.leaked}</dd></div>
        </dl>
      </div>
      <section class="glass card-pad admin-section" aria-labelledby="session-title">
        <h2 class="card-label" id="session-title">Account activity</h2>
        <p class="muted small">Last active: ${when(u.last_seen_at)}. ${sessions.length} unexpired sign-in sessions. An unexpired session does not necessarily mean the player is online.</p>
        <a class="text-link small" href="/admin/activity?q=${encodeURIComponent(u.username)}&range=7d">View activity over the last 7 days</a>
        ${
          sessions.length
            ? html`<ul class="audit-list">
                ${sessions.map(
                  (s) =>
                    html`<li>
                      <span>Signed in ${timeTag(s.created_at)}</span
                      ><span class="muted"
                        >Expires ${timeTag(s.expires_at)}</span
                      >
                    </li>`,
                )}
              </ul>`
            : ""
        }
      </section>
      <div class="admin-columns">
        <section class="glass card-pad" aria-labelledby="actions-title">
          <h2 class="card-label" id="actions-title">${icon("shield")}Actions</h2>
          ${
            isSelf
              ? html`<p class="muted small">
                  This is your own account. Another admin has to change its
                  role, status or progress.
                </p>`
              : html`<div class="action-list">
                  <div class="action-row">
                    <div>
                      <strong>Sign out all sessions</strong>
                      <p class="muted small">
                        Ends this account's platform sessions. The player can
                        sign in again; progress is kept.
                      </p>
                    </div>
                    ${post("signout", "Sign out player", { iconName: "lock" })}
                  </div>
                  <div class="action-row">
                    <div>
                      <strong
                        >${u.banned_at
                          ? "Restore access"
                          : "Suspend player"}</strong
                      >
                      <p class="muted small">
                        ${u.banned_at
                          ? "Lets them sign in again and returns them to the scoreboard."
                          : "Signs them out, blocks sign-in and hides them from the scoreboard."}
                      </p>
                    </div>
                    ${u.banned_at
                      ? post("restore", "Restore", { iconName: "check" })
                      : post("suspend", "Suspend", {
                          tone: "button-danger-ghost",
                          iconName: "lock",
                        })}
                  </div>
                  <div class="action-row">
                    <div>
                      <strong
                        >${u.is_admin
                          ? "Remove admin access"
                          : "Make admin"}</strong
                      >
                      <p class="muted small">
                        ${u.is_admin
                          ? "They become a regular player again."
                          : "Gives full access to these tools and hides them from the scoreboard."}
                      </p>
                    </div>
                    ${post("role", u.is_admin ? "Remove admin" : "Make admin", {
                      fields: html`<input
                        type="hidden"
                        name="admin"
                        value="${u.is_admin ? "0" : "1"}"
                      />`,
                      iconName: "shield",
                    })}
                  </div>
                  <form
                    class="action-row"
                    method="post"
                    action="/admin/players/${u.id}/reset"
                  >
                    ${csrfField(context.session)}
                    <div>
                      <strong>Reset progress</strong>
                      <p class="muted small">
                        Removes all captured flags and used hints.
                      </p>
                      <label class="check small"
                        ><input
                          type="checkbox"
                          name="confirm"
                          value="yes"
                          required
                        /><span>Confirm reset</span></label
                      >
                    </div>
                    <button class="button button-danger-ghost" type="submit">
                      ${icon("rotate")}Reset
                    </button>
                  </form>
                  <form
                    class="action-row"
                    method="post"
                    action="/admin/players/${u.id}/delete"
                  >
                    ${csrfField(context.session)}
                    <div>
                      <strong>Delete account</strong>
                      <p class="muted small">
                        Permanently removes the account and all its data.
                      </p>
                      <label class="sr-only" for="confirm-delete"
                        >Type the username to confirm</label
                      >
                      <input
                        class="input input-small"
                        id="confirm-delete"
                        name="confirm"
                        placeholder="Type ${u.username} to confirm"
                        autocomplete="off"
                        required
                      />
                    </div>
                    <button class="button button-danger" type="submit">
                      Delete
                    </button>
                  </form>
                </div>`
          }
        </section>
        <section class="glass card-pad" aria-labelledby="solves-title">
          <h2 class="card-label" id="solves-title">${icon("flag")}Captured flags</h2>
          ${
            solves.length
              ? html`<ul class="audit-list">
                  ${solves.map(
                    (row) =>
                      html`<li>
                        <span class="first-blood"
                          >${flagMark()}${row.title}<span class="muted small"
                            >+${row.points_awarded}</span
                          ></span
                        >${timeTag(row.solved_at)}
                      </li>`,
                  )}
                </ul>`
              : html`<p class="muted small">No flags captured yet.</p>`
          }
          ${
            hints.length
              ? html`<h3 class="card-label hints-title">
                    ${icon("bulb")}Hints used
                  </h3>
                  <ul class="audit-list">
                    ${hints.map(
                      (row) =>
                        html`<li>
                          <span
                            >${row.title}, hint ${row.hint_index + 1}<span
                              class="muted small"
                            >
                              −${row.cost}</span
                            ></span
                          >${timeTag(row.unlocked_at)}
                        </li>`,
                    )}
                  </ul>`
              : ""
          }
        </section>
      </div>
      <section class="glass table-card admin-section" aria-labelledby="subs-title">
        <div class="table-head"><h2 class="h5" id="subs-title">Recent submissions</h2><a class="text-link small" href="/admin/submissions?player=${encodeURIComponent(u.username)}">See all${icon("arrow-right")}</a></div>
        ${submissionTable(submissions, false)}
      </section>`,
  );
}

/* ------------------------------------------------------------ Submissions */

function submissionTable(rows, withPlayer = true) {
  return html`<table class="table">
    <thead>
      <tr>
        <th scope="col">Time</th>
        ${withPlayer ? html`<th scope="col">Player</th>` : ""}
        <th scope="col">Challenge</th>
        <th scope="col">Result</th>
      </tr>
    </thead>
    <tbody>
      ${rows.length
        ? rows.map(
            (row) =>
              html`<tr>
                <td>${timeTag(row.submitted_at)}</td>
                ${withPlayer
                  ? html`<td>
                      <a href="/admin/players/${row.user_id}"
                        >${row.username}</a
                      >
                    </td>`
                  : ""}
                <td>${row.title}</td>
                <td>
                  ${row.correct
                    ? html`<span class="chip chip-small chip-success"
                        >${icon("check")}Correct</span
                      >`
                    : row.shared_from
                      ? html`<span class="chip chip-small chip-danger"
                          >${icon("alert")}Shared
                          flag${row.owner ? html` from ${row.owner}` : ""}</span
                        >`
                      : html`<span class="chip chip-small">Incorrect</span>`}
                </td>
              </tr>`,
          )
        : html`<tr>
            <td colspan="${withPlayer ? 4 : 3}" class="table-empty">
              No submissions match.
            </td>
          </tr>`}
    </tbody>
  </table>`;
}

export function adminSubmissions(context, { filters, rows, options }) {
  return shell(
    context,
    "submissions",
    {
      title: "Submissions",
      subtitle:
        "The latest 200 flag attempts. Submitted text is never stored, only whether it was correct and whether it was another player’s flag.",
    },
    html`<form
        class="filter-bar glass card-pad"
        method="get"
        action="/admin/submissions"
      >
        <div class="field">
          <label for="f-player">Player</label
          ><input
            class="input"
            id="f-player"
            name="player"
            value="${filters.player}"
            placeholder="Any player"
            maxlength="24"
            autocomplete="off"
          />
        </div>
        <div class="field">
          <label for="f-challenge">Challenge</label>
          <select class="input" id="f-challenge" name="challenge">
            <option value="">Any challenge</option>
            ${options.map(
              (o) =>
                html`<option
                  value="${o.id}"
                  ${filters.challenge === o.id ? html` selected` : ""}
                >
                  ${o.title}
                </option>`,
            )}
          </select>
        </div>
        <div class="field">
          <label for="f-result">Result</label>
          <select class="input" id="f-result" name="result">
            <option value="">Any result</option>
            <option
              value="correct"
              ${filters.result === "correct" ? html` selected` : ""}
            >
              Correct
            </option>
            <option
              value="incorrect"
              ${filters.result === "incorrect" ? html` selected` : ""}
            >
              Incorrect
            </option>
            <option
              value="shared"
              ${filters.result === "shared" ? html` selected` : ""}
            >
              Shared flag
            </option>
          </select>
        </div>
        <div class="filter-actions">
          <button class="button" type="submit">Filter</button
          ><a class="button button-ghost" href="/admin/submissions">Clear</a>
        </div>
      </form>
      <div class="glass table-card admin-section">
        ${submissionTable(rows)}
      </div>`,
  );
}

/* --------------------------------------------------------------- Settings */

export function adminSettings(
  context,
  { values, notice = "", errors = [], raw = null, alerts = { enabled: false } },
) {
  const timeValue = (key) =>
    raw && typeof raw[key] === "string" ? raw[key] : toUtcInput(values[key]);
  return shell(
    context,
    "settings",
    {
      title: "Competition settings",
      subtitle:
        "Control sign-ups, the competition window, the scoreboard freeze and announcements.",
    },
    html`${noticeBox(notice)}
      ${errors.length
        ? html`<div class="notice is-error" role="alert">
            ${icon("alert")}
            <ul class="error-list">
              ${errors.map((e) => html`<li>${e}</li>`)}
            </ul>
          </div>`
        : ""}
      <form method="post" action="/admin/settings" class="settings-form">
        ${csrfField(context.session)}
        <section class="glass card-pad settings-section">
          <div class="settings-text">
            <h2 class="h4">Pause submissions</h2>
            <p class="muted small">
              Temporarily stop player flag submissions and hint purchases in
              both tracks. Browsing, practice access and the scheduled end time
              stay unchanged. Admins can still test.
            </p>
          </div>
          <label class="check"
            ><input
              type="checkbox"
              name="submissionsPaused"
              value="1"
              ${values.submissionsPaused ? html` checked` : ""}
            /><span>Pause flag submissions and hint purchases</span></label
          >
        </section>
        <section class="glass card-pad settings-section">
          <div class="settings-text">
            <h2 class="h4">Registration</h2>
            <p class="muted small">
              Close sign-ups once your participant list is final. Existing
              players can still sign in.
            </p>
          </div>
          <label class="check"
            ><input
              type="checkbox"
              name="registrationOpen"
              value="1"
              ${values.registrationOpen ? html` checked` : ""}
            /><span>Allow new players to create accounts</span></label
          >
        </section>
        <section class="glass card-pad settings-section">
          <div class="settings-text">
            <h2 class="h4">Competition window</h2>
            <p class="muted small">
              Before the start, challenges and the practice site are closed.
              After the end, flags and hints are closed. Leave a field empty for
              no limit. Admins are never blocked.
            </p>
          </div>
          <div class="form-grid">
            <div class="field">
              <label for="startsAt">Start (UTC)</label
              ><input
                class="input"
                type="datetime-local"
                id="startsAt"
                name="startsAt"
                value="${timeValue("startsAt")}"
              />
            </div>
            <div class="field">
              <label for="endsAt">End (UTC)</label
              ><input
                class="input"
                type="datetime-local"
                id="endsAt"
                name="endsAt"
                value="${timeValue("endsAt")}"
              />
            </div>
          </div>
        </section>
        <section class="glass card-pad settings-section">
          <div class="settings-text">
            <h2 class="h4">Scoreboard freeze</h2>
            <p class="muted small">
              From this time, players see the standings as they were at the
              freeze. Clear it after the event to reveal the final results.
            </p>
          </div>
          <div class="field">
            <label for="freezeAt">Freeze at (UTC)</label
            ><input
              class="input"
              type="datetime-local"
              id="freezeAt"
              name="freezeAt"
              value="${timeValue("freezeAt")}"
            />
          </div>
        </section>
        <section class="glass card-pad settings-section">
          <div class="settings-text">
            <h2 class="h4">Announcement</h2>
            <p class="muted small">
              Shown at the top of every page for signed-in players. Leave empty
              to hide it.
            </p>
          </div>
          <div class="field">
            <label for="announcement">Message</label
            ><textarea
              class="input"
              id="announcement"
              name="announcement"
              rows="3"
              maxlength="280"
              placeholder="Example: Challenge 07 was updated at 14:00 UTC."
            >
${values.announcement}</textarea
            >
            <p class="help">Up to 280 characters.</p>
          </div>
        </section>
        <div class="settings-actions">
          <button class="button button-accent button-lg" type="submit">
            Save settings
          </button>
        </div>
      </form>
      <section class="glass card-pad settings-section alerts-section">
        <div class="settings-text">
          <h2 class="h4">Chat alerts</h2>
          <p class="muted small">
            Get flag-sharing alerts in Discord or Slack, even when nobody has
            PathHunt open. The webhook address is a secret, so it’s set on the
            server, not here.
          </p>
        </div>
        <div>
          ${alerts.failed
            ? html`<p class="notice is-error" role="alert">
                ${icon("alert")}<span
                  >The test alert could not be delivered. Check the webhook
                  address and the server log.</span
                >
              </p>`
            : ""}
          ${alerts.enabled
            ? html`<p class="alert-state">
                  <span class="live-dot" aria-hidden="true"></span>On, sending
                  to <strong>${alerts.host}</strong>
                </p>
                <form method="post" action="/admin/alerts/test">
                  ${csrfField(context.session)}<button
                    class="button button-ghost"
                    type="submit"
                  >
                    ${icon("bolt")}Send test alert
                  </button>
                </form>`
            : html`<p class="alert-state is-off">
                  <span class="phase-dot" aria-hidden="true"></span>Off
                </p>
                <p class="muted small">
                  Create a webhook in your Discord channel (Edit channel,
                  Integrations, Webhooks) or a Slack incoming webhook, then add
                  <code>ALERT_WEBHOOK_URL=&lt;its address&gt;</code> to the
                  server’s environment and restart PathHunt.
                </p>`}
        </div>
      </section>`,
  );
}
