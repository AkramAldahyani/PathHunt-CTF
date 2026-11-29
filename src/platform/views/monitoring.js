import { html } from "../../lib/html.js";
import { timeTag } from "./layout.js";
import { shell } from "./admin.js";

const fmt = (n) => Number(n).toLocaleString("en-US");
const ranges = [
  ["24h", "Last 24 hours"],
  ["7d", "Last 7 days"],
  ["30d", "Last 30 days"],
];
const kinds = [
  ["registration", "Account created"],
  ["correct", "Correct flag"],
  ["incorrect", "Incorrect flag"],
  ["shared", "Shared flag"],
  ["hint", "Hint purchased"],
];
const rangeSelect = (range) =>
  html`<div class="field">
    <label for="report-range">Time range</label
    ><select class="input" id="report-range" name="range">
      ${ranges.map(
        ([value, label]) =>
          html`<option
            value="${value}"
            ${range === value ? html` selected` : ""}
          >
            ${label}
          </option>`,
      )}
    </select>
  </div>`;
const query = (f, page) =>
  new URLSearchParams({
    range: f.range,
    q: f.q || "",
    kind: f.kind || "",
    ...(page ? { page: String(page) } : {}),
  }).toString();
const tools = (path, filters) =>
  html`<div class="actions">
    <a
      class="button button-ghost"
      href="${path}?${query(filters, filters.page)}"
      >Refresh</a
    ><a class="button button-ghost" href="${path}.csv?${query(filters)}"
      >Export CSV</a
    >
  </div>`;
const pagination = (path, filters, total) =>
  html`<nav class="report-pagination" aria-label="Report pages">
    <span class="muted small"
      >${fmt(total)} records · Page ${filters.page} of
      ${Math.max(1, Math.ceil(total / 50))}</span
    >
    <div class="actions">
      ${filters.page > 1
        ? html`<a
            class="button button-ghost button-small"
            href="${path}?${query(filters, filters.page - 1)}"
            >Previous</a
          >`
        : ""}${filters.page * 50 < total
        ? html`<a
            class="button button-ghost button-small"
            href="${path}?${query(filters, filters.page + 1)}"
            >Next</a
          >`
        : ""}
    </div>
  </nav>`;

export function analyticsPage(
  context,
  { filters, stats, challenges, buckets },
) {
  const accuracy = stats.attempts
    ? `${Math.round((stats.correct * 100) / stats.attempts)}%`
    : "—";
  const tiles = [
    [
      "Active in last 5m",
      fmt(stats.active),
      "Recent page activity and a valid session",
    ],
    ["Unexpired sessions", fmt(stats.sessions), "Player sign-ins; may be idle"],
    ["New players", fmt(stats.registrations), "Accounts created in this range"],
    [
      "Submissions",
      fmt(stats.attempts),
      `${fmt(stats.participants)} players submitted`,
    ],
    [
      "Correct submissions",
      accuracy,
      `${fmt(stats.correct)} accepted attempts`,
    ],
    ["Flags captured", fmt(stats.captures), "Unique captures in this range"],
    ["Hints purchased", fmt(stats.hints), "Across core and lab challenges"],
    ["Shared flags", fmt(stats.shared), "Copied-flag attempts to review"],
  ];
  const peak = Math.max(1, ...buckets.map((b) => b.attempts));
  return shell(
    context,
    "analytics",
    {
      title: "Competition analytics",
      subtitle:
        "Player activity across both tracks. Admin testing is excluded; suspended players' historical activity is included.",
      actions: tools("/admin/analytics", filters),
    },
    html` <form
        class="report-filters glass card-pad"
        method="get"
        action="/admin/analytics"
      >
        ${rangeSelect(filters.range)}<button class="button" type="submit">
          Apply range
        </button>
      </form>
      <p class="muted small report-period">
        ${timeTag(filters.since)} to ${timeTag(filters.until)}. Session counts
        are current.
      </p>
      <div class="admin-stats">
        ${tiles.map(
          ([label, value, note]) =>
            html`<div class="glass stat-tile">
              <span class="stat-label">${label}</span><strong>${value}</strong
              ><span class="stat-note">${note}</span>
            </div>`,
        )}
      </div>
      <section
        class="glass card-pad admin-section"
        aria-labelledby="trend-title"
      >
        <h2 class="h4" id="trend-title">Submission activity</h2>
        <p class="muted small">
          ${filters.range === "24h" ? "Hourly" : "Daily"} attempts. The table
          below the chart provides exact counts.
        </p>
        <div
          class="activity-chart"
          role="img"
          aria-label="${buckets.length} time intervals of submission counts; exact values are in the expandable table below."
        >
          ${buckets.map(
            (b) =>
              html`<div
                class="activity-chart-slot"
                title="${new Date(
                  b.at,
                ).toISOString()}: ${b.attempts} attempts, ${b.correct} correct"
              >
                <span
                  class="activity-bar h${b.attempts
                    ? Math.max(10, Math.round((b.attempts * 10) / peak) * 10)
                    : 0}"
                ></span>
              </div>`,
          )}
        </div>
        <div class="chart-caption muted small">
          <span>${timeTag(buckets[0].at)}</span
          ><span>${timeTag(filters.until)}</span>
        </div>
        <details class="report-details">
          <summary>View exact counts</summary>
          <div class="table-card">
            <table class="table">
              <thead>
                <tr>
                  <th scope="col">Interval starts</th>
                  <th scope="col">Attempts</th>
                  <th scope="col">Correct</th>
                </tr>
              </thead>
              <tbody>
                ${buckets.map(
                  (b) =>
                    html`<tr>
                      <th scope="row">${timeTag(b.at)}</th>
                      <td>${b.attempts}</td>
                      <td>${b.correct}</td>
                    </tr>`,
                )}
              </tbody>
            </table>
          </div>
        </details>
      </section>
      <section
        class="glass table-card admin-section"
        aria-labelledby="performance-title"
      >
        <div class="table-head">
          <h2 class="h5" id="performance-title">Challenge performance</h2>
          <p class="muted small">
            Use low accuracy and high hint use to spot difficult challenges.
          </p>
        </div>
        <table class="table">
          <thead>
            <tr>
              <th scope="col">Challenge</th>
              <th scope="col">Players</th>
              <th scope="col">Attempts</th>
              <th scope="col">Correct</th>
              <th scope="col">Captures</th>
              <th scope="col">Hints</th>
              <th scope="col">Shared</th>
            </tr>
          </thead>
          <tbody>
            ${challenges.map(
              (c) =>
                html`<tr>
                  <th scope="row">${c.title}</th>
                  <td>${c.participants}</td>
                  <td>${c.attempts}</td>
                  <td>
                    ${c.attempts
                      ? `${Math.round((c.correct * 100) / c.attempts)}%`
                      : "—"}
                  </td>
                  <td>${c.captures}</td>
                  <td>${c.hints}</td>
                  <td>${c.shared}</td>
                </tr>`,
            )}
          </tbody>
        </table>
      </section>`,
  );
}

export function activityPage(context, { filters, rows, total, titleOf }) {
  return shell(
    context,
    "activity",
    {
      title: "Player activity",
      subtitle:
        "Registrations, flag attempts and hint purchases, including admin testing. Refresh to see new activity.",
      actions: tools("/admin/activity", filters),
    },
    html` <form
        class="report-filters glass card-pad"
        method="get"
        action="/admin/activity"
      >
        ${rangeSelect(filters.range)}
        <div class="field">
          <label for="activity-player">Player username</label
          ><input
            class="input"
            id="activity-player"
            name="q"
            maxlength="80"
            value="${filters.q}"
            placeholder="All players"
          />
        </div>
        <div class="field">
          <label for="activity-kind">Event</label
          ><select class="input" id="activity-kind" name="kind">
            <option value="">All events</option>
            ${kinds.map(
              ([value, label]) =>
                html`<option
                  value="${value}"
                  ${filters.kind === value ? html` selected` : ""}
                >
                  ${label}
                </option>`,
            )}
          </select>
        </div>
        <button class="button" type="submit">Filter</button>
      </form>
      <p class="muted small report-period">
        ${timeTag(filters.since)} to ${timeTag(filters.until)}. CSV includes up
        to 10,000 newest matching records.
      </p>
      <div class="glass table-card">
        <table class="table report-events">
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Player</th>
              <th scope="col">Event</th>
              <th scope="col">Details</th>
            </tr>
          </thead>
          <tbody>
            ${rows.length
              ? rows.map(
                  (r) =>
                    html`<tr>
                      <td>${timeTag(r.at)}</td>
                      <th scope="row">
                        <a href="/admin/players/${r.user_id}">${r.username}</a>
                      </th>
                      <td>
                        <span
                          class="chip chip-small${r.kind === "shared"
                            ? " chip-danger"
                            : r.kind === "correct"
                              ? " chip-success"
                              : ""}"
                          >${kinds.find((k) => k[0] === r.kind)[1]}</span
                        >
                      </td>
                      <td>
                        ${r.challenge_id
                          ? titleOf(r.challenge_id)
                          : "Account registered"}${r.kind === "hint"
                          ? ` · Hint ${r.hint_index + 1}`
                          : ""}${r.kind === "shared"
                          ? ` · Flag belongs to ${r.owner || "another player"}`
                          : ""}
                      </td>
                    </tr>`,
                )
              : html`<tr>
                  <td colspan="4" class="table-empty">
                    No activity matches these filters.
                  </td>
                </tr>`}
          </tbody>
        </table>
      </div>
      ${pagination("/admin/activity", filters, total)}`,
  );
}

export function auditPage(context, { filters, rows, total }) {
  return shell(
    context,
    "audit",
    {
      title: "Admin audit log",
      subtitle:
        "Review who changed accounts, access, and competition settings.",
      actions: tools("/admin/audit", filters),
    },
    html` <form
        class="report-filters glass card-pad"
        method="get"
        action="/admin/audit"
      >
        ${rangeSelect(filters.range)}
        <div class="field">
          <label for="audit-search">Search admin, action or details</label
          ><input
            class="input"
            id="audit-search"
            name="q"
            maxlength="80"
            value="${filters.q}"
          />
        </div>
        <button class="button" type="submit">Search</button>
      </form>
      <p class="muted small report-period">
        ${timeTag(filters.since)} to ${timeTag(filters.until)}. CSV includes up
        to 10,000 newest matching records.
      </p>
      <div class="glass table-card">
        <table class="table report-events">
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Admin</th>
              <th scope="col">Action</th>
              <th scope="col">Details</th>
            </tr>
          </thead>
          <tbody>
            ${rows.length
              ? rows.map(
                  (r) =>
                    html`<tr>
                      <td>${timeTag(r.at)}</td>
                      <th scope="row">
                        ${r.username || "Command line / deleted admin"}
                      </th>
                      <td>${r.action}</td>
                      <td>${r.detail}</td>
                    </tr>`,
                )
              : html`<tr>
                  <td colspan="4" class="table-empty">
                    No admin actions match these filters.
                  </td>
                </tr>`}
          </tbody>
        </table>
      </div>
      ${pagination("/admin/audit", filters, total)}`,
  );
}
