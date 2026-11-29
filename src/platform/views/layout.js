import { html } from "../../lib/html.js";
import { icon, logoMark } from "./icons.js";
import { formatUtc } from "../settings.js";

export const csrfField = (session) =>
  html`<input type="hidden" name="_csrf" value="${session.csrf_token}" />`;

// Captured-flag marker. `animate` plays the one-time planting moment.
export const flagMark = (animate = false) =>
  html`<span class="flag-mark${animate ? " planted" : ""}" aria-hidden="true"
    >${icon("flag-filled")}</span
  >`;

// Two-state theme toggle (dark by default). Shared with the practice site.
export const themeToggle = () =>
  html`<button
    class="icon-button theme-toggle"
    type="button"
    data-theme-toggle
    data-mode="dark"
    hidden
  >
    ${icon("sun", { className: "when-dark" })}${icon("moon", {
      className: "when-light",
    })}<span class="sr-only" data-theme-label>Switch to light theme</span>
  </button>`;

// Initial-letter avatar. Each username hashes to one of eight hues
// (.avatar-hue-0 to -7 in style.css), so players stay recognisable at a glance
// and keep the same colour on every page. Classes, not inline styles: the CSP
// allows stylesheets from 'self' only.
const AVATAR_HUES = 8;
export function avatarHue(name) {
  let hash = 0;
  for (const ch of String(name))
    hash = (Math.imul(hash, 31) + ch.codePointAt(0)) >>> 0;
  return hash % AVATAR_HUES;
}
export const avatar = (name, size = "") =>
  html`<span
    class="avatar${size ? ` avatar-${size}` : ""} avatar-hue-${avatarHue(name)}"
    aria-hidden="true"
    >${String(name).charAt(0).toUpperCase()}</span
  >`;

// A UTC time that app.js rewrites into the viewer's own timezone.
export const timeTag = (ms) =>
  html`<time datetime="${new Date(ms).toISOString()}" data-local-time
    >${formatUtc(ms)}</time
  >`;

// Fixed decorative backdrop: a faint grid that fades out.
export const backdrop = () =>
  html`<div class="backdrop" aria-hidden="true">
    <div class="grid-lines"></div>
  </div>`;

export function layout(
  title,
  content,
  {
    user,
    active = "",
    lab = false,
    tone = "app",
    announcement = "",
    unreadAlerts = 0,
    settings,
  } = {},
) {
  const nav = (href, label, key, extra = "") =>
    html`<a
      class="nav-link${extra}"
      href="${href}"
      ${active === key ? html` aria-current="page"` : ""}
      >${label}</a
    >`;
  return html`<!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="color-scheme" content="dark light" />
        <meta name="theme-color" content="#0b1017" />
        <title>${title} | PathHunt</title>
        <link rel="stylesheet" href="/css/style.css" />
        <script src="/js/theme.js"></script>
        <script src="/js/app.js" defer></script>
      </head>
      <body class="tone-${tone}">
        ${backdrop()}
        <a class="skip-link" href="#main">Skip to content</a>
        <header class="site-header">
          <div class="container">
            <div class="nav-shell">
              <a class="brand" href="${user ? "/dashboard" : "/"}"
                >${logoMark()}<span>PathHunt</span></a
              >
              <nav class="main-nav" aria-label="Main">
                ${user
                  ? html`${nav("/dashboard", "Dashboard", "dashboard")}${nav(
                      "/scoreboard",
                      "Scoreboard",
                      "scoreboard",
                    )}${lab ? nav("/lab", "Lab", "lab") : ""}${nav(
                      "/account",
                      "Account",
                      "account",
                      " hide-sm-nav",
                    )}${user.is_admin ? adminLink(active, unreadAlerts) : ""}`
                  : html`${nav("/", "Overview", "home")}${nav(
                        "/scoreboard",
                        "Scoreboard",
                        "scoreboard",
                      )}<a
                        class="nav-link only-sm"
                        href="/login"
                        ${active === "login" ? html` aria-current="page"` : ""}
                        >Sign in</a
                      >`}
              </nav>
              <div class="nav-actions">
                ${themeToggle()}
                ${user
                  ? html`<a
                      class="nav-user"
                      href="/account"
                      aria-label="Account: ${user.username}"
                      >${avatar(user.username, "sm")}</a
                    >`
                  : html`<a
                        class="nav-link nav-signin"
                        href="/login"
                        ${active === "login" ? html` aria-current="page"` : ""}
                        >Sign in</a
                      ><a
                        class="button button-small"
                        href="/register"
                        ${active === "register"
                          ? html` aria-current="page"`
                          : ""}
                        >Get started</a
                      >`}
              </div>
            </div>
          </div>
        </header>
        ${user?.is_admin
          ? html`<div class="container">
              <p class="player-view-notice">
                ${icon("eye")}<span
                  >Player view · Your admin permissions remain active.</span
                ><a href="/admin">Back to admin${icon("arrow-right")}</a>
              </p>
            </div>`
          : ""}
        ${announcement
          ? html`<div class="container">
              <p class="announcement" role="status">
                ${icon("sparkles")}<span>${announcement}</span>
              </p>
            </div>`
          : ""}
        ${user && settings?.submissionsPaused
          ? html`<div class="container">
              <p class="notice notice-phase" role="status">
                ${icon("lock")}<span
                  ><strong>Submissions paused.</strong> Flag submissions and
                  hint purchases are temporarily
                  closed.${user.is_admin
                    ? " Admin testing remains available."
                    : " Your progress is saved."}</span
                >
              </p>
            </div>`
          : ""}
        <main id="main" tabindex="-1">${content}</main>
        ${user?.is_admin
          ? html`<div
              class="toast-region"
              data-toast-region
              aria-live="polite"
            ></div>`
          : ""}
        <footer class="site-footer">
          <div class="container footer-inner">
            <div class="footer-brand">
              <a class="brand" href="/">${logoMark()}<span>PathHunt</span></a>
            </div>
            <nav class="footer-links" aria-label="Footer">
              ${user
                ? html`<a href="/dashboard">Dashboard</a
                    ><a href="/scoreboard">Scoreboard</a
                    ><a href="/account">Account</a>`
                : html`<a href="/scoreboard">Scoreboard</a
                    ><a href="/login">Sign in</a
                    ><a href="/register">Create an account</a>`}
            </nav>
          </div>
        </footer>
      </body>
    </html>`;
}

// Admin nav link with a badge for unreviewed flag-sharing incidents. app.js
// polls for new ones and keeps the badge current.
function adminLink(active, unread) {
  return html`<a
    class="nav-link nav-admin"
    href="/admin"
    ${active === "admin" ? html` aria-current="page"` : ""}
    data-admin-alerts
    data-count="${unread}"
    >Admin<span class="nav-badge" data-alert-badge${unread ? "" : html` hidden`}
      >${unread}</span
    ><span class="sr-only" data-alert-label
      >${unread
        ? `, ${unread} new flag-sharing ${unread === 1 ? "alert" : "alerts"}`
        : ""}</span
    ></a
  >`;
}

// A focused, centered glass card for confirmations, notices and errors.
export function centeredCard(body, { tone = "" } = {}) {
  return html`<section class="container page center-page">
    <div class="glass center-card${tone ? ` tone-${tone}` : ""}">${body}</div>
  </section>`;
}

export function messagePage(
  title,
  message,
  context,
  statusLink = "/dashboard",
) {
  return layout(
    title,
    centeredCard(
      html`<span class="card-icon">${icon("compass")}</span>
        <h1 class="h2">${title}</h1>
        <p class="muted">${message}</p>
        <div class="actions">
          <a class="button" href="${statusLink}"
            >${context?.user
              ? "Go to your dashboard"
              : "Go to the home page"}</a
          >
        </div>`,
    ),
    context,
  );
}
