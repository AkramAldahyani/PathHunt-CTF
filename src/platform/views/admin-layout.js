import { html } from "../../lib/html.js";
import { avatar, backdrop, csrfField, themeToggle } from "./layout.js";
import { icon, logoMark } from "./icons.js";

const sections = [
  ["/admin", "Overview", "overview", "shield"],
  ["/admin/scoreboard", "Scoreboard", "scoreboard", "trophy"],
  ["/admin/analytics", "Analytics", "analytics", "activity"],
  ["/admin/activity", "Activity", "activity", "eye"],
  ["/admin/players", "Players", "players", "user"],
  ["/admin/submissions", "Submissions", "submissions", "flag"],
  ["/admin/audit", "Audit log", "audit", "rotate"],
  ["/admin/settings", "Settings", "settings", "sliders"],
];

export function adminLayout(title, content, context, active) {
  const { user, session, unreadAlerts = 0, settings } = context;
  return html`<!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="color-scheme" content="dark light" />
        <meta name="theme-color" content="#0b1017" />
        <title>${title} | PathHunt Admin</title>
        <link rel="stylesheet" href="/css/style.css" />
        <script src="/js/theme.js"></script>
        <script src="/js/app.js" defer></script>
      </head>
      <body class="tone-admin">
        ${backdrop()}
        <a class="skip-link" href="#main">Skip to content</a>
        <div class="admin-workspace">
          <aside class="admin-sidebar" aria-label="Admin workspace">
            <div class="admin-sidebar-heading">
              <a class="brand" href="/admin"
                >${logoMark()}<span
                  >PathHunt<small>Administration</small></span
                ></a
              >
              <button
                class="button button-ghost admin-nav-toggle"
                type="button"
                data-admin-nav-toggle
                aria-expanded="true"
                aria-controls="admin-navigation-panel"
                hidden
              >
                ${icon("menu")}<span>Menu</span>
              </button>
            </div>
            <div
              class="admin-navigation-panel"
              id="admin-navigation-panel"
              data-admin-navigation-panel
            >
              <p class="admin-nav-label">Competition</p>
              <nav class="admin-nav" aria-label="Admin sections">
                ${sections.map(
                  ([href, label, key, glyph]) =>
                    html`<a
                      class="admin-nav-link"
                      href="${href}"
                      ${active === key
                        ? html` aria-current="page"`
                        : ""}${key === "overview"
                        ? html` data-admin-alerts data-count="${unreadAlerts}"`
                        : ""}
                      >${icon(glyph)}<span>${label}</span>${key === "overview"
                        ? html`<span
                              class="nav-badge"
                              data-alert-badge${unreadAlerts
                                ? ""
                                : html` hidden`}
                              >${unreadAlerts}</span
                            ><span class="sr-only" data-alert-label
                              >${unreadAlerts
                                ? `, ${unreadAlerts} new flag-sharing alerts`
                                : ""}</span
                            >`
                        : ""}</a
                    >`,
                )}
              </nav>
              <div class="admin-sidebar-account">
                <div class="admin-identity">
                  ${avatar(user.username, "sm")}
                  <div>
                    <strong>${user.username}</strong><span>Administrator</span>
                  </div>
                </div>
                <a class="admin-nav-link" href="/account"
                  >${icon("key")}<span>Account settings</span>${icon(
                    "external",
                  )}</a
                >
                <form method="post" action="/logout">
                  ${csrfField(session)}<button
                    class="admin-nav-link admin-signout"
                    type="submit"
                  >
                    ${icon("logout")}<span>Sign out</span>
                  </button>
                </form>
              </div>
            </div>
          </aside>
          <div class="admin-workspace-main">
            <header class="admin-toolbar">
              <span class="admin-workspace-label"
                >${icon("shield")}Organizer workspace</span
              >
              <div class="admin-toolbar-actions">
                <a
                  class="button button-ghost button-small"
                  href="/dashboard"
                  data-player-view
                  >${icon("external")}Player view</a
                >${themeToggle()}
              </div>
            </header>
            <main id="main" tabindex="-1">
              ${settings?.submissionsPaused
                ? html`<div class="container admin-workspace-notice">
                    <p class="notice notice-phase" role="status">
                      ${icon("lock")}<span
                        ><strong>Submissions paused.</strong> Player flags and
                        hint purchases are closed. Admin testing remains
                        available.
                        <a href="/admin/settings">Manage settings</a></span
                      >
                    </p>
                  </div>`
                : ""}
              ${content}
            </main>
            <footer class="admin-workspace-footer">
              <span>PathHunt · Administration</span
              ><a href="/dashboard">Open player view</a>
            </footer>
          </div>
        </div>
        <div class="toast-region" data-toast-region aria-live="polite"></div>
      </body>
    </html>`;
}
