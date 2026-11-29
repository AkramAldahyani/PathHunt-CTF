import { html } from "../../lib/html.js";
import { themeToggle, backdrop } from "../../platform/views/layout.js";
import { icon, logoMark } from "../../platform/views/icons.js";

// Layout for the practice site. Keep this free of HTML comments:
// challenge pages put their own clues in comments and players read the source.
export function targetPage(
  config,
  title,
  content,
  { head = "", script = "" } = {},
) {
  return html`<!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="color-scheme" content="dark light" />
        <title>${title} | PathHunt practice site</title>
        <link rel="stylesheet" href="/css/style.css" />
        <script src="/js/theme.js"></script>
        ${head}${script ? html`<script src="${script}" defer></script>` : ""}
      </head>
      <body class="tone-target">
        ${backdrop()}
        <a class="skip-link" href="#main">Skip to content</a>
        <header class="site-header">
          <div class="container">
            <div class="nav-shell">
              <a class="brand" href="${config.platformUrl}/dashboard"
                >${logoMark()}<span>PathHunt</span></a
              >
              <span class="target-badge">${icon("target")}Practice target</span>
              <div class="nav-actions">
                <a
                  class="nav-link"
                  href="${config.platformUrl}/dashboard"
                  aria-label="Back to dashboard"
                  >${icon("arrow-left")}<span class="hide-sm"
                    >Back to dashboard</span
                  ></a
                >
                ${themeToggle()}
              </div>
            </div>
          </div>
        </header>
        <main id="main" tabindex="-1">
          <section class="container page target-page">
            <header class="target-head">
              <p class="muted small">Browser investigation</p>
              <h1>${title}</h1>
            </header>
            <div class="glass card-pad target-content">${content}</div>
          </section>
        </main>
        <footer class="site-footer">
          <div class="container footer-inner">
            <div class="footer-brand">
              <p>Practice target. Deliberately insecure, for learning only.</p>
            </div>
          </div>
        </footer>
      </body>
    </html>`;
}
