import express from "express";
import { html } from "../lib/html.js";
import { flagFor, readPlayer, signPlayer } from "../lib/flags.js";
import {
  readCookie,
  securityHeaders,
  strictTransport,
} from "../lib/security.js";
import {
  getSettings,
  competitionPhase,
  formatUtc,
} from "../platform/settings.js";
import { challenges } from "../platform/challenges.js";
import { mountAssets } from "../lib/assets.js";
import { targetPage } from "./pages/layout.js";

// `db` is optional: with it, the practice site stays closed until the
// competition start time set in the admin panel.
export function createChallengeApp({
  config,
  secret,
  db = null,
  now = Date.now,
}) {
  const app = express();
  app.disable("x-powered-by");
  app.disable("etag");
  app.set("trust proxy", config.trustProxy ?? false);
  app.use(securityHeaders);
  app.use(strictTransport(config.challengeUrl));
  app.use((req, res, next) => {
    if (req.hostname !== new URL(config.challengeUrl).hostname)
      return res
        .status(421)
        .type("text")
        .send(
          "Use the configured challenge hostname. Platform cookies must never be sent to this site.",
        );
    next();
  });
  mountAssets(app);
  if (db)
    app.use((req, res, next) => {
      const settings = getSettings(db);
      if (competitionPhase(settings, now()) !== "upcoming") return next();
      res
        .status(503)
        .set("Retry-After", "300")
        .type("html")
        .send(
          String(
            targetPage(
              config,
              "Not open yet",
              html`<p>
                  The practice site opens when the competition starts, at
                  ${formatUtc(settings.startsAt)}.
                </p>
                <a class="button" href="${config.platformUrl}/dashboard"
                  >Go to your dashboard</a
                >`,
            ),
          ),
        );
    });
  // Who is visiting? Links from the platform carry a short-lived signed
  // "entry" token, swapped here for a practice-site cookie. This site never
  // sees the platform session, so this is its only notion of a player.
  const PRACTICE_DAYS = 30;
  const secureCookie = new URL(config.challengeUrl).protocol === "https:";
  app.use((req, res, next) => {
    if (typeof req.query.ph === "string") {
      const player = readPlayer(secret, req.query.ph, "entry", now());
      if (player)
        res.cookie(
          "ph_player",
          signPlayer(secret, player, "practice", now() + PRACTICE_DAYS * 864e5),
          {
            httpOnly: true,
            sameSite: "lax",
            secure: secureCookie,
            path: "/",
            maxAge: PRACTICE_DAYS * 864e5,
          },
        );
      const clean = new URL(req.originalUrl, "http://practice.invalid");
      clean.searchParams.delete("ph");
      return res.redirect(303, clean.pathname + clean.search);
    }
    res.locals.player = readPlayer(
      secret,
      readCookie(req, "ph_player"),
      "practice",
      now(),
    );
    // Everything except the welcome page needs a player: flags are personal.
    if (res.locals.player || req.path === "/") return next();
    const message =
      "Open this challenge from your PathHunt dashboard first. Your flags are personal, so the practice site needs to know who you are.";
    if (
      req.accepts(["html", "text"]) === "html" &&
      !/\.(css|js|json|txt)$/.test(req.path)
    )
      return res
        .status(401)
        .type("html")
        .send(
          String(
            targetPage(
              config,
              "Open it from your dashboard",
              html`<p>${message}</p>
                <a class="button" href="${config.platformUrl}/dashboard"
                  >Go to your dashboard</a
                >`,
            ),
          ),
        );
    res
      .status(401)
      .type("text")
      .send(
        `${message}
Using a command-line tool? Send your ph_player cookie from this site (browser developer tools > Application > Cookies).
`,
      );
  });
  const flag = (res, id) =>
    flagFor(secret, challenges[id - 1].slug, res.locals.player);
  const nextPath = (id) => challenges[id]?.path || "";
  const send = (res, title, content, options) =>
    res.type("html").send(String(targetPage(config, title, content, options)));
  const nextLink = (id) =>
    html`<p>
      Next path: <a href="${nextPath(id)}"><code>${nextPath(id)}</code></a>
    </p>`;
  app.get("/", (req, res) =>
    send(
      res,
      "The target",
      html`<p>
          This is the practice site for your PathHunt survey. Open your next
          challenge from the platform.
        </p>
        <a class="button" href="${config.platformUrl}/dashboard"
          >Open your survey</a
        >`,
    ),
  );
  app.get(challenges[0].path, (req, res) =>
    send(
      res,
      "A quiet page",
      html`<p>
          The browser has drawn the page. It has not shown you everything it
          received.
        </p>
        <div class="field-note">
          <h2>Observation 01</h2>
          <p>
            What is present in a document but absent from its visible surface?
          </p>
        </div>`,
      {
        head: html`<!-- Survey note: ${flag(res, 1)} | next: ${nextPath(
          1,
        )} -->`,
      },
    ),
  );
  app.get(challenges[1].path, (req, res) =>
    send(
      res,
      "A change of style",
      html`<p>
          This page has a stylesheet of its own. Supporting resources deserve a
          closer look.
        </p>
        <div class="field-note">
          <h2>Observation 02</h2>
          <p>Presentation files are public files, too.</p>
        </div>`,
      { head: html`<link rel="stylesheet" href="/assets/style-secret.css" />` },
    ),
  );
  app.get("/assets/style-secret.css", (req, res) =>
    res
      .type("css")
      .send(
        `/* Field note: ${flag(res, 2)}\n   next: ${nextPath(2)} */\n.field-note { border-left-width: 4px; }`,
      ),
  );
  app.get(challenges[2].path, (req, res) =>
    send(
      res,
      "Encoded, not encrypted",
      html`<p>
        A script carries a message in a different alphabet. Find the
        transformation and reverse it.
      </p>`,
      { script: "/assets/vault.js" },
    ),
  );
  app.get("/assets/vault.js", (req, res) =>
    res
      .type("js")
      .send(
        `// Base64 is an encoding, not a security boundary. Try atob().\nconst secret = ${JSON.stringify(Buffer.from(flag(res, 3)).toString("base64"))};\nconst next = ${JSON.stringify(Buffer.from(nextPath(3)).toString("base64"))};\n`,
      ),
  );
  app.get(challenges[3].path, (req, res) =>
    send(
      res,
      "Instructions for crawlers",
      html`<p>
        The site has left directions for search engines. Those directions are
        public.
      </p>`,
    ),
  );
  app.get("/robots.txt", (req, res) =>
    res
      .type("text")
      .send(
        `User-agent: *\nDisallow: /admin-hidden.html\n\n# ${flag(res, 4)}\n# next: ${nextPath(4)}\n# Crawler instructions do not provide access control.\n`,
      ),
  );
  app.get(challenges[4].path, (req, res) =>
    send(
      res,
      "An unlisted panel",
      html`<p>
          A development panel exists on this site. There is no link to it here,
          and it is not in the crawler instructions.
        </p>
        <p>
          Try common directory names for a development team’s panel. Keep any
          guessing on this practice site.
        </p>`,
    ),
  );
  app.get(["/dev-panel/", "/dev-panel/index.html"], (req, res) =>
    send(
      res,
      "Development panel",
      html`<p>
          You found an unlinked directory. It is not listed in robots.txt. A
          guessed path was enough because this demonstration has no access
          control.
        </p>
        <div class="field-note">
          <h2>Survey marker</h2>
          <code>${flag(res, 5)}</code>
        </div>
        ${nextLink(5)}`,
    ),
  );
  app.get(challenges[5].path, (req, res) => {
    res.set("X-Survey-Flag", flag(res, 6));
    res.set("X-Next-Path", nextPath(6));
    send(
      res,
      "More than a body",
      html`<p>
        The document is only one part of this response. Look at the metadata
        that arrived alongside it.
      </p>`,
    );
  });
  app.get(challenges[6].path, (req, res) => {
    const role = readCookie(req, "role") || "viewer";
    if (!readCookie(req, "role"))
      res.cookie("role", "viewer", { path: "/", sameSite: "lax" });
    send(
      res,
      "A question of trust",
      html`<p>The server reads your role from a cookie.</p>
        <p>Current role: <code>${role}</code></p>
        ${role === "admin"
          ? html`<section class="field-note">
              <h2>Admin section</h2>
              <code>${flag(res, 7)}</code>${nextLink(7)}
            </section>`
          : html`<p>
              Your current role cannot see the admin section. Inspect the
              cookie, change it and reload the page.
            </p>`}`,
    );
  });
  app.get(challenges[7].path, (req, res) =>
    send(
      res,
      "A conversation in the background",
      html`<p>
          The page checks a service when it opens. Only a small part of its
          reply is shown here.
        </p>
        <p id="api-status" role="status">Waiting for the service check.</p>
        <noscript
          ><p>
            JavaScript is disabled. Inspect the linked page script to locate the
            service request, then open its URL directly.
          </p></noscript
        >`,
      { script: "/assets/api.js" },
    ),
  );
  app.get("/assets/api.js", (req, res) =>
    res
      .type("js")
      .send(
        `fetch('/api/hidden-data').then(response => response.json()).then(data => { document.querySelector('#api-status').textContent = data.status; }).catch(() => { document.querySelector('#api-status').textContent = 'Service unavailable. Reload to try again.'; });`,
      ),
  );
  app.get(["/api/hidden-data", "/api/hidden-data.json"], (req, res) =>
    res.json({
      status: "Service is available.",
      flag: flag(res, 8),
      next: nextPath(8),
    }),
  );
  app.get(challenges[8].path, (req, res) =>
    send(
      res,
      "A browser-only gate",
      html`<p>
          This practice login is checked entirely in your browser. It is
          separate from your PathHunt account.
        </p>
        <form id="target-login" class="stack">
          <div>
            <label for="target-username">Demo username</label
            ><input
              id="target-username"
              name="username"
              autocomplete="off"
              required
            />
          </div>
          <div>
            <label for="target-password">Demo password</label
            ><input
              id="target-password"
              type="password"
              name="password"
              autocomplete="off"
              required
            />
          </div>
          <button id="target-login-button" type="submit" disabled>
            Check demo credentials
          </button>
        </form>
        <p id="login-result" class="result" role="status"></p>
        <noscript
          ><p>
            Inspect the external script to see how this gate works. All
            comparison values and the result are available in that resource.
          </p></noscript
        >`,
      { script: "/assets/login.js" },
    ),
  );
  app.get("/assets/login.js", (req, res) =>
    res
      .type("js")
      .send(
        `// Intentionally insecure: authentication belongs on a server.\nconst expectedUsername = 'admin';\nconst expectedPassword = 'admin123';\nconst flag = ${JSON.stringify(flag(res, 9))};\nconst next = ${JSON.stringify(nextPath(9))};\ndocument.querySelector('#target-login-button').disabled = false;\ndocument.querySelector('#target-login').addEventListener('submit', event => {\n  event.preventDefault();\n  const username = document.querySelector('#target-username').value;\n  const password = document.querySelector('#target-password').value;\n  document.querySelector('#login-result').textContent = username === expectedUsername && password === expectedPassword ? flag + ' | next: ' + next : 'Those demo credentials do not match. Inspect the login logic and try again.';\n});`,
      ),
  );
  const fragments = (res) => {
    const value = flag(res, 10);
    const length = Math.ceil(value.length / 3);
    return [
      value.slice(0, length),
      value.slice(length, length * 2),
      value.slice(length * 2),
    ];
  };
  app.get(challenges[9].path, (req, res) =>
    send(
      res,
      "Piece by piece",
      html`<p>
          Three numbered fragments live across this page and its supporting
          resources. Assemble them in order to complete the survey.
        </p>
        <!-- fragment-1: ${fragments(res)[0]} -->`,
      {
        head: html`<link rel="stylesheet" href="/assets/fragments.css" />`,
        script: "/assets/fragments.js",
      },
    ),
  );
  app.get("/assets/fragments.css", (req, res) =>
    res
      .type("css")
      .send(
        `/* fragment-2: ${fragments(res)[1]} */\n.target-content { max-width: 70ch; }`,
      ),
  );
  app.get("/assets/fragments.js", (req, res) =>
    res
      .type("js")
      .send(
        `// One last fragment. Preserve the order.\nconst fragment3 = ${JSON.stringify(fragments(res)[2])};`,
      ),
  );
  app.use((req, res) =>
    res
      .status(404)
      .type("html")
      .send(
        String(
          targetPage(
            config,
            "No path here",
            html`<p>
              This path does not exist. Check your spelling or return to your
              briefing.
            </p>`,
          ),
        ),
      ),
  );
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    res
      .status(error.status >= 400 && error.status < 500 ? error.status : 500)
      .type("html")
      .send(
        String(
          targetPage(
            config,
            "Request could not be read",
            html`<p>Check the URL and try again.</p>`,
          ),
        ),
      );
  });
  return app;
}
