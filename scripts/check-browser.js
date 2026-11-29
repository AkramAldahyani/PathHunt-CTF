// Optional real-browser QA, with Node's built-in WebSocket and a local Chromium.
// No Playwright dependency or downloaded browser is required.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  mkdirSync,
  writeFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fixture } from "../test/helpers.js";
import { flagFor, signPlayer } from "../src/lib/flags.js";
import { challenges } from "../src/platform/challenges.js";

const executable =
  process.env.BROWSER_EXECUTABLE ||
  [
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].find(existsSync);
if (!executable)
  throw new Error(
    "Set BROWSER_EXECUTABLE to an installed Chromium, Edge or Chrome executable.",
  );
const profile = mkdtempSync(path.join(tmpdir(), "pathhunt-browser-"));
const artifactDir = path.resolve("artifacts/browser");
mkdirSync(artifactDir, { recursive: true });
let cleanup = async () => {};
const f = await fixture(
  {
    after(fn) {
      cleanup = fn;
    },
  },
  {
    unlockMode: "open",
    labUrl: "http://127.0.0.1:3001",
    labKey: "browser-qa-key",
    lab: [
      {
        id: "lab:qaChallenge",
        key: "qaChallenge",
        title: "A local lab example",
        briefing: "Investigate the training target.",
        category: "Training",
        points: 100,
      },
    ],
  },
);
const surveyor = () =>
  f.db.prepare("SELECT * FROM users WHERE username = 'browser_surveyor'").get();
let child, ws;
try {
  child = spawn(
    executable,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-extensions",
      "--disable-background-networking",
      "--remote-debugging-port=0",
      `--user-data-dir=${profile}`,
      "about:blank",
    ],
    { windowsHide: true, stdio: "ignore" },
  );
  let launchError;
  child.on("error", (error) => {
    launchError = error;
  });
  const activePort = path.join(profile, "DevToolsActivePort");
  for (let i = 0; !existsSync(activePort) && i < 100; i++) {
    if (launchError) throw launchError;
    if (child.exitCode !== null)
      throw new Error(`Browser exited with code ${child.exitCode}.`);
    await delay(100);
  }
  if (!existsSync(activePort))
    throw new Error("Browser debugging port did not become available.");
  const port = readFileSync(activePort, "utf8").split("\n")[0];
  const targets = await (
    await fetch(`http://127.0.0.1:${port}/json/list`)
  ).json();
  const target = targets.find((target) => target.type === "page");
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  let sequence = 0;
  const pending = new Map();
  const errors = [];
  ws.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (message.id) {
      const request = pending.get(message.id);
      if (request) {
        pending.delete(message.id);
        clearTimeout(request.timer);
        message.error
          ? request.reject(new Error(message.error.message))
          : request.resolve(message.result);
      }
    } else if (message.method === "Runtime.exceptionThrown")
      errors.push(message.params.exceptionDetails.text);
    else if (
      message.method === "Log.entryAdded" &&
      message.params.entry.source === "security"
    )
      errors.push(message.params.entry.text);
  });
  const cdp = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = ++sequence;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Browser command timed out: ${method}`));
      }, 10000);
      pending.set(id, { resolve, reject, timer });
      ws.send(JSON.stringify({ id, method, params }));
    });
  const evaluate = async (expression) => {
    const value = await cdp("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (value.exceptionDetails)
      throw new Error(
        value.exceptionDetails.exception?.description ||
          value.exceptionDetails.text,
      );
    return value.result.value;
  };
  await cdp("Page.enable");
  await cdp("Runtime.enable");
  await cdp("Log.enable");
  await cdp("Network.enable");
  const navigate = async (url, expected = url) => {
    await cdp("Page.navigate", { url });
    for (let i = 0; i < 100; i++) {
      const ready = await evaluate(
        `document.readyState === 'complete' && location.href === ${JSON.stringify(expected)}`,
      );
      if (ready) {
        await evaluate("document.fonts.ready.then(() => true)");
        return;
      }
      await delay(30);
    }
    throw new Error(`Page did not load: ${url}`);
  };
  const waitPath = async (pathname) => {
    for (let i = 0; i < 100; i++) {
      if (
        await evaluate(
          `location.pathname === ${JSON.stringify(pathname)} && document.readyState === 'complete'`,
        )
      )
        return;
      await delay(40);
    }
    throw new Error(`Did not reach ${pathname}`);
  };
  const nextFrame = () =>
    evaluate(
      "new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done(true))))",
    );
  // Grow the viewport to the page before capturing, then restore it. A
  // capture beyond the viewport keeps sticky, 100dvh elements (the admin
  // sidebar) at the old window height, so they look cut off halfway down.
  const screenshot = async (name) => {
    const view = await evaluate(
      "({ width: innerWidth, height: innerHeight, page: document.documentElement.scrollHeight })",
    );
    const metrics = { width: view.width, deviceScaleFactor: 1, mobile: false };
    await cdp("Emulation.setDeviceMetricsOverride", {
      ...metrics,
      height: Math.max(view.height, view.page),
    });
    await nextFrame();
    const { data } = await cdp("Page.captureScreenshot", { format: "png" });
    await cdp("Emulation.setDeviceMetricsOverride", {
      ...metrics,
      height: view.height,
    });
    writeFileSync(
      path.join(artifactDir, `${name}.png`),
      Buffer.from(data, "base64"),
    );
  };
  // Exercise real form navigation, including registration without JavaScript.
  await cdp("Emulation.setScriptExecutionDisabled", { value: true });
  await navigate(`${f.config.platformUrl}/register`);
  await evaluate(
    `document.querySelector('#username').value='browser_surveyor'; document.querySelector('#password').value='browser-password'; document.querySelector('form').requestSubmit();`,
  );
  await waitPath("/dashboard");
  await navigate(`${f.config.platformUrl}/challenges/1`);
  await evaluate(
    `document.querySelector('#flag').value=${JSON.stringify(flagFor(f.secret, challenges[0].slug, surveyor()))}; document.querySelector('form[data-flag-form]').requestSubmit();`,
  );
  await waitPath("/challenges/1/result");
  assert.match(await evaluate("document.body.textContent"), /Flag captured/);
  await navigate(`${f.config.platformUrl}/challenges/2`);
  await evaluate(
    `document.querySelector('form[action$="/hints/0/confirm"]').requestSubmit()`,
  );
  await waitPath("/challenges/2/hints/0/confirm");
  assert.match(await evaluate("document.body.textContent"), /Reveal hint 1/);
  await evaluate(`document.querySelector('form').requestSubmit()`);
  await waitPath("/challenges/2");
  assert.match(
    await evaluate("document.body.textContent"),
    /Find the stylesheet linked/,
  );
  await cdp("Emulation.setScriptExecutionDisabled", { value: false });
  await navigate(`${f.config.platformUrl}/challenges/2`);
  await evaluate(
    `document.querySelector('#flag').value=${JSON.stringify(flagFor(f.secret, challenges[1].slug, surveyor()))}; document.querySelector('[data-flag-form]').requestSubmit()`,
  );
  for (let i = 0; i < 100; i++) {
    if (
      (
        await evaluate(
          `document.querySelector('[data-submit-result]').textContent`,
        )
      ).startsWith("Flag captured")
    )
      break;
    await delay(40);
  }
  assert.equal(
    await evaluate(`document.querySelector('[data-score]').textContent`),
    "190",
  );
  assert.equal(await evaluate("location.pathname"), "/challenges/2");
  // A correct flag lights the card green; a wrong one lights it red.
  assert.equal(
    await evaluate(
      `document.querySelector('[data-capture-card]').classList.contains('is-correct')`,
    ),
    true,
  );
  // Once captured, a summary replaces the form, which folds behind a toggle.
  assert.equal(
    await evaluate(
      `Boolean(document.querySelector('[data-capture-summary]')) && document.querySelector('[data-flag-form]').closest('details.resubmit')?.open === false`,
    ),
    true,
  );
  assert.match(
    await evaluate(
      `document.querySelector('[data-capture-summary]').textContent`,
    ),
    /\+100 pts/,
  );
  await screenshot("submit-correct");
  await navigate(`${f.config.platformUrl}/challenges/3`);
  await evaluate(
    `document.querySelector('#flag').value='flag{not_this_one}'; document.querySelector('[data-flag-form]').requestSubmit()`,
  );
  for (
    let i = 0;
    i < 100 &&
    !(await evaluate(
      `document.querySelector('[data-capture-card]').classList.contains('is-wrong')`,
    ));
    i++
  )
    await delay(30);
  assert.equal(
    await evaluate(
      `document.querySelector('[data-capture-card]').classList.contains('is-wrong')`,
    ),
    true,
  );
  await screenshot("submit-wrong");
  // Player-view dashboard for the README (docs/images/dashboard-dark.png),
  // taken before the account is made an admin.
  await cdp("Emulation.setDeviceMetricsOverride", {
    width: 1440,
    height: 1000,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await cdp("Emulation.setScrollbarsHidden", { hidden: true });
  await cdp("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-reduced-motion", value: "reduce" }],
  });
  await navigate(`${f.config.platformUrl}/dashboard`);
  await screenshot("dashboard-player-1440-dark");
  // With JavaScript, a hint is confirmed in a dialog on the challenge page.
  await navigate(`${f.config.platformUrl}/challenges/3`);
  const hintDialog = (expression) =>
    evaluate(
      `(() => { const d = document.querySelector('#hint-dialog-1'); return ${expression}; })()`,
    );
  await evaluate(
    `document.querySelector('form[data-hint-trigger]').requestSubmit()`,
  );
  assert.equal(await hintDialog("d.open"), true);
  assert.equal(await evaluate("location.pathname"), "/challenges/3");
  await screenshot("hint-dialog-1440-dark");
  await cdp("Emulation.setDeviceMetricsOverride", {
    width: 360,
    height: 800,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await nextFrame();
  assert.ok(await hintDialog("d.getBoundingClientRect().right <= innerWidth"));
  await screenshot("hint-dialog-360-dark");
  await cdp("Emulation.setDeviceMetricsOverride", {
    width: 1440,
    height: 1000,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await hintDialog(`d.querySelector('form[method="dialog"]').requestSubmit()`);
  assert.equal(await hintDialog("d.open"), false);
  assert.equal(
    f.db
      .prepare("SELECT COUNT(*) AS n FROM hint_unlocks WHERE challenge_id = ?")
      .get(challenges[2].id).n,
    0,
  );
  await evaluate(
    `document.querySelector('form[data-hint-trigger]').requestSubmit()`,
  );
  await hintDialog(`d.querySelector('form[method="post"]').requestSubmit()`);
  for (
    let i = 0;
    i < 100 &&
    !(await evaluate(
      `location.hash === '#hint-1' && Boolean(document.querySelector('#hint-1.is-open'))`,
    ));
    i++
  )
    await delay(40);
  assert.equal(
    await evaluate(`Boolean(document.querySelector('#hint-1.is-open'))`),
    true,
  );
  // Verify the target performs a real API request and client-side demo login.
  // Flags are personal: give the browser this player's practice-site cookie,
  // as the dashboard link would.
  await cdp("Network.setCookie", {
    name: "ph_player",
    value: signPlayer(f.secret, surveyor(), "practice", Date.now() + 3600e3),
    url: f.config.challengeUrl,
    httpOnly: true,
  });
  await navigate(`${f.config.challengeUrl}/api-door.html`);
  for (
    let i = 0;
    i < 50 &&
    (await evaluate(`document.querySelector('#api-status').textContent`)) !==
      "Service is available.";
    i++
  )
    await delay(30);
  assert.equal(
    await evaluate(`document.querySelector('#api-status').textContent`),
    "Service is available.",
  );
  await navigate(`${f.config.challengeUrl}/login-gate.html`);
  await evaluate(
    `document.querySelector('#target-username').value='admin'; document.querySelector('#target-password').value='admin123'; document.querySelector('#target-login').requestSubmit()`,
  );
  assert.match(
    await evaluate(`document.querySelector('#login-result').textContent`),
    /flag\{/,
  );
  await cdp("Network.setCookie", {
    name: "role",
    value: "admin",
    url: f.config.challengeUrl,
  });
  await navigate(`${f.config.challengeUrl}/cookie-room.html`);
  assert.match(await evaluate("document.body.textContent"), /Admin section/);
  const targetCookies = (
    await cdp("Network.getCookies", { urls: [f.config.challengeUrl] })
  ).cookies;
  assert.ok(!targetCookies.some((cookie) => cookie.name === "ph_session"));
  const platformCookies = (
    await cdp("Network.getCookies", { urls: [f.config.platformUrl] })
  ).cookies;
  assert.ok(!platformCookies.some((cookie) => cookie.name === "role"));
  // Seed rival players so the podium and admin tables have real data, then
  // make the QA account an admin to cover the organizer pages.
  const seedUser = f.db.prepare(
    "INSERT INTO users (username, password_hash, created_at) VALUES (?, 'seeded', ?)",
  );
  const seedSolve = f.db.prepare("INSERT INTO solves VALUES (?, ?, ?, ?)");
  const seedAttempt = f.db.prepare(
    "INSERT INTO submissions (user_id, challenge_id, correct, submitted_at) VALUES (?, ?, ?, ?)",
  );
  for (const [name, count] of [
    ["nullbyte", 6],
    ["rootkit_rae", 4],
    ["packet_pilot", 3],
  ]) {
    const id = Number(seedUser.run(name, f.now()).lastInsertRowid);
    challenges.slice(0, count).forEach((c, i) => {
      const at = f.now() - (count - i) * 60000 - id * 7000;
      seedAttempt.run(id, c.id, 0, at - 20000);
      seedAttempt.run(id, c.id, 1, at);
      seedSolve.run(id, c.id, c.points, at);
    });
  }
  f.db
    .prepare(
      "UPDATE users SET is_admin = 1 WHERE username = 'browser_surveyor'",
    )
    .run();
  const rivalId = f.db
    .prepare("SELECT id FROM users WHERE username = 'nullbyte'")
    .get().id;
  // One copied flag, so the admin sharing alert is exercised too.
  f.db
    .prepare(
      "INSERT INTO submissions (user_id, challenge_id, correct, submitted_at, shared_from) VALUES ((SELECT id FROM users WHERE username = 'packet_pilot'), ?, 0, ?, ?)",
    )
    .run(challenges[4].id, f.now() - 30000, rivalId);
  const pages = [
    ["landing", "/", f.config.platformUrl],
    ["dashboard", "/dashboard", f.config.platformUrl],
    ...challenges.map((c) => [
      `challenge-${c.id}`,
      `/challenges/${c.id}`,
      f.config.platformUrl,
    ]),
    ["scoreboard", "/scoreboard", f.config.platformUrl],
    ["account", "/account", f.config.platformUrl],
    ["reset", "/account/reset", f.config.platformUrl],
    ["lab", "/lab", f.config.platformUrl],
    ["404", "/not-a-path", f.config.platformUrl],
    ["admin", "/admin", f.config.platformUrl],
    ["admin-scoreboard", "/admin/scoreboard", f.config.platformUrl],
    [
      "admin-scoreboard-lab",
      "/admin/scoreboard?track=lab",
      f.config.platformUrl,
    ],
    ["admin-players", "/admin/players", f.config.platformUrl],
    ["admin-player", `/admin/players/${rivalId}`, f.config.platformUrl],
    ["admin-submissions", "/admin/submissions", f.config.platformUrl],
    ["admin-settings", "/admin/settings", f.config.platformUrl],
    ["admin-analytics", "/admin/analytics", f.config.platformUrl],
    ["admin-activity", "/admin/activity", f.config.platformUrl],
    ["admin-audit", "/admin/audit", f.config.platformUrl],
    ...challenges.map((c) => [`target-${c.id}`, c.path, f.config.challengeUrl]),
    ["dev-panel", "/dev-panel/", f.config.challengeUrl],
    ["target-404", "/missing", f.config.challengeUrl],
  ];
  const report = [];
  for (const width of [360, 1440])
    for (const theme of ["light", "dark"]) {
      await cdp("Emulation.setDeviceMetricsOverride", {
        width,
        height: 1000,
        deviceScaleFactor: 1,
        mobile: false,
      });
      // Full-page captures drop the scrollbar and re-lay the page out wider
      // than the image, cropping the right edge. Hide it up front.
      await cdp("Emulation.setScrollbarsHidden", { hidden: true });
      await cdp("Emulation.setEmulatedMedia", {
        features: [
          { name: "prefers-color-scheme", value: "light" },
          { name: "prefers-reduced-motion", value: "reduce" },
        ],
      });
      // PathHunt is dark by default and light is a stored choice, so set it
      // on both origins rather than emulating the system preference.
      for (const origin of [f.config.platformUrl, f.config.challengeUrl]) {
        await navigate(`${origin}/`);
        await evaluate(
          `localStorage.setItem('pathhunt-theme', ${JSON.stringify(theme)})`,
        );
      }
      for (const [name, route, base] of pages) {
        await navigate(base + route);
        if (name === "admin") {
          assert.equal(
            await evaluate("document.body.classList.contains('tone-admin')"),
            true,
          );
          assert.equal(
            await evaluate("document.querySelectorAll('.main-nav').length"),
            0,
          );
          if (width === 360) {
            assert.equal(
              await evaluate(
                "document.querySelector('[data-admin-navigation-panel]').hidden",
              ),
              true,
            );
            await evaluate(
              "document.querySelector('[data-admin-nav-toggle]').click()",
            );
            assert.equal(
              await evaluate(
                "document.querySelector('[data-admin-nav-toggle]').getAttribute('aria-expanded')",
              ),
              "true",
            );
            assert.ok(
              await evaluate(
                "document.documentElement.scrollWidth <= document.documentElement.clientWidth",
              ),
            );
            await screenshot(`admin-menu-${width}-${theme}`);
            await cdp("Input.dispatchKeyEvent", {
              type: "keyDown",
              key: "Escape",
              code: "Escape",
              windowsVirtualKeyCode: 27,
            });
            assert.equal(
              await evaluate(
                "document.querySelector('[data-admin-navigation-panel]').hidden",
              ),
              true,
            );
            assert.equal(
              await evaluate(
                "document.activeElement.hasAttribute('data-admin-nav-toggle')",
              ),
              true,
            );
          }
        }
        const dimensions = await evaluate(
          `({ width: innerWidth, client: document.documentElement.clientWidth, wide: [...document.querySelectorAll('body *')].filter(e => e.getBoundingClientRect().right > document.documentElement.clientWidth + 0.5 && !e.closest('.sr-only, .main-nav, .table-card, .backdrop, .stage')).slice(0, 4).map(e => '@' + Math.round(e.getBoundingClientRect().left) + '-' + Math.round(e.getBoundingClientRect().right) + ' ' + e.tagName.toLowerCase() +(e.className && typeof e.className === 'string' ? '.' + e.className.trim().split(/\\s+/).join('.') : '')), chain: (() => { const first = [...document.querySelectorAll('body *')].find(e => e.getBoundingClientRect().right > document.documentElement.clientWidth + 0.5 && !e.closest('.sr-only, .main-nav, .table-card, .backdrop, .stage')); const out = []; for (let e = first; e && e !== document.body; e = e.parentElement) out.push(e.tagName.toLowerCase() + '.' + String(e.className).trim().replaceAll(' ', '.') + ':' + Math.round(e.getBoundingClientRect().width) + '/' + getComputedStyle(e).display); return out.join(' < '); })(), scroll: document.documentElement.scrollWidth, color: getComputedStyle(document.documentElement).backgroundColor, fonts: document.fonts.check('16px "Plus Jakarta Sans"'), unlabeled: [...document.querySelectorAll('input:not([type="hidden"])')].filter(e => !e.labels?.length && !e.getAttribute('aria-label')).length, animation: document.querySelector('.planted') ? getComputedStyle(document.querySelector('.planted')).animationName : 'none' })`,
        );
        // clientWidth excludes the scrollbar, so this catches overflow that
        // innerWidth would hide. Horizontally scrolling regions (the mobile
        // nav and wide tables) scroll inside themselves and are excluded.
        assert.ok(
          dimensions.scroll <= dimensions.client && !dimensions.wide.length,
          `${name} ${width} ${theme} overflows: ${dimensions.scroll} > ${dimensions.client} (${dimensions.wide.join(", ")}) chain: ${dimensions.chain}`,
        );
        assert.equal(dimensions.unlabeled, 0, `${name} has unlabeled inputs`);
        assert.equal(dimensions.fonts, true, `${name} local font missing`);
        assert.equal(
          dimensions.color,
          theme === "light" ? "rgb(243, 246, 249)" : "rgb(11, 16, 23)",
        );
        assert.equal(dimensions.animation, "none");
        report.push({ page: name, width, theme, ...dimensions });
        if (
          [
            "landing",
            "dashboard",
            "challenge-1",
            "scoreboard",
            "account",
            "reset",
            "lab",
            "404",
            "target-9",
            "admin",
            "admin-scoreboard",
            "admin-scoreboard-lab",
            "admin-players",
            "admin-player",
            "admin-submissions",
            "admin-settings",
            "admin-analytics",
            "admin-activity",
            "admin-audit",
          ].includes(name)
        )
          await screenshot(`${name}-${width}-${theme}`);
      }
      // Sign in and sign up remain visible to an anonymous browser at every size.
      await cdp("Network.deleteCookies", {
        name: "ph_session",
        url: f.config.platformUrl,
      });
      for (const route of ["/login", "/register"]) {
        await navigate(f.config.platformUrl + route);
        await screenshot(`${route.slice(1)}-${width}-${theme}`);
        assert.ok(
          await evaluate(`document.documentElement.scrollWidth <= innerWidth`),
        );
        assert.equal(
          await evaluate(
            `document.querySelectorAll('form input:not([type="hidden"])').length`,
          ),
          2,
        );
        report.push({ page: route.slice(1), width, theme });
      }
      await navigate(`${f.config.platformUrl}/login`);
      await evaluate(
        `document.querySelector('#username').value='browser_surveyor'; document.querySelector('#password').value='browser-password'; document.querySelector('form').requestSubmit()`,
      );
      await waitPath("/admin");
    }
  await evaluate(`document.querySelector('[data-theme-toggle]').click()`);
  assert.equal(
    await evaluate(`localStorage.getItem('pathhunt-theme')`),
    "light",
  );
  await navigate(`${f.config.platformUrl}/dashboard`);
  assert.equal(
    await evaluate("document.documentElement.dataset.theme"),
    "light",
  );
  // Live admin alert: a new copied flag shows a pop-up and updates the badge.
  await navigate(`${f.config.platformUrl}/dashboard`);
  await delay(300);
  f.db
    .prepare(
      "INSERT INTO submissions (user_id, challenge_id, correct, submitted_at, shared_from) VALUES ((SELECT id FROM users WHERE username = 'rootkit_rae'), ?, 0, ?, (SELECT id FROM users WHERE username = 'nullbyte'))",
    )
    .run(challenges[2].id, f.now());
  await evaluate(`document.dispatchEvent(new Event('pathhunt:check-alerts'))`);
  for (
    let i = 0;
    i < 100 && !(await evaluate(`Boolean(document.querySelector('.toast'))`));
    i++
  )
    await delay(30);
  assert.match(
    await evaluate(`document.querySelector('.toast')?.textContent || ''`),
    /rootkit_rae submitted nullbyte's flag for Base64 JavaScript/,
  );
  assert.equal(
    await evaluate(`document.querySelector('[data-alert-badge]').hidden`),
    false,
  );
  await screenshot("admin-alert-toast");
  await navigate(`${f.config.platformUrl}/account/reset`);
  await evaluate(
    `document.querySelector('[name="confirm"]').checked=true; document.querySelector('form').requestSubmit()`,
  );
  await waitPath("/account");
  assert.match(
    await evaluate("document.body.textContent"),
    /Your progress has been reset/,
  );
  await evaluate(
    `document.querySelector('form[action="/logout"]').requestSubmit()`,
  );
  await waitPath("/");
  await navigate(
    `${f.config.platformUrl}/dashboard`,
    `${f.config.platformUrl}/login`,
  );
  await waitPath("/login");
  assert.deepEqual(errors, [], "Browser JavaScript or CSP errors");
  writeFileSync(
    path.join(artifactDir, "report.json"),
    JSON.stringify(report, null, 2),
  );
  console.log(
    `Browser QA passed: ${report.length} page/viewport/theme checks; normal forms, enhanced submissions, hints, login, cookie isolation, theme persistence, reset and logout. Screenshots: ${artifactDir}`,
  );
  await cdp("Browser.close");
} finally {
  ws?.close();
  if (child && child.exitCode === null) {
    await Promise.race([
      new Promise((resolve) => child.once("exit", resolve)),
      delay(2000),
    ]);
    if (child.exitCode === null) child.kill();
  }
  await cleanup();
  try {
    rmSync(profile, {
      recursive: true,
      force: true,
      maxRetries: 10,
      retryDelay: 200,
    });
  } catch {
    /* Browser can briefly hold profile files open on Windows. */
  }
}
