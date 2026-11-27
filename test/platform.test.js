import test from "node:test";
import assert from "node:assert/strict";
import { fixture } from "./helpers.js";
import { challenges, surveyRank } from "../src/platform/challenges.js";
import { flagFor, verifyFlag } from "../src/lib/flags.js";
import {
  hashToken,
  hashPassword,
  verifyPassword,
} from "../src/lib/security.js";
import { progress, standings } from "../src/platform/db.js";
import { html } from "../src/lib/html.js";
import { loadConfig } from "../src/config.js";

test("registration, session storage, logout, and case-insensitive login", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.get("/register");
  const anon = user.cookie;
  const r = await user.post("/register", {
    username: "Surveyor",
    password: "a-good-password",
  });
  assert.equal(r.status, 303);
  assert.notEqual(user.cookie, anon);
  const cookie = r.headers.get("set-cookie");
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Lax/);
  assert.match(cookie, /Max-Age=604800/);
  assert.doesNotMatch(cookie, /Domain=/);
  const sessionToken = user.cookie.split("=")[1];
  const stored = f.db.prepare("SELECT * FROM sessions WHERE user_id = 1").get();
  assert.equal(stored.token_hash, hashToken(sessionToken));
  assert.notEqual(stored.token_hash, sessionToken);
  assert.equal(
    f.db
      .prepare("SELECT * FROM sessions WHERE token_hash = ?")
      .get(hashToken(anon.split("=")[1])),
    undefined,
  );
  const account = f.db.prepare("SELECT * FROM users").get();
  assert.notEqual(account.password_hash, "a-good-password");
  assert.equal(account.is_admin, 0);
  await user.get("/account");
  assert.equal((await user.post("/logout")).status, 303);
  assert.equal(
    f.db.prepare("SELECT * FROM sessions WHERE user_id = 1").get(),
    undefined,
  );
  assert.equal(
    (await user.get("/dashboard")).headers.get("location"),
    "/login",
  );
  assert.equal((await user.login("sURVEYOR")).status, 303);
  assert.notEqual(user.cookie.split("=")[1], sessionToken);
});

test("duplicate usernames, invalid input and wrong passwords give useful errors", async (t) => {
  const f = await fixture(t);
  assert.equal((await f.client().register("Example")).status, 303);
  assert.equal((await f.client().register("eXAMPLE")).status, 409);
  assert.equal((await f.client().register("ab")).status, 400);
  assert.equal((await f.client().register("<script>")).status, 400);
  assert.equal((await f.client().register("validname", "short")).status, 400);
  assert.equal((await f.client().login("Example", "wrong-pass")).status, 401);
  assert.equal((await f.client().login("unknown", "wrong-pass")).status, 401);
});

test("expired sessions cannot access protected pages or submit", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.register();
  f.advance(7 * 24 * 60 * 60 * 1000 + 1);
  const r = await user.get("/api/progress", { json: true });
  assert.equal(r.status, 401);
  assert.equal(
    f.db
      .prepare("SELECT COUNT(*) AS n FROM sessions WHERE user_id IS NOT NULL")
      .get().n,
    0,
  );
  assert.equal(
    (
      await user.post("/challenges/1/submit", {
        flag: f.flag(user, challenges[0]),
      })
    ).status,
    403,
  );
});

test("every POST requires a synchronizer token, including authentication", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  for (const path of ["/register", "/login"])
    assert.equal(
      (
        await user.post(
          path,
          { username: "surveyor", password: "password123" },
          { csrf: false },
        )
      ).status,
      403,
    );
  await user.register();
  for (const path of [
    "/logout",
    "/account/password",
    "/account/reset",
    "/challenges/1/submit",
    "/challenges/1/hints/0",
    "/challenges/1/hints/0/confirm",
    "/unknown",
  ]) {
    assert.equal(
      (await user.post(path, {}, { csrf: false })).status,
      403,
      path,
    );
  }
  const another = f.client();
  await another.register("another");
  assert.equal(
    (await user.post("/logout", { _csrf: another.csrf })).status,
    403,
  );
  assert.equal(
    (
      await user.post(
        "/challenges/1/submit",
        { flag: "no" },
        { csrf: false, headers: { "X-CSRF-Token": user.csrf } },
      )
    ).status,
    422,
  );
});

test("flags are case-sensitive, trimmed and idempotent", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.register();
  const expected = f.flag(user, challenges[0]);
  const submit = (flag) =>
    user.post("/challenges/1/submit", { flag }, { json: true });
  assert.equal((await submit("wrong")).status, 422);
  assert.equal((await submit(expected.toUpperCase())).status, 422);
  const correct = await submit(` \t${expected}\r\n`);
  assert.equal(correct.status, 200);
  assert.equal(correct.data().score, 100);
  assert.equal(correct.data().planted, true);
  const duplicate = await submit(expected);
  assert.equal(duplicate.data().planted, false);
  assert.equal(duplicate.data().score, 100);
  assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM solves").get().n, 1);
  assert.equal(
    f.db.prepare("SELECT COUNT(*) AS n FROM submissions").get().n,
    4,
  );
  assert.doesNotMatch(
    JSON.stringify(f.db.prepare("SELECT * FROM submissions").all()),
    /flag\{/,
  );
});

test("sequential locks are enforced on views, solves and hint purchases", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.register();
  assert.equal((await user.get("/challenges/2")).status, 403);
  assert.equal(
    (
      await user.post("/challenges/2/submit", {
        flag: f.flag(user, challenges[1]),
      })
    ).status,
    403,
  );
  assert.equal(
    (await user.post("/challenges/2/hints/0", { confirm: "yes" })).status,
    403,
  );
  assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM solves").get().n, 0);
  await user.post("/challenges/1/submit", {
    flag: f.flag(user, challenges[0]),
  });
  assert.equal((await user.get("/challenges/2")).status, 200);
});

test("submission limit is per user, persists in audit rows and expires after a minute", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.register();
  for (let i = 0; i < 10; i++)
    assert.equal(
      (await user.post("/challenges/1/submit", { flag: "wrong" })).status,
      422,
    );
  const blocked = await user.post(
    "/challenges/1/submit",
    { flag: "wrong" },
    { json: true },
  );
  assert.equal(blocked.status, 429);
  assert.equal(blocked.headers.get("retry-after"), "60");
  // Resetting progress cannot clear the audit-based rate limit.
  await user.post("/account/reset", { confirm: "yes" });
  assert.equal(
    (await user.post("/challenges/1/submit", { flag: "wrong" })).status,
    429,
  );
  const other = f.client();
  await other.register("another");
  assert.equal(
    (await other.post("/challenges/1/submit", { flag: "wrong" })).status,
    422,
  );
  f.advance(60001);
  assert.equal(
    (await user.post("/challenges/1/submit", { flag: "wrong" })).status,
    422,
  );
});

test("login rate limit normalizes username case and ignores forwarded IP spoofing", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.register();
  await user.post("/logout");
  await user.get("/login");
  for (let i = 0; i < 10; i++)
    assert.equal(
      (
        await user.post(
          "/login",
          { username: i % 2 ? "SURVEYOR" : "surveyor", password: "incorrect" },
          { headers: { "X-Forwarded-For": `10.0.0.${i}` } },
        )
      ).status,
      401,
    );
  assert.equal(
    (
      await user.post("/login", {
        username: "surveyor",
        password: "a-good-password",
      })
    ).status,
    429,
  );
  f.advance(60001);
  assert.equal((await user.login()).status, 303);
});

test("hints need confirmation, cost once, stay private until purchased, and score is derived", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.register();
  const c = challenges[0];
  const initial = await user.get("/challenges/1");
  assert.ok(!initial.text.includes(c.hints[0].text));
  const confirmation = await user.post("/challenges/1/hints/0/confirm");
  assert.equal(confirmation.status, 200);
  assert.ok(!confirmation.text.includes(c.hints[0].text));
  assert.equal((await user.post("/challenges/1/hints/0")).status, 400);
  assert.equal(progress(f.db, 1).score, 0);
  for (let i = 0; i < 2; i++)
    assert.equal(
      (await user.post("/challenges/1/hints/0", { confirm: "yes" })).status,
      303,
    );
  assert.equal(progress(f.db, 1).score, -10);
  assert.equal(
    f.db.prepare("SELECT COUNT(*) AS n FROM hint_unlocks").get().n,
    1,
  );
  const updated = await user.get("/challenges/1");
  assert.ok(updated.text.includes(c.hints[0].text));
  assert.ok(!updated.text.includes(c.hints[1].text));
  await user.post("/challenges/1/submit", { flag: f.flag(user, c) });
  await user.post("/challenges/1/hints/1", { confirm: "yes" });
  assert.equal(progress(f.db, 1).score, 65);
  assert.equal(
    (await user.get("/api/progress", { json: true })).data().score,
    65,
  );
});

test("locked paths, briefings and hints never appear in platform HTML, JSON or assets", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.register();
  const responses = await Promise.all(
    [
      "/",
      "/dashboard",
      "/account",
      "/scoreboard",
      "/challenges/1",
      "/challenges/2",
      "/api/progress",
      "/js/app.js",
      "/js/theme.js",
      "/css/style.css",
      "/assets/script.js",
    ].map((path) => user.get(path)),
  );
  responses.push(
    await user.post(
      "/challenges/2/submit",
      { flag: "anything" },
      { json: true },
    ),
  );
  responses.push(await user.post("/challenges/2/hints/0/confirm"));
  for (const c of challenges.slice(1))
    for (const response of responses) {
      assert.ok(!response.text.includes(c.path), `Leaked ${c.path}`);
      assert.ok(!response.text.includes(c.briefing), `Leaked briefing ${c.id}`);
      for (const hint of c.hints)
        assert.ok(!response.text.includes(hint.text), `Leaked hint ${c.id}`);
      assert.ok(!response.text.includes(f.flag(user, c)));
    }
  for (const path of [
    "/src/platform/challenges.js",
    "/src/lib/flags.js",
    "/data/instance.key",
    "/data/pathhunt.db",
    "/.env",
    "/.git/config",
    "/node_modules/express/package.json",
    "/assets/vault.js",
  ])
    assert.equal((await user.get(path)).status, 404);
  const payload = (await user.get("/api/progress", { json: true })).data();
  assert.deepEqual(Object.keys(payload.challenges[1]).sort(), [
    "id",
    "locked",
    "points",
    "title",
  ]);
});

test("open mode supports out-of-order captures and selects the first unsolved challenge", async (t) => {
  const f = await fixture(t, { unlockMode: "open" });
  const user = f.client();
  await user.register();
  await user.post("/challenges/5/submit", {
    flag: f.flag(user, challenges[4]),
  });
  const page = await user.get("/dashboard");
  assert.match(page.text, /Open challenge 01/);
  assert.match(page.text, /\/dev-panel\//);
  assert.ok(!page.text.includes("/assets/vault.js"));
});

test("scoreboard sorts by derived score, then earliest last solve, then stable account order", async (t) => {
  const f = await fixture(t);
  for (const [name, created] of [
    ["later", 1],
    ["earlier", 2],
    ["top", 3],
    ["empty", 4],
  ])
    f.db
      .prepare(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
      )
      .run(name, "not-a-login-hash", created);
  const solve = f.db.prepare("INSERT INTO solves VALUES (?, ?, ?, ?)");
  solve.run(1, "1", 100, 300);
  solve.run(2, "1", 100, 100);
  solve.run(2, "2", 100, 200);
  f.db
    .prepare("INSERT INTO hint_unlocks VALUES (?, ?, ?, ?, ?)")
    .run(2, "2", 0, 100, 150);
  solve.run(3, "1", 200, 400);
  assert.deepEqual(
    standings(f.db).map((row) => row.username),
    ["top", "earlier", "later", "empty"],
  );
  assert.equal(standings(f.db)[1].score, 100);
  assert.equal(standings(f.db)[1].last_solve, 200);
  const page = await f.client().get("/scoreboard");
  assert.ok(page.text.indexOf(">top<") < page.text.indexOf(">earlier<"));
});

test("password change rotates sessions, invalidates other sessions and preserves progress", async (t) => {
  const f = await fixture(t);
  const a = f.client(),
    b = f.client();
  await a.register();
  await b.login();
  await a.post("/challenges/1/submit", {
    flag: f.flag(a, challenges[0]),
  });
  assert.equal(
    (
      await a.post("/account/password", {
        currentPassword: "incorrect",
        newPassword: "new-password",
      })
    ).status,
    400,
  );
  const oldToken = a.cookie;
  assert.equal(
    (
      await a.post("/account/password", {
        currentPassword: "a-good-password",
        newPassword: "new-password",
      })
    ).status,
    303,
  );
  assert.notEqual(oldToken, a.cookie);
  assert.equal((await b.get("/api/progress", { json: true })).status, 401);
  assert.equal(progress(f.db, 1).score, 100);
  assert.equal(
    (await f.client().login("surveyor", "a-good-password")).status,
    401,
  );
  assert.equal(
    (await f.client().login("surveyor", "new-password")).status,
    303,
  );
});

test("reset requires an explicit form confirmation and clears derived progress", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.register();
  await user.post("/challenges/1/submit", {
    flag: f.flag(user, challenges[0]),
  });
  await user.post("/challenges/1/hints/0", { confirm: "yes" });
  assert.equal((await user.post("/account/reset")).status, 400);
  assert.equal(progress(f.db, 1).score, 90);
  assert.equal(
    (await user.post("/account/reset", { confirm: "yes" })).status,
    303,
  );
  assert.equal(progress(f.db, 1).score, 0);
  assert.equal(progress(f.db, 1).solves.size, 0);
  assert.equal(
    f.db.prepare("SELECT COUNT(*) AS n FROM submissions").get().n,
    1,
  );
});

test("strict platform headers, malformed request handling and hostname isolation", async (t) => {
  const f = await fixture(t);
  const response = await f.client().get("/");
  assert.match(
    response.headers.get("content-security-policy"),
    /frame-ancestors 'none'/,
  );
  assert.doesNotMatch(
    response.headers.get("content-security-policy"),
    /unsafe-inline|unsafe-eval/,
  );
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("referrer-policy"), "same-origin");
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.doesNotMatch(
    response.text,
    /<script(?![^>]*\bsrc=)|\bonclick=|\sstyle=/,
  );
  assert.equal(
    (await fetch(`http://127.0.0.1:${f.platform.address().port}`)).status,
    421,
  );
  assert.equal(
    (await fetch(`http://localhost:${f.target.address().port}`)).status,
    421,
  );
  const malformed = await fetch(`${f.config.platformUrl}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{",
  });
  assert.equal(malformed.status, 400);
  assert.doesNotMatch(
    await malformed.text(),
    /SyntaxError|node_modules|stack trace/,
  );
});

test("HTTPS configuration makes session cookies Secure", async (t) => {
  const f = await fixture(t, { platformUrl: "https://localhost:3000" });
  assert.match(
    (await f.client().get("/register")).headers.get("set-cookie"),
    /; Secure;/,
  );
});

test("escaping is automatic and nested templates remain safe", () => {
  const hostile = '<img src=x onerror="alert(1)">';
  const result = String(html`<div>${[hostile, html`<b>${hostile}</b>`]}</div>`);
  assert.doesNotMatch(result, /<img/);
  assert.match(result, /&lt;img/);
  assert.match(result, /<b>&lt;/);
});

test("password hashes are salted, verified and reject corruption", async () => {
  const a = await hashPassword("long-password");
  const b = await hashPassword("long-password");
  assert.notEqual(a, b);
  assert.equal(await verifyPassword("long-password", a), true);
  assert.equal(await verifyPassword("wrong-password", a), false);
  assert.equal(await verifyPassword("long-password", "invalid"), false);
});

test("flags differ by instance and by player, trim only whitespace, and rank uses catalogue size", () => {
  const a = flagFor("instance-a", "html-source");
  const b = flagFor("instance-b", "html-source");
  assert.notEqual(a, b);
  const alice = { id: 1, created_at: 100 };
  const bob = { id: 2, created_at: 100 };
  const recycled = { id: 1, created_at: 200 };
  const personal = flagFor("instance-a", "html-source", alice);
  assert.match(personal, /^flag\{html_source_[a-f0-9]{10}\}$/);
  assert.notEqual(personal, flagFor("instance-a", "html-source", bob));
  assert.notEqual(personal, flagFor("instance-a", "html-source", recycled));
  assert.notEqual(personal, a);
  assert.match(a, /^flag\{html_source_[a-f0-9]{10}\}$/);
  assert.equal(verifyFlag(` ${a}\n`, a), true);
  assert.equal(verifyFlag(a.toUpperCase(), a), false);
  assert.equal(verifyFlag(null, a), false);
  assert.equal(surveyRank(4, 4), "Cartographer");
  assert.equal(surveyRank(0, 4), "New surveyor");
});

test("configuration validates mode, ports, origins and cookie separation", () => {
  assert.equal(loadConfig({}).host, "127.0.0.1");
  assert.equal(loadConfig({}).unlockMode, "sequential");
  assert.throws(
    () =>
      loadConfig({
        PLATFORM_URL: "http://localhost:3000",
        CHALLENGE_URL: "http://localhost:4000",
      }),
    /different hostnames/,
  );
  assert.throws(() => loadConfig({ UNLOCK_MODE: "typo" }), /UNLOCK_MODE/);
  assert.throws(
    () => loadConfig({ PLATFORM_PORT: "not-a-port" }),
    /valid port/,
  );
  assert.throws(
    () => loadConfig({ PLATFORM_URL: "https://example.com/path" }),
    /origins/,
  );
});
