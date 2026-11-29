import test from "node:test";
import assert from "node:assert/strict";
import { fixture } from "./helpers.js";
import { listen } from "../server.js";
import { challenges } from "../src/platform/challenges.js";
import { createChallengeApp } from "../src/challenges/app.js";
import { flagFor } from "../src/lib/flags.js";
import { parseTrustProxy } from "../src/config.js";
import { toUtcInput } from "../src/platform/settings.js";

const MINUTE = 60 * 1000;
const first = challenges[0];

async function setup(t, overrides) {
  const f = await fixture(t, overrides);
  const admin = f.client();
  await admin.register("organizer");
  f.db
    .prepare("UPDATE users SET is_admin = 1 WHERE username = ?")
    .run("organizer");
  await admin.get("/admin");
  const player = f.client();
  await player.register("player1");
  const id = (name) =>
    f.db.prepare("SELECT id FROM users WHERE username = ?").get(name).id;
  const settings = (values) =>
    admin.post("/admin/settings", {
      registrationOpen: "1",
      startsAt: "",
      endsAt: "",
      freezeAt: "",
      announcement: "",
      ...values,
    });
  return { f, admin, player, id, settings };
}

test("admin pages are hidden from players and anonymous visitors", async (t) => {
  const f = await fixture(t);
  const anonymous = f.client();
  assert.equal((await anonymous.get("/admin")).status, 303);
  const player = f.client();
  await player.register("player1");
  for (const path of [
    "/admin",
    "/admin/players",
    "/admin/settings",
    "/admin/submissions",
  ])
    assert.equal((await player.get(path)).status, 404, path);
  assert.equal(
    (await player.post("/admin/settings", { registrationOpen: "0" })).status,
    404,
  );
  assert.doesNotMatch((await player.get("/dashboard")).text, /href="\/admin"/);
});

test("admins see live stats, first blood and the submissions log", async (t) => {
  const { f, admin, player } = await setup(t);
  await player.post(`/challenges/${first.id}/submit`, { flag: "flag{wrong}" });
  await player.post(`/challenges/${first.id}/submit`, {
    flag: f.flag(player, first),
  });
  const overview = await admin.get("/admin");
  assert.equal(overview.status, 200);
  assert.match(overview.text, /First blood/);
  assert.match(overview.text, />player1</);
  assert.match((await admin.get("/dashboard")).text, /href="\/admin"/);
  const log = await admin.get(
    "/admin/submissions?player=player1&result=incorrect",
  );
  assert.equal(
    (log.text.match(/class="chip chip-small">Incorrect</g) || []).length,
    1,
  );
  assert.doesNotMatch(log.text, /chip-success/);
  assert.match((await admin.get("/admin/players?q=play")).text, />player1</);
});

test("suspend, restore, reset, role changes and delete work and are audited", async (t) => {
  const { f, admin, player, id } = await setup(t);
  const pid = id("player1");
  await player.post(`/challenges/${first.id}/submit`, {
    flag: f.flag(player, first),
  });

  assert.equal((await admin.post(`/admin/players/${pid}/suspend`)).status, 303);
  assert.equal(
    (await player.get("/dashboard")).status,
    303,
    "suspended player is signed out",
  );
  const blocked = await player.login("player1");
  assert.equal(blocked.status, 403);
  assert.match(blocked.text, /suspended/);
  assert.doesNotMatch((await f.client().get("/scoreboard")).text, />player1</);

  await admin.post(`/admin/players/${pid}/restore`);
  assert.equal((await player.login("player1")).status, 303);
  assert.match((await f.client().get("/scoreboard")).text, />player1</);

  await admin.post(`/admin/players/${pid}/reset`, {});
  assert.equal(
    f.db.prepare("SELECT COUNT(*) AS n FROM solves").get().n,
    1,
    "reset needs confirmation",
  );
  await admin.post(`/admin/players/${pid}/reset`, { confirm: "yes" });
  assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM solves").get().n, 0);

  await admin.post(`/admin/players/${pid}/role`, { admin: "1" });
  assert.equal(
    f.db.prepare("SELECT is_admin FROM users WHERE id = ?").get(pid).is_admin,
    1,
  );
  await admin.post(`/admin/players/${pid}/role`, { admin: "0" });
  assert.equal(
    f.db.prepare("SELECT is_admin FROM users WHERE id = ?").get(pid).is_admin,
    0,
  );

  await admin.post(`/admin/players/${pid}/delete`, { confirm: "wrong-name" });
  assert.ok(f.db.prepare("SELECT 1 FROM users WHERE id = ?").get(pid));
  await admin.post(`/admin/players/${pid}/delete`, { confirm: "player1" });
  assert.equal(
    f.db.prepare("SELECT 1 FROM users WHERE id = ?").get(pid),
    undefined,
  );

  const actions = f.db
    .prepare("SELECT action FROM admin_log ORDER BY id")
    .all()
    .map((r) => r.action);
  assert.deepEqual(actions, [
    "suspend",
    "restore",
    "reset",
    "promote",
    "demote",
    "delete",
  ]);
});

test("admins cannot suspend, demote or delete themselves", async (t) => {
  const { f, admin, id } = await setup(t);
  const self = id("organizer");
  for (const [path, body] of [
    ["suspend", {}],
    ["role", { admin: "0" }],
    ["delete", { confirm: "organizer" }],
  ]) {
    const response = await admin.post(`/admin/players/${self}/${path}`, body);
    assert.match(response.headers.get("location"), /error=self/);
  }
  const me = f.db
    .prepare("SELECT is_admin, banned_at FROM users WHERE id = ?")
    .get(self);
  assert.deepEqual({ ...me }, { is_admin: 1, banned_at: null });
});

test("admins are hidden from the scoreboard and shown as unranked", async (t) => {
  const { admin } = await setup(t);
  assert.doesNotMatch((await admin.get("/scoreboard")).text, />organizer</);
  assert.match((await admin.get("/dashboard")).text, /Unranked/);
});

test("closing registration blocks new sign-ups but not sign-in", async (t) => {
  const { f, settings } = await setup(t);
  assert.equal((await settings({ registrationOpen: undefined })).status, 303);
  const visitor = f.client();
  assert.match((await visitor.get("/register")).text, /Registration is closed/);
  const attempt = await visitor.register("latecomer");
  assert.equal(attempt.status, 403);
  assert.equal(
    f.db.prepare("SELECT 1 FROM users WHERE username = 'latecomer'").get(),
    undefined,
  );
  assert.equal((await f.client().login("player1")).status, 303);
});

test("before the start, challenges, the progress API and the practice site stay closed", async (t) => {
  const { f, admin, player, settings } = await setup(t);
  await settings({ startsAt: toUtcInput(f.now() + 60 * MINUTE) });
  const page = await player.get(`/challenges/${first.id}`);
  assert.equal(page.status, 403);
  assert.match(page.text, /Not started yet/);
  const api = (await player.get("/api/progress", { json: true })).data();
  assert.ok(api.challenges.every((c) => c.locked && !c.path && !c.briefing));
  assert.match((await player.get("/dashboard")).text, /hasn’t started/);
  assert.equal(
    (await admin.get(`/challenges/${first.id}`)).status,
    200,
    "admins can test early",
  );

  const site = await listen(
    createChallengeApp({
      config: f.config,
      secret: f.secret,
      db: f.db,
      now: f.now,
    }),
    0,
  );
  t.after(() => new Promise((resolve) => site.close(resolve)));
  const closed = await fetch(
    `http://127.0.0.1:${site.address().port}${first.path}`,
  );
  assert.equal(closed.status, 503);
  assert.doesNotMatch(await closed.text(), /flag\{/);

  f.advance(61 * MINUTE);
  assert.equal((await player.get(`/challenges/${first.id}`)).status, 200);
  const opened = await fetch(
    `http://127.0.0.1:${site.address().port}${first.path}`,
    {
      headers: { Cookie: f.practiceCookie() },
    },
  );
  assert.equal(opened.status, 200);
});

test("after the end, flags and hints close for players but not admins", async (t) => {
  const { f, admin, player, settings } = await setup(t);
  await settings({
    startsAt: toUtcInput(f.now() - 120 * MINUTE),
    endsAt: toUtcInput(f.now() - 60 * MINUTE),
  });
  const late = await player.post(
    `/challenges/${first.id}/submit`,
    { flag: f.flag(player, first) },
    { json: true },
  );
  assert.equal(late.status, 403);
  assert.match(late.data().message, /ended/);
  assert.equal(
    (await player.post(`/challenges/${first.id}/hints/0`, { confirm: "yes" }))
      .status,
    403,
  );
  assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM solves").get().n, 0);
  assert.match((await player.get("/dashboard")).text, /has ended/);
  assert.equal(
    (
      await admin.post(
        `/challenges/${first.id}/submit`,
        { flag: f.flag(admin, first) },
        { json: true },
      )
    ).status,
    200,
  );
});

test("the scoreboard freezes for players while admins keep a live view", async (t) => {
  const { f, admin, player, settings } = await setup(t);
  await settings({
    freezeAt: toUtcInput(f.now() - MINUTE),
    announcement: "Hints are half price   until 18:00.",
  });
  await player.post(`/challenges/${first.id}/submit`, {
    flag: f.flag(player, first),
  });
  const board = await f.client().get("/scoreboard");
  assert.match(board.text, /Scoreboard frozen/);
  assert.match(board.text, /<span class="podium-score">0</);
  assert.match((await admin.get("/admin")).text, /<strong>100<\/strong>/);
  assert.match(
    (await player.get("/dashboard")).text,
    /Hints are half price until 18:00\./,
  );
});

test("invalid competition settings are rejected with clear errors", async (t) => {
  const { f, settings } = await setup(t);
  const response = await settings({
    startsAt: toUtcInput(f.now() + 60 * MINUTE),
    endsAt: toUtcInput(f.now()),
    freezeAt: "not-a-date",
  });
  assert.equal(response.status, 400);
  assert.match(response.text, /end time must be after the start/);
  assert.match(response.text, /Scoreboard freeze time must be a valid/);
  assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM settings").get().n, 0);
});

test("TRUST_PROXY accepts safe values and refuses to trust every hop", () => {
  assert.equal(parseTrustProxy(undefined), false);
  assert.equal(parseTrustProxy("false"), false);
  assert.equal(parseTrustProxy("1"), 1);
  assert.equal(parseTrustProxy("loopback"), "loopback");
  assert.equal(parseTrustProxy("10.0.0.0/8,loopback"), "10.0.0.0/8, loopback");
  assert.throws(() => parseTrustProxy("true"), /spoofed/);
  assert.throws(() => parseTrustProxy("everyone"), /TRUST_PROXY/);
});

for (const [trustProxy, separate] of [
  ["loopback", true],
  [false, false],
])
  test(`behind a proxy, rate limits ${separate ? "apply per visitor" : "ignore forwarded IPs"} when TRUST_PROXY is ${trustProxy || "off"}`, async (t) => {
    const f = await fixture(t, { trustProxy });
    const client = f.client();
    await client.get("/register");
    const from = (ip) => ({ headers: { "X-Forwarded-For": ip } });
    for (let i = 0; i < 10; i++)
      await client.post(
        "/register",
        { username: `u${i}`, password: "x" },
        from("203.0.113.1"),
      );
    assert.equal(
      (
        await client.post(
          "/register",
          { username: "u10", password: "x" },
          from("203.0.113.1"),
        )
      ).status,
      429,
    );
    const other = await client.post(
      "/register",
      { username: "u11", password: "x" },
      from("198.51.100.7"),
    );
    assert.equal(other.status === 429, !separate);
  });

test("health check answers without a session, and HTTPS origins send HSTS", async (t) => {
  const f = await fixture(t, { platformUrl: "https://localhost:3000" });
  const health = await fetch(
    `http://127.0.0.1:${f.platform.address().port}/healthz`,
  );
  assert.equal(health.status, 200);
  assert.equal(await health.text(), "ok");
  assert.equal(health.headers.get("set-cookie"), null);
  assert.match(health.headers.get("strict-transport-security"), /max-age=\d+/);
  const plain = await fixture(t);
  assert.equal(
    (await plain.client().get("/")).headers.get("strict-transport-security"),
    null,
  );
});
