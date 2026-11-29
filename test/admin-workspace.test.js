import test from "node:test";
import assert from "node:assert/strict";
import { fixture } from "./helpers.js";
import { toUtcInput } from "../src/platform/settings.js";

async function setup(t, overrides = {}) {
  const f = await fixture(t, overrides);
  const admin = f.client();
  await admin.register("organizer");
  f.db
    .prepare("UPDATE users SET is_admin = 1 WHERE username = 'organizer'")
    .run();
  await admin.get("/admin");
  return { f, admin };
}

test("sign-in routes admins to their workspace and players to their dashboard", async (t) => {
  const { f, admin } = await setup(t);
  await admin.post("/logout");
  const signedIn = await admin.login("organizer");
  assert.equal(signedIn.status, 303);
  assert.equal(signedIn.headers.get("location"), "/admin");
  for (const route of ["/login", "/register"])
    assert.equal((await admin.get(route)).headers.get("location"), "/admin");
  const player = f.client();
  assert.equal(
    (await player.register("player1")).headers.get("location"),
    "/dashboard",
  );
  assert.equal(
    (await player.get("/login")).headers.get("location"),
    "/dashboard",
  );
  await player.post("/logout");
  assert.equal(
    (await player.login("player1")).headers.get("location"),
    "/dashboard",
  );
});

test("admin pages share a dedicated workspace with scoreboard, player-view access, and protected logout", async (t) => {
  const { f, admin } = await setup(t);
  for (const path of [
    "/admin",
    "/admin/scoreboard",
    "/admin/analytics",
    "/admin/activity",
    "/admin/players",
    "/admin/submissions",
    "/admin/audit",
    "/admin/settings",
  ]) {
    const page = await admin.get(path);
    assert.equal(page.status, 200, path);
    assert.match(page.text, /<body class="tone-admin">/);
    assert.doesNotMatch(
      page.text,
      /class="main-nav"|class="site-footer"|class="segmented admin-tabs"/,
    );
    assert.match(page.text, /href="\/admin\/scoreboard"/);
    assert.match(page.text, /href="\/dashboard" data-player-view/);
    assert.match(page.text, /aria-controls="admin-navigation-panel"/);
    assert.match(page.text, /data-admin-alerts/);
    assert.match(page.text, new RegExp(`href="${path}" aria-current="page"`));
    assert.match(
      page.text,
      /<form method="post" action="\/logout"><input type="hidden" name="_csrf"/,
    );
  }
  const playerView = await admin.get("/dashboard");
  assert.match(playerView.text, /Your admin permissions remain active/);
  assert.match(playerView.text, /Back to admin/);
  const player = f.client();
  await player.register("player1");
  assert.doesNotMatch(
    (await player.get("/dashboard")).text,
    /Back to admin|admin-workspace/,
  );
  assert.equal((await admin.post("/logout", {}, { csrf: false })).status, 403);
  assert.equal((await admin.post("/logout")).status, 303);
  assert.equal((await admin.get("/admin")).status, 303);
});

test("admin scoreboard stays live during a public freeze and excludes hidden accounts", async (t) => {
  const { f, admin } = await setup(t);
  const player = f.client();
  const banned = f.client();
  await player.register("player1");
  await banned.register("suspended1");
  f.db
    .prepare("UPDATE users SET banned_at = ? WHERE username = 'suspended1'")
    .run(f.now());
  const solve = f.db.prepare(
    "INSERT INTO solves (user_id, challenge_id, points_awarded, solved_at) VALUES (?, '1', ?, ?)",
  );
  solve.run(f.player(player).id, 100, f.now());
  solve.run(f.player(banned).id, 500, f.now());
  solve.run(f.player(admin).id, 1000, f.now());
  await admin.post("/admin/settings", {
    registrationOpen: "1",
    startsAt: "",
    endsAt: "",
    freezeAt: toUtcInput(f.now() - 60000),
    announcement: "",
  });
  const live = await admin.get("/admin/scoreboard");
  assert.match(live.text, /These admin standings remain live/);
  assert.match(live.text, /<span class="podium-score">100<small>/);
  assert.match(
    live.text,
    new RegExp(`href="/admin/players/${f.player(player).id}"`),
  );
  assert.doesNotMatch(live.text, /href="\/admin\/players\/1"|suspended1/);
  const publicView = await f.client().get("/scoreboard");
  assert.match(publicView.text, /Scoreboard frozen/);
  assert.match(publicView.text, /<span class="podium-score">0<small>/);
  assert.equal((await player.get("/admin/scoreboard")).status, 404);
  assert.equal((await f.client().get("/admin/scoreboard")).status, 303);
});

test("admin scoreboard switches tracks and handles empty standings", async (t) => {
  const { f, admin } = await setup(t, { labUrl: "http://127.0.0.1:3001" });
  const empty = await admin.get("/admin/scoreboard");
  assert.match(empty.text, /No ranked players yet/);
  const player = f.client();
  await player.register("player1");
  const insert = f.db.prepare(
    "INSERT INTO solves (user_id, challenge_id, points_awarded, solved_at) VALUES (?, ?, ?, ?)",
  );
  insert.run(f.player(player).id, "1", 100, f.now());
  insert.run(f.player(player).id, "lab:example", 400, f.now());
  const core = await admin.get("/admin/scoreboard");
  assert.match(core.text, /<span class="podium-score">100<small>/);
  const lab = await admin.get("/admin/scoreboard?track=lab");
  assert.match(lab.text, /<span class="podium-score">400<small>/);
  assert.match(
    lab.text,
    /href="\/admin\/scoreboard\?track=lab" aria-current="page"/,
  );
  assert.match(lab.text, /href="\/scoreboard\?track=lab"/);
  const fallback = await admin.get("/admin/scoreboard?track=invalid");
  assert.match(fallback.text, /Live core standings/);
});

test("lab scoreboard is unavailable when the lab is disabled", async (t) => {
  const { admin } = await setup(t);
  const page = await admin.get("/admin/scoreboard?track=lab");
  assert.match(page.text, /Live core standings/);
  assert.doesNotMatch(page.text, /Scoreboard track|Juice Shop lab/);
});
