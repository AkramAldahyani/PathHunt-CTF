import test from "node:test";
import assert from "node:assert/strict";
import { fixture } from "./helpers.js";
import { challenges } from "../src/platform/challenges.js";
import {
  analytics,
  monitoringFilters,
  activityReport,
  auditReport,
  toCsv,
} from "../src/platform/monitoring.js";
import { getSettings } from "../src/platform/settings.js";

async function setup(t, overrides) {
  const f = await fixture(t, overrides);
  const admin = f.client();
  await admin.register("organizer");
  f.db
    .prepare("UPDATE users SET is_admin = 1 WHERE username = 'organizer'")
    .run();
  await admin.get("/admin/settings");
  const player = f.client();
  await player.register("player1");
  return { f, admin, player, pid: f.player(player).id };
}

test("monitoring reports and CSV downloads are admin-only and never expose credentials", async (t) => {
  const { f, admin, player, pid } = await setup(t);
  const anonymous = f.client();
  for (const page of ["analytics", "activity", "audit"])
    for (const suffix of ["", ".csv"]) {
      const url = `/admin/${page}${suffix}`;
      assert.equal((await anonymous.get(url)).status, 303);
      assert.equal((await player.get(url)).status, 404);
      const response = await admin.get(url);
      assert.equal(response.status, 200);
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert.doesNotMatch(
        response.text,
        /scrypt\$|token_hash|password_hash|flag\{/,
      );
      if (suffix)
        assert.match(response.headers.get("content-disposition"), /attachment/);
    }
  const session = f.db
    .prepare("SELECT * FROM sessions WHERE user_id = ?")
    .get(pid);
  const detail = await admin.get(`/admin/players/${pid}`);
  assert.match(detail.text, /1 unexpired sign-in sessions/);
  assert.ok(!detail.text.includes(session.token_hash));
  assert.ok(!detail.text.includes(session.csrf_token));
});

test("analytics respects the time range, includes suspended history and excludes admin testing", async (t) => {
  const { f, admin, player, pid } = await setup(t);
  const first = challenges[0];
  await player.post(`/challenges/${first.id}/submit`, { flag: "wrong" });
  await player.post(`/challenges/${first.id}/submit`, {
    flag: f.flag(player, first),
  });
  await player.post(`/challenges/${challenges[1].id}/hints/0`, {
    confirm: "yes",
  });
  await admin.post(`/challenges/${first.id}/submit`, {
    flag: f.flag(admin, first),
  });
  f.db
    .prepare(
      "INSERT INTO submissions (user_id, challenge_id, correct, submitted_at) VALUES (?, ?, 0, ?)",
    )
    .run(pid, first.id, f.now() - 2 * 86400000);
  let report = analytics(f.db, monitoringFilters({}, f.now()), challenges);
  assert.equal(report.stats.attempts, 2);
  assert.equal(report.stats.correct, 1);
  assert.equal(report.stats.captures, 1);
  assert.equal(report.stats.hints, 1);
  assert.equal(report.stats.active, 1);
  assert.equal(
    report.buckets.reduce((sum, b) => sum + b.attempts, 0),
    2,
  );
  assert.equal(report.challenges[0].participants, 1);
  assert.equal(report.challenges[0].captures, 1);
  await admin.post(`/admin/players/${pid}/suspend`);
  report = analytics(
    f.db,
    monitoringFilters({ range: "7d" }, f.now()),
    challenges,
  );
  assert.equal(report.stats.attempts, 3);
  assert.equal(report.stats.active, 0);
  assert.equal(report.stats.sessions, 0);
  assert.equal(report.buckets.length, 7);
});

test("last active follows page visits, is throttled, and ignores background polls", async (t) => {
  const { f, player, pid } = await setup(t);
  const seen = () =>
    f.db.prepare("SELECT last_seen_at FROM users WHERE id = ?").get(pid)
      .last_seen_at;
  const initial = seen();
  f.advance(30000);
  await player.get("/dashboard");
  assert.equal(seen(), initial);
  f.advance(60000);
  await player.get("/api/progress");
  assert.equal(seen(), initial);
  await player.get("/dashboard");
  assert.equal(seen(), f.now());
  f.advance(6 * 60000);
  assert.equal(
    analytics(f.db, monitoringFilters({}, f.now()), challenges).stats.active,
    0,
  );
});

test("forced sign-out revokes every platform session, preserves progress, requires CSRF, and is audited", async (t) => {
  const { f, admin, player, pid } = await setup(t);
  const second = f.client();
  await second.login("player1");
  await player.post(`/challenges/${challenges[0].id}/submit`, {
    flag: f.flag(player, challenges[0]),
  });
  assert.equal(
    (await player.post(`/admin/players/${pid}/signout`)).status,
    404,
  );
  assert.equal(
    (await admin.post(`/admin/players/${pid}/signout`, {}, { csrf: false }))
      .status,
    403,
  );
  assert.equal((await admin.post(`/admin/players/${pid}/signout`)).status, 303);
  assert.equal((await player.get("/dashboard")).status, 303);
  assert.equal((await second.get("/dashboard")).status, 303);
  assert.equal(
    f.db.prepare("SELECT COUNT(*) AS n FROM solves WHERE user_id = ?").get(pid)
      .n,
    1,
  );
  assert.equal(
    f.db
      .prepare("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?")
      .get(pid).n,
    0,
  );
  assert.match(
    f.db.prepare("SELECT detail FROM admin_log WHERE action = 'sign out'").get()
      .detail,
    /2 platform sessions/,
  );
  const self = await admin.post(`/admin/players/${f.player(admin).id}/signout`);
  assert.match(self.headers.get("location"), /error=self/);
  assert.equal((await player.login("player1")).status, 303);
});

test("pause blocks core and lab submissions and hints, persists, and resumes without losing progress", async (t) => {
  const { f, admin, player } = await setup(t, {
    labUrl: "http://127.0.0.1:3001",
    lab: [{ id: "lab:one", key: "one", title: "Lab test", points: 100 }],
  });
  const settings = {
    registrationOpen: "1",
    startsAt: "",
    endsAt: "",
    freezeAt: "",
    announcement: "",
  };
  assert.equal(
    (
      await admin.post(
        "/admin/settings",
        { ...settings, submissionsPaused: "1" },
        { csrf: false },
      )
    ).status,
    403,
  );
  await admin.post("/admin/settings", { ...settings, submissionsPaused: "1" });
  assert.equal(getSettings(f.db).submissionsPaused, true);
  for (const path of [
    "/challenges/1/submit",
    "/CHALLENGES/1/SUBMIT/",
    "/challenges/1/hints/0",
    "/challenges/1/hints/0/confirm",
    "/lab/one/submit",
    "/LAB/one/SUBMIT/",
  ]) {
    const response = await player.post(
      path,
      { flag: f.flag(player, challenges[0]), confirm: "yes" },
      { json: true },
    );
    assert.equal(response.status, 403, path);
    assert.match(response.data().message, /paused/);
  }
  assert.equal(
    f.db.prepare("SELECT COUNT(*) AS n FROM submissions").get().n,
    0,
  );
  assert.equal(
    f.db.prepare("SELECT COUNT(*) AS n FROM hint_unlocks").get().n,
    0,
  );
  assert.match((await player.get("/dashboard")).text, /Submissions paused/);
  assert.equal((await player.get("/challenges/1")).status, 200);
  assert.equal(
    (
      await admin.post(
        "/challenges/1/submit",
        { flag: f.flag(admin, challenges[0]) },
        { json: true },
      )
    ).status,
    200,
  );
  await admin.post("/admin/settings", settings);
  assert.equal(getSettings(f.db).submissionsPaused, false);
  assert.equal(
    (
      await player.post(
        "/challenges/1/submit",
        { flag: f.flag(player, challenges[0]) },
        { json: true },
      )
    ).status,
    200,
  );
  assert.match(
    (await admin.get("/admin/audit?q=submissionsPaused")).text,
    /submissionsPaused/,
  );
});

test("activity and audit filters paginate in stable order and CSV neutralizes formulas", async (t) => {
  const { f, admin, pid } = await setup(t);
  const add = f.db.prepare(
    "INSERT INTO submissions (user_id, challenge_id, correct, submitted_at) VALUES (?, '1', 0, ?)",
  );
  for (let i = 0; i < 65; i++) add.run(pid, f.now());
  const filters = monitoringFilters(
    { q: "PLAYER1", kind: "incorrect" },
    f.now(),
  );
  const first = activityReport(f.db, filters);
  const second = activityReport(f.db, { ...filters, page: 2 });
  assert.equal(first.total, 65);
  assert.equal(first.rows.length, 50);
  assert.equal(second.rows.length, 15);
  assert.equal(
    new Set([...first.rows, ...second.rows].map((r) => r.event_id)).size,
    65,
  );
  assert.equal(activityReport(f.db, { ...filters, q: "' OR 1=1 --" }).total, 0);
  f.db
    .prepare(
      "INSERT INTO admin_log (admin_id, action, detail, created_at) VALUES (?, 'test', ?, ?)",
    )
    .run(
      f.player(admin).id,
      '=HYPERLINK("https://example.com") <script>alert(1)</script>',
      f.now(),
    );
  const log = auditReport(f.db, monitoringFilters({ q: "hyperlink" }, f.now()));
  assert.equal(log.total, 1);
  const page = await admin.get("/admin/audit?q=hyperlink");
  assert.ok(page.text.includes("&lt;script&gt;"));
  assert.ok(!page.text.includes("<script>alert(1)</script>"));
  const exported = await admin.get("/admin/audit.csv?q=hyperlink");
  assert.ok(exported.text.includes("\"'=HYPERLINK"));
  assert.equal(
    toCsv([["=1+1", 'a,"b', "\n@sum(1)", -3]]),
    '"\'=1+1","a,""b","\'\n@sum(1)","-3"\r\n',
  );
  assert.equal(
    monitoringFilters({ range: "bad", page: "-1", q: [] }, f.now()).page,
    1,
  );
});
