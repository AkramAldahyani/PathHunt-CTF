import test from "node:test";
import assert from "node:assert/strict";
import { fixture } from "./helpers.js";
import { challenges } from "../src/platform/challenges.js";
import { signPlayer } from "../src/lib/flags.js";

const first = challenges[0];
const pageFlag = (text) => text.match(/flag\{[a-z0-9_]+\}/)?.[0];

async function players(t) {
  const f = await fixture(t);
  const alice = f.client();
  await alice.register("alice");
  const bob = f.client();
  await bob.register("bob");
  return { f, alice, bob };
}

test("the practice site shows each player their own flags", async (t) => {
  const { f, alice, bob } = await players(t);
  const seen = async (client) =>
    pageFlag(
      await (await f.targetFetch(first.path, {}, f.player(client))).text(),
    );
  assert.equal(await seen(alice), f.flag(alice, first));
  assert.equal(await seen(bob), f.flag(bob, first));
  assert.notEqual(f.flag(alice, first), f.flag(bob, first));
  // Every flag-bearing resource is personal, including non-HTML files.
  const robots = await (
    await f.targetFetch("/robots.txt", {}, f.player(alice))
  ).text();
  assert.equal(pageFlag(robots), f.flag(alice, challenges[3]));
  const header = (
    await f.targetFetch(challenges[5].path, {}, f.player(bob))
  ).headers.get("x-survey-flag");
  assert.equal(header, f.flag(bob, challenges[5]));
});

test("a copied flag is rejected, explained and reported to admins", async (t) => {
  const { f, alice, bob } = await players(t);
  const admin = f.client();
  await admin.register("organizer");
  f.db
    .prepare("UPDATE users SET is_admin = 1 WHERE username = 'organizer'")
    .run();

  const copied = await bob.post(
    `/challenges/${first.id}/submit`,
    { flag: f.flag(alice, first) },
    { json: true },
  );
  assert.equal(copied.status, 422);
  assert.equal(copied.data().correct, false);
  assert.match(copied.data().message, /belongs to another player/);
  const row = f.db
    .prepare("SELECT * FROM submissions WHERE user_id = ?")
    .get(f.player(bob).id);
  assert.equal(row.shared_from, f.player(alice).id);
  assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM solves").get().n, 0);

  const wrong = await bob.post(
    `/challenges/${first.id}/submit`,
    { flag: "flag{html_source_0000000000}" },
    { json: true },
  );
  assert.match(wrong.data().message, /does not match/);
  assert.equal(
    f.db
      .prepare(
        "SELECT COUNT(*) AS n FROM submissions WHERE shared_from IS NOT NULL",
      )
      .get().n,
    1,
  );

  const own = await alice.post(
    `/challenges/${first.id}/submit`,
    { flag: f.flag(alice, first) },
    { json: true },
  );
  assert.equal(own.status, 200);

  const overview = await admin.get("/admin");
  assert.match(
    overview.text,
    />bob<\/a> submitted <a href="\/admin\/players\/\d+">alice<\/a>’s flag for HTML source/,
  );
  const shared = await admin.get("/admin/submissions?result=shared");
  assert.match(shared.text, /Shared flag from alice/);
  assert.equal((shared.text.match(/Shared flag from/g) || []).length, 1);
  const bobPage = await admin.get(`/admin/players/${f.player(bob).id}`);
  assert.match(bobPage.text, /Used shared flags<\/dt><dd>1</);
  const alicePage = await admin.get(`/admin/players/${f.player(alice).id}`);
  assert.match(alicePage.text, /Flags leaked<\/dt><dd>1</);
});

test("the platform link signs a player in to the practice site and strips the token", async (t) => {
  const { f, alice } = await players(t);
  const page = await alice.get(`/challenges/${first.id}`);
  const link = page.text.match(
    /href="(http:\/\/127\.0\.0\.1:\d+\/[^"]+)" target="_blank"/,
  )[1];
  const entry = await fetch(link, { redirect: "manual" });
  assert.equal(entry.status, 303);
  assert.equal(new URL(entry.headers.get("location"), link).search, "");
  const cookie = entry.headers
    .getSetCookie()
    .find((c) => c.startsWith("ph_player="));
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Lax/);
  const opened = await f.targetFetch(
    first.path,
    { headers: { Cookie: cookie.split(";")[0] } },
    null,
  );
  assert.equal(pageFlag(await opened.text()), f.flag(alice, first));
});

test("visitors without a valid identity are turned away without any flag", async (t) => {
  const { f, alice } = await players(t);
  const anonymous = await f.targetFetch(
    first.path,
    { headers: { Accept: "text/html" } },
    null,
  );
  assert.equal(anonymous.status, 401);
  const html = await anonymous.text();
  assert.match(html, /Open it from your dashboard/);
  assert.doesNotMatch(html, /flag\{/);
  const robots = await f.targetFetch("/robots.txt", {}, null);
  assert.equal(robots.status, 401);
  assert.match(await robots.text(), /ph_player cookie/);
  assert.equal(
    (await f.targetFetch("/", {}, null)).status,
    200,
    "the welcome page stays public",
  );

  const player = f.player(alice);
  const later = Date.now() + 60 * 60 * 1000;
  const forged = `ph_player=${signPlayer("some-other-secret", player, "practice", later)}`;
  const wrongPurpose = `ph_player=${signPlayer(f.secret, player, "entry", later)}`;
  const expired = `ph_player=${signPlayer(f.secret, player, "practice", Date.now() - 1000)}`;
  for (const Cookie of [
    forged,
    wrongPurpose,
    expired,
    "ph_player=1.1.99999999999999.short",
  ])
    assert.equal(
      (await f.targetFetch(first.path, { headers: { Cookie } }, null)).status,
      401,
      Cookie,
    );

  for (const token of [
    signPlayer(f.secret, player, "entry", Date.now() - 1000),
    signPlayer(f.secret, player, "practice", later),
    "not-a-token",
  ]) {
    const entry = await f.targetFetch(
      `${first.path}?ph=${encodeURIComponent(token)}`,
      { redirect: "manual" },
      null,
    );
    assert.equal(entry.status, 303);
    assert.equal(
      entry.headers.getSetCookie().length,
      0,
      `no cookie for ${token.slice(0, 20)}`,
    );
  }
});
