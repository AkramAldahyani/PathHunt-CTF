import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { setTimeout as delay } from "node:timers/promises";
import { fixture } from "./helpers.js";
import { challenges } from "../src/platform/challenges.js";
import { createAlerts } from "../src/platform/alerts.js";
import { parseWebhook } from "../src/config.js";

const first = challenges[0];

// A stand-in chat webhook that records what it receives.
async function webhook(t, status = 204) {
  const received = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      received.push({
        path: req.url,
        type: req.headers["content-type"],
        body: JSON.parse(body),
      });
      res.writeHead(status).end();
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return { url: `http://127.0.0.1:${server.address().port}/hook`, received };
}
const waitFor = async (check) => {
  for (let i = 0; i < 100 && !check(); i++) await delay(20);
};

async function cast(t, overrides) {
  const f = await fixture(t, overrides);
  const admin = f.client();
  await admin.register("organizer");
  const alice = f.client();
  await alice.register("alice");
  const bob = f.client();
  await bob.register("bob");
  f.db
    .prepare("UPDATE users SET is_admin = 1 WHERE username = 'organizer'")
    .run();
  const copy = () =>
    bob.post(
      `/challenges/${first.id}/submit`,
      { flag: f.flag(alice, first) },
      { json: true },
    );
  return { f, admin, alice, bob, copy };
}

test("admins get a badge for new flag sharing until they review it", async (t) => {
  const { f, admin, copy } = await cast(t);
  assert.match((await admin.get("/dashboard")).text, /data-count="0"/);
  await copy();

  const page = await admin.get("/dashboard");
  assert.match(page.text, /data-count="1"/);
  assert.match(page.text, /<span class="nav-badge" data-alert-badge>1<\/span>/);
  assert.match(page.text, /1 new flag-sharing alert</);
  const feed = (await admin.get("/admin/alerts.json", { json: true })).data();
  assert.equal(feed.unread, 1);
  assert.deepEqual(
    {
      player: feed.items[0].player,
      owner: feed.items[0].owner,
      challenge: feed.items[0].challenge,
    },
    { player: "bob", owner: "alice", challenge: "HTML source" },
  );

  // A second admin has their own unread count.
  const other = f.client();
  await other.register("second_admin");
  f.db
    .prepare("UPDATE users SET is_admin = 1 WHERE username = 'second_admin'")
    .run();

  const overview = await admin.get("/admin");
  assert.match(overview.text, /chip-danger new-chip">New</);
  assert.equal(
    (await admin.get("/admin/alerts.json", { json: true })).data().unread,
    0,
  );
  assert.match((await admin.get("/dashboard")).text, /data-count="0"/);
  assert.equal(
    (await other.get("/admin/alerts.json", { json: true })).data().unread,
    1,
  );
  await other.get("/admin/submissions?result=shared");
  assert.equal(
    (await other.get("/admin/alerts.json", { json: true })).data().unread,
    0,
  );
});

test("only admins can read the alert feed, and players never see a badge", async (t) => {
  const { f, alice, copy } = await cast(t);
  await copy();
  assert.equal(
    (await alice.get("/admin/alerts.json", { json: true })).status,
    404,
  );
  assert.equal(
    (await f.client().get("/admin/alerts.json", { json: true })).status,
    401,
  );
  assert.doesNotMatch(
    (await alice.get("/dashboard")).text,
    /data-admin-alerts|toast-region/,
  );
});

test("a chat webhook gets one alert per incident, without the flag", async (t) => {
  const hook = await webhook(t);
  const { f, alice, copy } = await cast(t, { alertWebhookUrl: hook.url });
  await copy();
  await copy();
  await waitFor(() => hook.received.length >= 1);
  await delay(100);
  assert.equal(
    hook.received.length,
    1,
    "retries of the same copied flag alert once",
  );
  const { body, type } = hook.received[0];
  assert.equal(type, "application/json");
  assert.match(
    body.content,
    /`bob` submitted `alice`'s flag for "HTML source"/,
  );
  assert.equal(
    body.text,
    body.content,
    "Slack reads text, Discord reads content",
  );
  assert.equal(body.event.type, "flag_shared");
  assert.match(body.event.review, /\/admin\/submissions\?result=shared$/);
  assert.ok(
    !JSON.stringify(body).includes(f.flag(alice, first)),
    "never sends the flag",
  );
});

test("admins can send a test alert and see when delivery fails", async (t) => {
  const hook = await webhook(t);
  const { admin } = await cast(t, { alertWebhookUrl: hook.url });
  const settings = await admin.get("/admin/settings");
  assert.match(
    settings.text,
    /On, sending to <strong>127\.0\.0\.1:\d+<\/strong>/,
  );
  assert.doesNotMatch(
    settings.text,
    /\/hook/,
    "the webhook address stays secret",
  );
  const sent = await admin.post("/admin/alerts/test");
  assert.match(sent.headers.get("location"), /done=alert-sent/);
  await waitFor(() => hook.received.length === 1);
  assert.match(hook.received[0].body.content, /alerts are working/);

  const broken = await webhook(t, 500);
  const failing = await cast(t, { alertWebhookUrl: broken.url });
  const result = await failing.admin.post("/admin/alerts/test");
  assert.match(result.headers.get("location"), /alert=failed/);
  assert.match(
    (await failing.admin.get(result.headers.get("location"))).text,
    /could not be delivered/,
  );
});

test("without a webhook, the settings page explains how to add one", async (t) => {
  const { admin } = await cast(t);
  const settings = await admin.get("/admin/settings");
  assert.match(settings.text, /alert-state is-off/);
  assert.match(settings.text, /ALERT_WEBHOOK_URL/);
  assert.doesNotMatch(settings.text, /Send test alert/);
});

test("webhook alerts are throttled and the URL must be HTTPS", async () => {
  let calls = 0;
  const alerts = createAlerts({
    config: {
      alertWebhookUrl: "https://chat.example/hook",
      platformUrl: "https://ph.example",
    },
    now: () => 1_000_000,
    send: async () => {
      calls += 1;
      return { ok: true };
    },
  });
  for (let i = 0; i < 25; i++)
    await alerts.flagShared({ player: `p${i}`, owner: "o", challenge: "c" });
  assert.equal(calls, 20, "at most 20 chat alerts per minute");
  assert.equal(alerts.host, "chat.example");

  assert.equal(parseWebhook(""), "");
  assert.equal(
    parseWebhook("https://discord.com/api/webhooks/1/x"),
    "https://discord.com/api/webhooks/1/x",
  );
  assert.equal(
    parseWebhook("http://127.0.0.1:9000/hook"),
    "http://127.0.0.1:9000/hook",
  );
  assert.throws(() => parseWebhook("http://chat.example/hook"), /https/);
  assert.throws(() => parseWebhook("not a url"), /full URL/);
});
