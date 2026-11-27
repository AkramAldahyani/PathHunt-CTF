import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  labFlag,
  importLab,
  loadLab,
  validateLabUrl,
} from "../src/platform/lab.js";
import { fixture } from "./helpers.js";
import { progress } from "../src/platform/db.js";

test("Juice Shop flag compatibility matches a published HMAC-SHA1 vector", () => {
  assert.equal(
    labFlag("Jefe", "what do ya want for nothing?"),
    "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
  );
});
test("lab imports challenge metadata without credentials or solutions", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "pathhunt-lab-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const config = {
    dataDir: dir,
    platformUrl: "http://localhost:3000",
    labUrl: "http://127.0.0.1:3001",
    labKey: "private-ctf-key",
  };
  const count = await importLab(config, async (url) => {
    assert.equal(url, "http://127.0.0.1:3001/api/Challenges");
    return new Response(
      JSON.stringify({
        data: [
          {
            key: "testChallenge",
            name: "A test",
            description: "<b>A description</b>",
            category: "Test",
            difficulty: 2,
            flag: "not-imported",
            solved: true,
          },
        ],
      }),
    );
  });
  assert.equal(count, 1);
  assert.doesNotMatch(
    readFileSync(path.join(dir, "lab-challenges.json"), "utf8"),
    /not-imported|private-ctf-key|solved/,
  );
  assert.deepEqual(loadLab(config)[0], {
    id: "lab:testChallenge",
    key: "testChallenge",
    title: "A test",
    briefing: "A description",
    category: "Test",
    points: 200,
  });
  assert.throws(
    () => validateLabUrl("https://example.com", config.platformUrl),
    /loopback/,
  );
  assert.throws(
    () => validateLabUrl("http://localhost:3001", config.platformUrl),
    /different hostname/,
  );
  assert.throws(() => loadLab({ ...config, labKey: "" }), /LAB_CTF_KEY/);
  await assert.rejects(
    importLab(
      config,
      async () => new Response(JSON.stringify({ data: [{ name: "bad" }] })),
    ),
    /Invalid/,
  );
});
test("optional lab verifies codes separately and does not leak its CTF key", async (t) => {
  const item = {
    id: "lab:testChallenge",
    key: "testChallenge",
    title: "A test",
    briefing: "Investigate this target.",
    category: "Test",
    points: 200,
  };
  const f = await fixture(t, {
    labUrl: "http://127.0.0.1:3001",
    labKey: "shared-key",
    lab: [item],
  });
  const user = f.client();
  await user.register();
  const page = await user.get("/lab");
  assert.equal(page.status, 200);
  assert.doesNotMatch(page.text, /shared-key/);
  assert.ok(!page.text.includes(labFlag("shared-key", "A test")));
  assert.equal(
    (await user.post("/lab/testChallenge/submit", { flag: "wrong" })).status,
    422,
  );
  for (let i = 0; i < 2; i++)
    assert.equal(
      (
        await user.post("/lab/testChallenge/submit", {
          flag: labFlag("shared-key", "A test"),
        })
      ).status,
      303,
    );
  assert.equal(progress(f.db, 1).score, 0);
  assert.equal(progress(f.db, 1, "lab").score, 200);
  assert.equal((await user.get("/challenges/2")).status, 403);
});
test("lab is absent by default", async (t) => {
  const f = await fixture(t);
  assert.equal((await f.client().get("/lab")).status, 404);
});
