import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { instanceSecret } from "../src/lib/flags.js";
import { DatabaseSync } from "node:sqlite";
import { openDatabase, progress, standings } from "../src/platform/db.js";
import { startServers } from "../server.js";

test("schema, progress and installation key survive database reopen", (t) => {
  const dataDir = mkdtempSync(path.join(tmpdir(), "pathhunt-persist-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));
  const secret = instanceSecret({ dataDir });
  assert.match(secret, /^[a-f0-9]{64}$/);
  assert.equal(instanceSecret({ dataDir }), secret);
  assert.equal(
    instanceSecret({ dataDir, secret: "environment-override" }),
    "environment-override",
  );
  assert.equal(
    readFileSync(path.join(dataDir, "instance.key"), "utf8"),
    secret,
  );
  const file = path.join(dataDir, "pathhunt.db");
  let db = openDatabase(file);
  db.prepare(
    "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
  ).run("saved", "not-a-login-hash", 1);
  db.prepare("INSERT INTO solves VALUES (?, ?, ?, ?)").run(1, "1", 100, 2);
  db.prepare("UPDATE users SET last_seen_at = 4 WHERE id = 1").run();
  db.prepare("INSERT INTO hint_unlocks VALUES (?, ?, ?, ?, ?)").run(
    1,
    "1",
    0,
    10,
    3,
  );
  db.close();
  db = openDatabase(file);
  try {
    assert.equal(db.prepare("PRAGMA user_version").get().user_version, 5);
    assert.equal(progress(db, 1).score, 90);
    assert.equal(
      db.prepare("SELECT last_seen_at FROM users WHERE id = 1").get()
        .last_seen_at,
      4,
    );
    assert.equal(progress(db, 1).solves.has("1"), true);
    assert.equal(
      db.prepare("SELECT username FROM users").get().username,
      "saved",
    );
  } finally {
    db.close();
  }
});

test("a version 1 database from an earlier install upgrades to the current schema", (t) => {
  const dataDir = mkdtempSync(path.join(tmpdir(), "pathhunt-migrate-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));
  const file = path.join(dataDir, "pathhunt.db");
  // Build the original v1 schema by hand, as an existing install would have it.
  const old = new DatabaseSync(file);
  old.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
    CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      csrf_token TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
    CREATE TABLE solves (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, challenge_id TEXT NOT NULL,
      points_awarded INTEGER NOT NULL, solved_at INTEGER NOT NULL, PRIMARY KEY(user_id, challenge_id));
    CREATE TABLE hint_unlocks (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, challenge_id TEXT NOT NULL,
      hint_index INTEGER NOT NULL, cost INTEGER NOT NULL, unlocked_at INTEGER NOT NULL, PRIMARY KEY(user_id, challenge_id, hint_index));
    CREATE TABLE submissions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      challenge_id TEXT, correct INTEGER NOT NULL, submitted_at INTEGER NOT NULL);
    INSERT INTO users (username, password_hash, created_at) VALUES ('veteran', 'hash', 1);
    INSERT INTO solves VALUES (1, '1', 100, 2);
    PRAGMA user_version = 1;
  `);
  old.close();
  const db = openDatabase(file);
  try {
    assert.equal(db.prepare("PRAGMA user_version").get().user_version, 5);
    assert.equal(
      db.prepare("SELECT banned_at FROM users").get().banned_at,
      null,
    );
    assert.equal(
      db.prepare("SELECT last_seen_at FROM users").get().last_seen_at,
      null,
    );
    assert.equal(standings(db)[0].score, 100);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM settings").get().n, 0);
    assert.ok(
      db
        .prepare("PRAGMA table_info(submissions)")
        .all()
        .some((c) => c.name === "shared_from"),
    );
    assert.equal(
      db.prepare("SELECT alerts_seen_id FROM users").get().alerts_seen_id,
      0,
    );
  } finally {
    db.close();
  }
});

test("entry point starts and stops both apps with a persistent database on port zero", async (t) => {
  const dataDir = mkdtempSync(path.join(tmpdir(), "pathhunt-startup-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));
  const config = {
    ...loadConfig({ PLATFORM_PORT: "0", CHALLENGE_PORT: "0" }),
    dataDir,
  };
  const running = await startServers(config);
  try {
    const platform = await fetch(
      `http://localhost:${running.platform.address().port}/`,
    );
    const target = await fetch(
      `http://127.0.0.1:${running.target.address().port}/`,
    );
    assert.equal(platform.status, 200);
    assert.equal(target.status, 200);
    assert.match(await platform.text(), /There’s more/);
    assert.match(await target.text(), /practice site/);
  } finally {
    await running.close();
  }
});
