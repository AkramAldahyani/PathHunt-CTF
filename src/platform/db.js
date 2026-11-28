import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import path from "node:path";

const SCHEMA_VERSION = 5;

export function openDatabase(filename) {
  if (filename !== ":memory:")
    mkdirSync(path.dirname(filename), { recursive: true });
  const db = new DatabaseSync(filename);
  db.exec(
    "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;",
  );
  const version = db.prepare("PRAGMA user_version").get().user_version;
  if (version > SCHEMA_VERSION) {
    db.close();
    throw new Error("Database version is newer than this application.");
  }
  if (version < 1)
    db.exec(`
    BEGIN IMMEDIATE;
    CREATE TABLE users (
      id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
    );
    CREATE TABLE sessions (
      token_hash TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      csrf_token TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
    );
    CREATE INDEX sessions_expiry ON sessions(expires_at);
    CREATE TABLE solves (
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, challenge_id TEXT NOT NULL,
      points_awarded INTEGER NOT NULL, solved_at INTEGER NOT NULL, PRIMARY KEY(user_id, challenge_id)
    );
    CREATE TABLE hint_unlocks (
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, challenge_id TEXT NOT NULL,
      hint_index INTEGER NOT NULL, cost INTEGER NOT NULL, unlocked_at INTEGER NOT NULL,
      PRIMARY KEY(user_id, challenge_id, hint_index)
    );
    CREATE TABLE submissions (
      id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      challenge_id TEXT, correct INTEGER NOT NULL, submitted_at INTEGER NOT NULL
    );
    CREATE INDEX submissions_window ON submissions(user_id, submitted_at);
    PRAGMA user_version = 1;
    COMMIT;
  `);
  if (version < 2)
    db.exec(`
    BEGIN IMMEDIATE;
    ALTER TABLE users ADD COLUMN banned_at INTEGER;
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE admin_log (
      id INTEGER PRIMARY KEY, admin_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      action TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL
    );
    CREATE INDEX solves_by_challenge ON solves(challenge_id, solved_at);
    CREATE INDEX submissions_by_time ON submissions(submitted_at);
    PRAGMA user_version = 2;
    COMMIT;
  `);
  if (version < 3)
    db.exec(`
    BEGIN IMMEDIATE;
    ALTER TABLE submissions ADD COLUMN shared_from INTEGER REFERENCES users(id) ON DELETE SET NULL;
    CREATE INDEX submissions_shared ON submissions(shared_from) WHERE shared_from IS NOT NULL;
    PRAGMA user_version = 3;
    COMMIT;
  `);
  if (version < 4)
    db.exec(`
    BEGIN IMMEDIATE;
    ALTER TABLE users ADD COLUMN alerts_seen_id INTEGER NOT NULL DEFAULT 0;
    PRAGMA user_version = 4;
    COMMIT;
  `);
  if (version < 5)
    db.exec(`
    BEGIN IMMEDIATE;
    ALTER TABLE users ADD COLUMN last_seen_at INTEGER;
    CREATE INDEX users_last_seen ON users(last_seen_at);
    CREATE INDEX admin_log_by_time ON admin_log(created_at);
    CREATE INDEX sessions_by_user ON sessions(user_id, expires_at);
    PRAGMA user_version = 5;
    COMMIT;
  `);
  return db;
}

export function progress(db, userId, track = "core") {
  const match = track === "lab" ? "LIKE" : "NOT LIKE";
  const solves = db
    .prepare(
      `SELECT * FROM solves WHERE user_id = ? AND challenge_id ${match} 'lab:%'`,
    )
    .all(userId);
  const hints = db
    .prepare(
      `SELECT * FROM hint_unlocks WHERE user_id = ? AND challenge_id ${match} 'lab:%'`,
    )
    .all(userId);
  return {
    solves: new Set(solves.map((row) => row.challenge_id)),
    // Challenge id -> solve row, for points awarded and capture time.
    captures: new Map(solves.map((row) => [row.challenge_id, row])),
    hints,
    score:
      solves.reduce((sum, row) => sum + row.points_awarded, 0) -
      hints.reduce((sum, row) => sum + row.cost, 0),
  };
}

// Ranked players. By default admins and suspended players are left out, so
// organizers can test without appearing on the board. `until` freezes the
// board: only solves and hints up to that time count.
export function standings(
  db,
  track = "core",
  { until = null, includeHidden = false } = {},
) {
  const match = track === "lab" ? "LIKE" : "NOT LIKE";
  const cutoff = until === null ? "" : "AND solved_at <= :until";
  const hintCutoff = until === null ? "" : "AND unlocked_at <= :until";
  const visible = includeHidden
    ? ""
    : "WHERE u.is_admin = 0 AND u.banned_at IS NULL";
  return db
    .prepare(
      `SELECT u.id, u.username, u.is_admin, u.banned_at,
    COALESCE(s.points, 0) - COALESCE(h.cost, 0) AS score,
    COALESCE(s.captured, 0) AS captured, s.last_solve
    FROM users u
    LEFT JOIN (SELECT user_id, SUM(points_awarded) AS points, COUNT(*) AS captured, MAX(solved_at) AS last_solve
      FROM solves WHERE challenge_id ${match} 'lab:%' ${cutoff} GROUP BY user_id) s ON s.user_id = u.id
    LEFT JOIN (SELECT user_id, SUM(cost) AS cost FROM hint_unlocks WHERE challenge_id ${match} 'lab:%' ${hintCutoff} GROUP BY user_id) h ON h.user_id = u.id
    ${visible}
    ORDER BY score DESC, (s.last_solve IS NULL) ASC, s.last_solve ASC, u.created_at ASC, u.id ASC`,
    )
    .all(until === null ? {} : { until });
}

export function logAdminAction(db, adminId, action, detail, at) {
  db.prepare(
    "INSERT INTO admin_log (admin_id, action, detail, created_at) VALUES (?, ?, ?, ?)",
  ).run(adminId, action, detail, at);
}
