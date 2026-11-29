import { Router } from "express";
import { challenges } from "../challenges.js";
import { progress, standings, logAdminAction } from "../db.js";
import { mountMonitoring } from "./monitoring.js";
import {
  getSettings,
  saveSettings,
  parseUtcInput,
  competitionPhase,
  frozenAt,
} from "../settings.js";
import {
  adminOverview,
  adminPlayers,
  adminPlayer,
  adminSubmissions,
  adminSettings,
  adminScoreboard,
} from "../views/admin.js";

const NOTICES = {
  suspended: "Player suspended and signed out.",
  restored: "Player restored. They can sign in again.",
  reset: "Player progress reset.",
  promoted: "Player is now an admin.",
  demoted: "Admin access removed.",
  deleted: "Account deleted.",
  saved: "Settings saved.",
  "signed-out": "All platform sessions ended. The player can sign in again.",
  "alert-sent": "Test alert sent. Check your chat channel.",
};

export function adminRoutes({
  alerts,
  db,
  now,
  lab = [],
  requireUser,
  requireAdmin,
  context,
  send,
  fail,
}) {
  const router = Router();
  router.use("/admin", requireUser, requireAdmin);
  const titleOf = (id) =>
    challenges.find((c) => c.id === id)?.title ||
    lab.find((c) => c.id === id)?.title ||
    id ||
    "Unknown";
  const notice = (req) => NOTICES[req.query.done] || "";
  mountMonitoring(router, {
    db,
    now,
    catalogue: [...challenges, ...lab],
    titleOf,
    context,
    send,
  });
  router.get("/admin/scoreboard", (req, res) => {
    const viewContext = context(res);
    const track = viewContext.lab && req.query.track === "lab" ? "lab" : "core";
    send(
      res,
      adminScoreboard(viewContext, {
        rows: standings(db, track),
        track,
        frozenUntil: frozenAt(res.locals.settings, now()),
        updatedAt: now(),
      }),
    );
  });
  const log = (res, action, detail) =>
    logAdminAction(db, res.locals.user.id, action, detail, now());
  const latestSharedId = () =>
    db
      .prepare(
        "SELECT MAX(id) AS id FROM submissions WHERE shared_from IS NOT NULL",
      )
      .get().id || 0;
  // Reviewing incidents clears this admin's alert badge.
  const markAlertsSeen = (res) => {
    const before = res.locals.user.alerts_seen_id ?? 0;
    const latest = latestSharedId();
    if (latest > before) {
      db.prepare("UPDATE users SET alerts_seen_id = ? WHERE id = ?").run(
        latest,
        res.locals.user.id,
      );
      res.locals.user.alerts_seen_id = latest;
    }
    return before;
  };

  // Polled by open admin pages for live notifications. Read-only.
  router.get("/admin/alerts.json", (req, res) => {
    const seen = res.locals.user.alerts_seen_id ?? 0;
    const items = db
      .prepare(
        `SELECT s.id, s.submitted_at, s.challenge_id, u.username AS player, o.username AS owner
         FROM submissions s JOIN users u ON u.id = s.user_id LEFT JOIN users o ON o.id = s.shared_from
         WHERE s.shared_from IS NOT NULL AND s.id > ? ORDER BY s.id DESC LIMIT 5`,
      )
      .all(seen)
      .map((row) => ({
        id: row.id,
        player: row.player,
        owner: row.owner || "another player",
        challenge: titleOf(row.challenge_id),
        at: row.submitted_at,
      }));
    res.json({
      unread: db
        .prepare(
          "SELECT COUNT(*) AS n FROM submissions WHERE shared_from IS NOT NULL AND id > ?",
        )
        .get(seen).n,
      items,
      review: "/admin/submissions?result=shared",
    });
  });

  router.post("/admin/alerts/test", async (req, res) => {
    const result = await alerts.test(res.locals.user.username);
    log(res, "test alert", result.sent ? "Delivered" : "Failed");
    res.redirect(
      303,
      result.sent
        ? "/admin/settings?done=alert-sent"
        : "/admin/settings?alert=failed",
    );
  });

  router.get("/admin", (req, res) => {
    const t = now();
    const newSince = markAlertsSeen(res);
    const count = (sql, ...args) => db.prepare(sql).get(...args).n;
    const solvesBy = Object.fromEntries(
      db
        .prepare(
          `SELECT s.challenge_id AS id, COUNT(*) AS n FROM solves s JOIN users u ON u.id = s.user_id
           WHERE u.is_admin = 0 AND u.banned_at IS NULL GROUP BY s.challenge_id`,
        )
        .all()
        .map((row) => [row.id, row.n]),
    );
    // SQLite returns the row that holds MIN() for bare columns: the first solver.
    const firstBlood = Object.fromEntries(
      db
        .prepare(
          `SELECT s.challenge_id AS id, u.id AS user_id, u.username, MIN(s.solved_at) AS at
           FROM solves s JOIN users u ON u.id = s.user_id
           WHERE u.is_admin = 0 AND u.banned_at IS NULL GROUP BY s.challenge_id`,
        )
        .all()
        .map((row) => [row.id, row]),
    );
    const attempts = Object.fromEntries(
      db
        .prepare(
          `SELECT s.challenge_id AS id, COUNT(*) AS n FROM submissions s JOIN users u ON u.id = s.user_id
           WHERE u.is_admin = 0 GROUP BY s.challenge_id`,
        )
        .all()
        .map((row) => [row.id, row]),
    );
    const hints = Object.fromEntries(
      db
        .prepare(
          `SELECT h.challenge_id AS id, COUNT(*) AS n FROM hint_unlocks h JOIN users u ON u.id = h.user_id
           WHERE u.is_admin = 0 GROUP BY h.challenge_id`,
        )
        .all()
        .map((row) => [row.id, row.n]),
    );
    const players = count(
      "SELECT COUNT(*) AS n FROM users WHERE is_admin = 0 AND banned_at IS NULL",
    );
    send(
      res,
      adminOverview(context(res), {
        stats: {
          players,
          suspended: count(
            "SELECT COUNT(*) AS n FROM users WHERE banned_at IS NOT NULL",
          ),
          active: count(
            `SELECT COUNT(DISTINCT s.user_id) AS n FROM submissions s JOIN users u ON u.id = s.user_id
             WHERE s.submitted_at > ? AND u.is_admin = 0`,
            t - 60 * 60 * 1000,
          ),
          captures: Object.values(solvesBy).reduce((a, b) => a + b, 0),
          submissions: count(
            `SELECT COUNT(*) AS n FROM submissions s JOIN users u ON u.id = s.user_id
             WHERE s.submitted_at > ? AND u.is_admin = 0`,
            t - 24 * 60 * 60 * 1000,
          ),
          correct: count(
            `SELECT COUNT(*) AS n FROM submissions s JOIN users u ON u.id = s.user_id
             WHERE s.submitted_at > ? AND s.correct = 1 AND u.is_admin = 0`,
            t - 24 * 60 * 60 * 1000,
          ),
        },
        rows: challenges.map((c) => ({
          c,
          solves: solvesBy[c.id] || 0,
          rate: players
            ? Math.round(((solvesBy[c.id] || 0) / players) * 100)
            : 0,
          first: firstBlood[c.id] || null,
          attempts: attempts[c.id]?.n || 0,
          hints: hints[c.id] || 0,
        })),
        leaders: standings(db).slice(0, 5),
        sharing: {
          total: count(
            "SELECT COUNT(*) AS n FROM submissions WHERE shared_from IS NOT NULL",
          ),
          recent: db
            .prepare(
              `SELECT s.*, u.username, o.username AS owner FROM submissions s
               JOIN users u ON u.id = s.user_id LEFT JOIN users o ON o.id = s.shared_from
               WHERE s.shared_from IS NOT NULL ORDER BY s.id DESC LIMIT 10`,
            )
            .all()
            .map((row) => ({ ...row, title: titleOf(row.challenge_id) })),
        },
        log: db
          .prepare(
            `SELECT l.*, u.username FROM admin_log l LEFT JOIN users u ON u.id = l.admin_id
             ORDER BY l.id DESC LIMIT 8`,
          )
          .all(),
        phase: competitionPhase(res.locals.settings, t),
        newSince,
        alerts: { enabled: alerts.enabled, host: alerts.host },
      }),
    );
  });

  router.get("/admin/players", (req, res) => {
    const q = typeof req.query.q === "string" ? req.query.q.slice(0, 24) : "";
    const ranked = standings(db);
    const rank = new Map(ranked.map((row, i) => [row.id, i + 1]));
    const scores = new Map(
      standings(db, "core", { includeHidden: true }).map((row) => [
        row.id,
        row,
      ]),
    );
    const users = db
      .prepare(
        `SELECT * FROM users WHERE ? = '' OR instr(lower(username), lower(?)) > 0
         ORDER BY created_at DESC LIMIT 500`,
      )
      .all(q, q);
    send(
      res,
      adminPlayers(context(res), {
        q,
        notice: notice(req),
        total: db.prepare("SELECT COUNT(*) AS n FROM users").get().n,
        users: users.map((u) => ({
          ...u,
          score: scores.get(u.id)?.score ?? 0,
          captured: scores.get(u.id)?.captured ?? 0,
          rank: rank.get(u.id) || null,
          lastSeen: u.last_seen_at,
        })),
      }),
    );
  });

  // Resolve :id to a user for every player route.
  router.use("/admin/players/:id", (req, res, next) => {
    const user = /^\d{1,12}$/.test(req.params.id)
      ? db
          .prepare("SELECT * FROM users WHERE id = ?")
          .get(Number(req.params.id))
      : null;
    if (!user)
      return fail(
        req,
        res,
        404,
        "Player not found",
        "That account does not exist.",
      );
    res.locals.target = user;
    res.locals.isSelf = user.id === res.locals.user.id;
    next();
  });

  router.get("/admin/players/:id", (req, res) => {
    const u = res.locals.target;
    const state = progress(db, u.id);
    send(
      res,
      adminPlayer(context(res), {
        u,
        isSelf: res.locals.isSelf,
        sessions: db
          .prepare(
            "SELECT created_at, expires_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC",
          )
          .all(u.id, now()),
        notice: notice(req),
        error:
          req.query.error === "self"
            ? "You can’t do that to your own account."
            : "",
        score: state.score,
        rank: standings(db).findIndex((row) => row.id === u.id) + 1,
        solves: db
          .prepare(
            "SELECT * FROM solves WHERE user_id = ? ORDER BY solved_at DESC",
          )
          .all(u.id)
          .map((row) => ({ ...row, title: titleOf(row.challenge_id) })),
        hints: db
          .prepare(
            "SELECT * FROM hint_unlocks WHERE user_id = ? ORDER BY unlocked_at DESC",
          )
          .all(u.id)
          .map((row) => ({ ...row, title: titleOf(row.challenge_id) })),
        sharing: {
          used: db
            .prepare(
              "SELECT COUNT(*) AS n FROM submissions WHERE user_id = ? AND shared_from IS NOT NULL",
            )
            .get(u.id).n,
          leaked: db
            .prepare(
              "SELECT COUNT(*) AS n FROM submissions WHERE shared_from = ?",
            )
            .get(u.id).n,
        },
        submissions: db
          .prepare(
            `SELECT s.*, o.username AS owner FROM submissions s LEFT JOIN users o ON o.id = s.shared_from
             WHERE s.user_id = ? ORDER BY s.id DESC LIMIT 25`,
          )
          .all(u.id)
          .map((row) => ({ ...row, title: titleOf(row.challenge_id) })),
      }),
    );
  });

  const action = (path, handler) =>
    router.post(`/admin/players/:id/${path}`, (req, res) => {
      const u = res.locals.target;
      const back = `/admin/players/${u.id}`;
      if (res.locals.isSelf) return res.redirect(303, `${back}?error=self`);
      handler(req, res, u, back);
    });

  action("suspend", (req, res, u, back) => {
    db.prepare("UPDATE users SET banned_at = ? WHERE id = ?").run(now(), u.id);
    db.prepare("DELETE FROM sessions WHERE user_id = ?").run(u.id);
    log(res, "suspend", u.username);
    res.redirect(303, `${back}?done=suspended`);
  });
  action("signout", (req, res, u, back) => {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = db
        .prepare("DELETE FROM sessions WHERE user_id = ?")
        .run(u.id);
      log(
        res,
        "sign out",
        `${u.username}: ${result.changes} platform sessions ended`,
      );
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
    res.redirect(303, `${back}?done=signed-out`);
  });
  action("restore", (req, res, u, back) => {
    db.prepare("UPDATE users SET banned_at = NULL WHERE id = ?").run(u.id);
    log(res, "restore", u.username);
    res.redirect(303, `${back}?done=restored`);
  });
  action("reset", (req, res, u, back) => {
    if (req.body.confirm !== "yes") return res.redirect(303, back);
    db.exec("BEGIN IMMEDIATE");
    try {
      db.prepare("DELETE FROM solves WHERE user_id = ?").run(u.id);
      db.prepare("DELETE FROM hint_unlocks WHERE user_id = ?").run(u.id);
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
    log(res, "reset", u.username);
    res.redirect(303, `${back}?done=reset`);
  });
  action("role", (req, res, u, back) => {
    const makeAdmin = req.body.admin === "1";
    db.prepare("UPDATE users SET is_admin = ? WHERE id = ?").run(
      makeAdmin ? 1 : 0,
      u.id,
    );
    log(res, makeAdmin ? "promote" : "demote", u.username);
    res.redirect(303, `${back}?done=${makeAdmin ? "promoted" : "demoted"}`);
  });
  action("delete", (req, res, u, back) => {
    if (req.body.confirm !== u.username) return res.redirect(303, back);
    // Cascades remove sessions, solves, hints and submissions.
    db.prepare("DELETE FROM users WHERE id = ?").run(u.id);
    log(res, "delete", u.username);
    res.redirect(303, "/admin/players?done=deleted");
  });

  router.get("/admin/submissions", (req, res) => {
    const filters = {
      player:
        typeof req.query.player === "string"
          ? req.query.player.slice(0, 24)
          : "",
      challenge:
        typeof req.query.challenge === "string"
          ? req.query.challenge.slice(0, 80)
          : "",
      result: ["correct", "incorrect", "shared"].includes(req.query.result)
        ? req.query.result
        : "",
    };
    if (filters.result === "shared") markAlertsSeen(res);
    const rows = db
      .prepare(
        `SELECT s.*, u.username, o.username AS owner FROM submissions s
         JOIN users u ON u.id = s.user_id LEFT JOIN users o ON o.id = s.shared_from
         WHERE (:player = '' OR u.username = :player COLLATE NOCASE)
           AND (:challenge = '' OR s.challenge_id = :challenge)
           AND (:result = ''
             OR (:result = 'correct' AND s.correct = 1)
             OR (:result = 'incorrect' AND s.correct = 0)
             OR (:result = 'shared' AND s.shared_from IS NOT NULL))
         ORDER BY s.id DESC LIMIT 200`,
      )
      .all(filters)
      .map((row) => ({ ...row, title: titleOf(row.challenge_id) }));
    send(
      res,
      adminSubmissions(context(res), {
        filters,
        rows,
        options: [...challenges, ...lab].map((c) => ({
          id: c.id,
          title: c.title,
        })),
      }),
    );
  });

  router.get("/admin/settings", (req, res) =>
    send(
      res,
      adminSettings(context(res), {
        values: getSettings(db),
        notice: notice(req),
        alerts: {
          enabled: alerts.enabled,
          host: alerts.host,
          failed: req.query.alert === "failed",
        },
      }),
    ),
  );
  router.post("/admin/settings", (req, res) => {
    const b = req.body;
    const values = {
      registrationOpen: b.registrationOpen === "1",
      submissionsPaused: b.submissionsPaused === "1",
      startsAt: parseUtcInput(b.startsAt),
      endsAt: parseUtcInput(b.endsAt),
      freezeAt: parseUtcInput(b.freezeAt),
      announcement:
        typeof b.announcement === "string"
          ? b.announcement.replace(/\s+/g, " ").trim()
          : "",
    };
    const errors = [];
    for (const [key, label] of [
      ["startsAt", "Start"],
      ["endsAt", "End"],
      ["freezeAt", "Scoreboard freeze"],
    ])
      if (values[key] === undefined)
        errors.push(`${label} time must be a valid date and time.`);
    if (values.startsAt && values.endsAt && values.endsAt <= values.startsAt)
      errors.push("The end time must be after the start time.");
    if (values.freezeAt && values.startsAt && values.freezeAt < values.startsAt)
      errors.push("The scoreboard freeze can’t be before the start time.");
    if (values.freezeAt && values.endsAt && values.freezeAt > values.endsAt)
      errors.push("The scoreboard freeze must be before the end time.");
    if (values.announcement.length > 280)
      errors.push("Keep the announcement to 280 characters or fewer.");
    if (errors.length)
      return send(
        res,
        adminSettings(context(res), {
          values,
          errors,
          raw: b,
          alerts: { enabled: alerts.enabled, host: alerts.host },
        }),
        400,
      );
    const before = getSettings(db);
    saveSettings(db, values);
    const changes = Object.keys(values).filter(
      (key) => before[key] !== values[key],
    );
    log(
      res,
      "settings",
      changes.length
        ? changes
            .map(
              (key) =>
                `${key}: ${JSON.stringify(before[key])} → ${JSON.stringify(values[key])}`,
            )
            .join("; ")
        : "Saved competition settings (no changes)",
    );
    res.redirect(303, "/admin/settings?done=saved");
  });
  return router;
}
