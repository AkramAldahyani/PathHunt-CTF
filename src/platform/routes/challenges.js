import { Router } from "express";
import { challenges, isUnlocked } from "../challenges.js";
import { progress, standings } from "../db.js";
import { flagFor, verifyFlag, constantEqual } from "../../lib/flags.js";
import { challengePage, dashboard, hintConfirm } from "../views/pages.js";
import { formatUtc, frozenAt } from "../settings.js";

export function challengeRoutes({
  alerts,
  db,
  config,
  secret,
  now,
  requireUser,
  context,
  send,
  fail,
  recordSubmission,
}) {
  const router = Router();
  const stateFor = (res) => progress(db, res.locals.user.id);
  // A wrong flag that is another player's valid flag was copied from them.
  // Only flags in this challenge's format are checked, one HMAC per account.
  const sharedFlagOwner = (c, candidate, selfId) => {
    if (typeof candidate !== "string") return null;
    const value = candidate.trim();
    if (!value.startsWith(`flag{${c.slug.replace(/-/g, "_")}_`)) return null;
    for (const other of db
      .prepare("SELECT id, created_at FROM users WHERE id != ?")
      .all(selfId))
      if (constantEqual(value, flagFor(secret, c.slug, other))) return other.id;
    return null;
  };
  // Admins bypass the competition window so they can test at any time.
  const waiting = (res) =>
    res.locals.phase === "upcoming" && !res.locals.user.is_admin;
  const closed = (res) =>
    res.locals.phase === "ended" && !res.locals.user.is_admin;
  const notStarted = (req, res) =>
    fail(
      req,
      res,
      403,
      "Not started yet",
      `The competition starts at ${formatUtc(res.locals.settings.startsAt)}. Challenges open then.`,
    );
  const finished = (req, res) =>
    fail(
      req,
      res,
      403,
      "Competition over",
      "The competition has ended, so flags and hints are closed. Final results are on the scoreboard.",
    );
  router.get("/dashboard", requireUser, (req, res) => {
    const state = stateFor(res);
    const planted = state.solves.has(req.query.planted)
      ? req.query.planted
      : "";
    const until = frozenAt(res.locals.settings, now());
    send(
      res,
      dashboard(
        context(res),
        state,
        config,
        // 0 when the player is hidden from the board (admins, suspended).
        standings(db, "core", { until }).findIndex(
          (row) => row.id === res.locals.user.id,
        ) + 1,
        planted,
      ),
    );
  });
  router.get("/api/progress", requireUser, (req, res) => {
    const state = stateFor(res);
    res.json({
      score: state.score,
      captured: state.solves.size,
      total: challenges.length,
      challenges: challenges.map((c) => {
        const unlocked =
          !waiting(res) && isUnlocked(c, state.solves, config.unlockMode);
        const base = {
          id: c.id,
          title: c.title,
          points: c.points,
          locked: !unlocked,
        };
        return !unlocked
          ? base
          : {
              ...base,
              path: c.path,
              briefing: c.briefing,
              category: c.category,
              difficulty: c.difficulty,
              solved: state.solves.has(c.id),
              nodes: state.solves.has(c.id) ? c.nodes : [],
              hints: c.hints.map((hint, index) => ({
                cost: hint.cost,
                ...(state.hints.some(
                  (row) =>
                    row.challenge_id === c.id && row.hint_index === index,
                )
                  ? { text: hint.text }
                  : {}),
              })),
            };
      }),
    });
  });
  router.use("/challenges/:id", requireUser, (req, res, next) => {
    const c = challenges.find((item) => item.id === req.params.id);
    if (!c)
      return fail(
        req,
        res,
        404,
        "Page not found",
        "This path is not on the map. Return to your survey to continue.",
      );
    if (waiting(res)) return notStarted(req, res);
    const state = stateFor(res);
    if (!isUnlocked(c, state.solves, config.unlockMode))
      return fail(
        req,
        res,
        403,
        "Challenge locked",
        "Capture the previous flag to open this challenge.",
      );
    res.locals.challenge = c;
    res.locals.progress = state;
    next();
  });
  router.get("/challenges/:id", (req, res) =>
    send(
      res,
      challengePage(
        context(res),
        res.locals.challenge,
        res.locals.progress,
        config,
      ),
    ),
  );
  router.post("/challenges/:id/submit", (req, res) => {
    if (closed(res)) return finished(req, res);
    const c = res.locals.challenge;
    const correct = verifyFlag(
      req.body.flag,
      flagFor(secret, c.slug, res.locals.user),
    );
    const sharedFrom = correct
      ? null
      : sharedFlagOwner(c, req.body.flag, res.locals.user.id);
    if (!recordSubmission(res, c.id, correct, sharedFrom))
      return fail(
        req,
        res,
        429,
        "Slow down",
        "You submitted 10 flags in a minute. Wait a minute and try again.",
      );
    // Tell the organizers right away; never delay the player's response.
    if (sharedFrom)
      alerts
        ?.flagShared({
          player: res.locals.user.username,
          owner:
            db.prepare("SELECT username FROM users WHERE id = ?").get(sharedFrom)
              ?.username || "another player",
          challenge: c.title,
        })
        .catch(() => {});
    let planted = false;
    if (correct)
      planted =
        db
          .prepare(
            "INSERT OR IGNORE INTO solves (user_id, challenge_id, points_awarded, solved_at) VALUES (?, ?, ?, ?)",
          )
          .run(res.locals.user.id, c.id, c.points, now()).changes > 0;
    const message = correct
      ? planted
        ? "Flag captured. Your score and field map have been updated."
        : "You already captured this flag. Your score is unchanged."
      : sharedFrom
        ? "That flag belongs to another player. Every player has their own flags, so capture yours on the practice site. Organizers can see shared flags."
        : "That flag does not match. Check the complete flag and its letter case, then try again.";
    const state = stateFor(res);
    const capture = correct ? state.captures.get(c.id) : null;
    if (req.get("Accept")?.includes("application/json"))
      return res
        .status(correct ? 200 : 422)
        .json({
          correct,
          planted,
          message,
          score: state.score,
          captured: state.solves.size,
          total: challenges.length,
          challengeId: c.id,
          // Lets the page show the capture summary without a reload.
          ...(capture
            ? {
                awarded: capture.points_awarded,
                solvedAt: new Date(capture.solved_at).toISOString(),
              }
            : {}),
        });
    if (correct)
      return res.redirect(
        303,
        `/challenges/${c.id}/result?planted=${planted ? "1" : "0"}`,
      );
    send(
      res,
      challengePage(context(res), c, state, config, message, true),
      422,
    );
  });
  router.get("/challenges/:id/result", (req, res) => {
    const solved = res.locals.progress.solves.has(res.locals.challenge.id);
    send(
      res,
      challengePage(
        context(res),
        res.locals.challenge,
        res.locals.progress,
        config,
        solved ? "Flag captured. Your score and field map are up to date." : "",
        false,
        solved && req.query.planted === "1",
      ),
    );
  });
  router.post("/challenges/:id/hints/:index/confirm", (req, res) => {
    const c = res.locals.challenge;
    if (!/^[01]$/.test(req.params.index))
      return fail(
        req,
        res,
        404,
        "Hint not found",
        "Choose one of the hints on the challenge page.",
      );
    send(res, hintConfirm(context(res), c, Number(req.params.index)));
  });
  router.post("/challenges/:id/hints/:index", (req, res) => {
    if (closed(res)) return finished(req, res);
    const c = res.locals.challenge;
    if (!/^[01]$/.test(req.params.index))
      return fail(
        req,
        res,
        404,
        "Hint not found",
        "Choose one of the hints on the challenge page.",
      );
    const index = Number(req.params.index);
    if (req.body.confirm !== "yes")
      return send(res, hintConfirm(context(res), c, index), 400);
    db.prepare(
      "INSERT OR IGNORE INTO hint_unlocks (user_id, challenge_id, hint_index, cost, unlocked_at) VALUES (?, ?, ?, ?, ?)",
    ).run(res.locals.user.id, c.id, index, c.hints[index].cost, now());
    // Land on the hint just revealed, not the top of the page.
    res.redirect(303, `/challenges/${c.id}#hint-${index + 1}`);
  });
  return router;
}
