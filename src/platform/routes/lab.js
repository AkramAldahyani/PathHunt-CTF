import { Router } from "express";
import { progress } from "../db.js";
import { labFlag } from "../lab.js";
import { verifyFlag } from "../../lib/flags.js";
import { labPage } from "../views/pages.js";

export function labRoutes({
  db,
  config,
  lab,
  now,
  requireUser,
  context,
  send,
  fail,
  recordSubmission,
}) {
  const router = Router();
  router.get("/lab", requireUser, (req, res) =>
    send(
      res,
      labPage(
        context(res),
        lab,
        progress(db, res.locals.user.id, "lab"),
        config.labUrl,
        req.query.captured === "1"
          ? "Flag captured. Your lab score is up to date."
          : "",
      ),
    ),
  );
  router.post("/lab/:key/submit", requireUser, (req, res) => {
    const phase = res.locals.phase;
    if (
      (phase === "upcoming" || phase === "ended") &&
      !res.locals.user.is_admin
    )
      return fail(
        req,
        res,
        403,
        phase === "ended" ? "Competition over" : "Not started yet",
        phase === "ended"
          ? "The competition has ended, so flags are closed."
          : "Flags open when the competition starts.",
      );
    const c = lab.find((item) => item.key === req.params.key);
    if (!c)
      return fail(
        req,
        res,
        404,
        "Challenge not found",
        "Choose a challenge from the lab track.",
      );
    const correct = verifyFlag(req.body.flag, labFlag(config.labKey, c.title));
    if (!recordSubmission(res, c.id, correct))
      return fail(
        req,
        res,
        429,
        "Slow down",
        "You submitted 10 flags in a minute. Wait a minute and try again.",
      );
    if (correct) {
      db.prepare(
        "INSERT OR IGNORE INTO solves (user_id, challenge_id, points_awarded, solved_at) VALUES (?, ?, ?, ?)",
      ).run(res.locals.user.id, c.id, c.points, now());
      return res.redirect(303, "/lab?captured=1");
    }
    send(
      res,
      labPage(
        context(res),
        lab,
        progress(db, res.locals.user.id, "lab"),
        config.labUrl,
        "That CTF code does not match. Check the code and selected challenge, then try again.",
      ),
      422,
    );
  });
  return router;
}
