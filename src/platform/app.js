import express from "express";
import { mountAssets } from "../lib/assets.js";
import { constantEqual, signPlayer } from "../lib/flags.js";
import {
  token,
  hashToken,
  readCookie,
  securityHeaders,
  strictTransport,
} from "../lib/security.js";
import { rateLimiter } from "../lib/rate-limit.js";
import { standings } from "./db.js";
import { landing, scoreboard } from "./views/pages.js";
import { messagePage } from "./views/layout.js";
import { authRoutes } from "./routes/auth.js";
import { challengeRoutes } from "./routes/challenges.js";
import { labRoutes } from "./routes/lab.js";
import { adminRoutes } from "./routes/admin.js";
import { getSettings, competitionPhase, frozenAt } from "./settings.js";
import { createAlerts } from "./alerts.js";

export function createPlatformApp({
  db,
  config,
  secret,
  lab = [],
  now = Date.now,
  alerts = createAlerts({ config, now }),
}) {
  const app = express();
  app.disable("x-powered-by");
  app.disable("etag");
  // Behind a reverse proxy, take the client IP from X-Forwarded-For so rate
  // limits apply per visitor rather than to the proxy's single address.
  app.set("trust proxy", config.trustProxy ?? false);
  app.use(securityHeaders);
  app.use(strictTransport(config.platformUrl));
  // Liveness check for uptime monitors and load balancers. It skips the
  // hostname check and never creates a session.
  app.get("/healthz", (req, res) => {
    db.prepare("SELECT 1").get();
    res.type("text").send("ok");
  });
  const send = (res, page, status = 200) =>
    res.status(status).type("html").send(String(page));
  const context = (res) => ({
    user: res.locals.user,
    session: res.locals.session,
    lab: Boolean(config.labUrl),
    settings: res.locals.settings,
    phase: res.locals.phase,
    announcement: res.locals.settings?.announcement || "",
    // Signed link token so the practice site can show this player's own flags.
    // New flag-sharing incidents this admin has not reviewed yet.
    unreadAlerts: res.locals.user?.is_admin
      ? db
          .prepare(
            "SELECT COUNT(*) AS n FROM submissions WHERE shared_from IS NOT NULL AND id > ?",
          )
          .get(res.locals.user.alerts_seen_id ?? 0).n
      : 0,
    practiceEntry: res.locals.user
      ? signPlayer(secret, res.locals.user, "entry", now() + 2 * 60 * 60 * 1000)
      : "",
  });
  const fail = (req, res, status, title, message) =>
    req.get("Accept")?.includes("application/json")
      ? res.status(status).json({ message })
      : send(
          res,
          messagePage(
            title,
            message,
            context(res),
            res.locals.user ? "/dashboard" : "/",
          ),
          status,
        );
  app.use((req, res, next) => {
    if (req.hostname !== new URL(config.platformUrl).hostname)
      return fail(
        req,
        res,
        421,
        "Wrong hostname",
        "Open the platform using its configured URL.",
      );
    next();
  });
  mountAssets(app);
  app.use(
    express.urlencoded({ extended: false, limit: "16kb", parameterLimit: 20 }),
  );
  app.use(express.json({ limit: "16kb" }));
  app.use((req, res, next) => {
    req.body ??= {};
    next();
  });
  const secureCookie = new URL(config.platformUrl).protocol === "https:";
  const sessionLimit = rateLimiter({ limit: 120, now });
  function rotateSession(req, res, userId = null) {
    if (res.locals.session)
      db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(
        res.locals.session.token_hash,
      );
    const sessionToken = token();
    const lifetime = userId === null ? 60 * 60 * 1000 : 7 * 24 * 60 * 60 * 1000;
    const session = {
      token_hash: hashToken(sessionToken),
      user_id: userId,
      csrf_token: token(),
      created_at: now(),
      expires_at: now() + lifetime,
    };
    db.prepare(
      "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
    ).run(
      session.token_hash,
      userId,
      session.csrf_token,
      session.created_at,
      session.expires_at,
    );
    res.cookie("ph_session", sessionToken, {
      httpOnly: true,
      sameSite: "lax",
      secure: secureCookie,
      path: "/",
      maxAge: lifetime,
    });
    res.locals.session = session;
    if (userId !== null)
      db.prepare("UPDATE users SET last_seen_at = ? WHERE id = ?").run(
        now(),
        userId,
      );
  }
  app.use((req, res, next) => {
    db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(now());
    const cookie = readCookie(req, "ph_session");
    res.locals.session = /^[a-f0-9]{64}$/.test(cookie)
      ? db
          .prepare(
            "SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?",
          )
          .get(hashToken(cookie), now())
      : undefined;
    if (!res.locals.session) {
      if (!sessionLimit(req.ip)) {
        res.set("Retry-After", "60");
        return fail(
          req,
          res,
          429,
          "Too many requests",
          "Wait a minute before opening a new session.",
        );
      }
      rotateSession(req, res);
    }
    res.locals.user = res.locals.session.user_id
      ? db
          .prepare("SELECT * FROM users WHERE id = ?")
          .get(res.locals.session.user_id)
      : null;
    // A suspended player is signed out on their next request.
    if (res.locals.user?.banned_at) {
      db.prepare("DELETE FROM sessions WHERE user_id = ?").run(
        res.locals.user.id,
      );
      res.locals.session = undefined;
      res.locals.user = null;
      rotateSession(req, res);
    }
    res.locals.secureCookie = secureCookie;
    // Record authenticated page activity at most once per minute. Background
    // progress and alert polling should not make an idle browser look active.
    const user = res.locals.user;
    if (
      user &&
      !req.path.endsWith(".json") &&
      !req.path.startsWith("/api/") &&
      (user.last_seen_at === null || now() - user.last_seen_at >= 60000)
    ) {
      db.prepare("UPDATE users SET last_seen_at = ? WHERE id = ?").run(
        now(),
        user.id,
      );
      user.last_seen_at = now();
    }
    res.locals.settings = getSettings(db);
    res.locals.phase = competitionPhase(res.locals.settings, now());
    next();
  });
  app.use((req, res, next) => {
    if (req.method !== "POST") return next();
    // Synchronizer tokens are required even for sign in, sign up and sign out.
    const csrf = req.get("X-CSRF-Token") || req.body?._csrf;
    if (
      typeof csrf !== "string" ||
      !constantEqual(csrf, res.locals.session.csrf_token)
    )
      return fail(
        req,
        res,
        403,
        "Form expired",
        "Reload the form and try again. Your security token was missing or expired.",
      );
    next();
  });
  const requireUser = (req, res, next) =>
    res.locals.user
      ? next()
      : req.get("Accept")?.includes("application/json")
        ? fail(req, res, 401, "Sign in required", "Sign in to continue.")
        : res.redirect(303, "/login");
  const recordSubmission = (res, challengeId, correct, sharedFrom = null) => {
    const userId = res.locals.user.id;
    const count = db
      .prepare(
        "SELECT COUNT(*) AS count FROM submissions WHERE user_id = ? AND submitted_at > ?",
      )
      .get(userId, now() - 60000).count;
    if (count >= 10) {
      res.set("Retry-After", "60");
      return false;
    }
    db.prepare(
      "INSERT INTO submissions (user_id, challenge_id, correct, submitted_at, shared_from) VALUES (?, ?, ?, ?, ?)",
    ).run(userId, challengeId, correct ? 1 : 0, now(), sharedFrom);
    return true;
  };
  const requireAdmin = (req, res, next) =>
    res.locals.user?.is_admin
      ? next()
      : fail(
          req,
          res,
          404,
          "Off the map.",
          "This page does not exist. Return to the survey to find your route.",
        );
  const deps = {
    alerts,
    requireAdmin,
    db,
    config,
    secret,
    now,
    rotateSession,
    requireUser,
    context,
    send,
    fail,
    recordSubmission,
  };
  app.use((req, res, next) => {
    if (
      req.method === "POST" &&
      res.locals.user &&
      !res.locals.user.is_admin &&
      res.locals.settings.submissionsPaused &&
      (/^\/challenges\/[^/]+\/(submit|hints)(\/|$)/i.test(req.path) ||
        /^\/lab\/[^/]+\/submit\/?$/i.test(req.path))
    )
      return fail(
        req,
        res,
        403,
        "Submissions paused",
        "An organizer has paused flag submissions and hint purchases. Your progress is saved. Try again when submissions resume.",
      );
    next();
  });
  app.get("/", (req, res) => send(res, landing(context(res))));
  app.get("/scoreboard", (req, res) => {
    const track = config.labUrl && req.query.track === "lab" ? "lab" : "core";
    const until = frozenAt(res.locals.settings, now());
    send(
      res,
      scoreboard(context(res), standings(db, track, { until }), track, until),
    );
  });
  app.use(authRoutes(deps));
  app.use(challengeRoutes(deps));
  if (config.labUrl) app.use(labRoutes({ ...deps, lab }));
  app.use(adminRoutes({ ...deps, lab }));
  app.use((req, res) =>
    fail(
      req,
      res,
      404,
      "Off the map.",
      "This page does not exist. Return to the survey to find your route.",
    ),
  );
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    const badRequest = error.status >= 400 && error.status < 500;
    if (!badRequest) console.error("Platform request failed:", error.message);
    fail(
      req,
      res,
      badRequest ? error.status : 500,
      badRequest ? "Invalid request" : "Something went wrong",
      badRequest
        ? "The form data could not be read. Reload the page and try again."
        : "The request could not be completed. Try again in a moment.",
    );
  });
  return app;
}
