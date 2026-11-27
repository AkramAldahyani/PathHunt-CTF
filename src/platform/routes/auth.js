import { Router } from "express";
import {
  hashPassword,
  verifyPassword,
  validPassword,
  validUsername,
} from "../../lib/security.js";
import { rateLimiter } from "../../lib/rate-limit.js";
import { authPage, account, resetConfirm } from "../views/pages.js";

export function authRoutes({
  db,
  now,
  rotateSession,
  requireUser,
  context,
  send,
}) {
  const router = Router();
  const loginLimit = rateLimiter({ now });
  const registerLimit = rateLimiter({ now });
  const authIpLimit = rateLimiter({ now, limit: 100 });
  // A missing user still incurs the same scrypt work as a wrong password.
  const dummyHash = `scrypt$${"0".repeat(32)}$${"0".repeat(128)}`;
  for (const kind of ["register", "login"]) {
    const closed = (res) =>
      kind === "register" && !res.locals.settings.registrationOpen;
    router.get(`/${kind}`, (req, res) =>
      res.locals.user
        ? res.redirect(res.locals.user.is_admin ? "/admin" : "/dashboard")
        : send(
            res,
            authPage(kind, res.locals.session, "", "", { closed: closed(res) }),
          ),
    );
    router.post(`/${kind}`, async (req, res) => {
      const { username, password } = req.body;
      const fail = (message, status = 400) =>
        send(
          res,
          authPage(
            kind,
            res.locals.session,
            message,
            typeof username === "string" ? username : "",
            { closed: closed(res) },
          ),
          status,
        );
      if (closed(res))
        return fail("Registration is closed for this competition.", 403);
      const key = `${req.ip}|${String(username).toLowerCase().slice(0, 24)}`;
      if (
        !authIpLimit(req.ip) ||
        !(kind === "login" ? loginLimit(key) : registerLimit(req.ip))
      ) {
        res.set("Retry-After", "60");
        return fail("Too many attempts. Wait a minute, then try again.", 429);
      }
      if (!validUsername(username))
        return fail(
          "Use 3–24 letters, numbers, underscores or hyphens for your username.",
        );
      if (!validPassword(password))
        return fail("Use a password between 8 and 1,024 characters.");
      let user = db
        .prepare("SELECT * FROM users WHERE username = ?")
        .get(username);
      if (kind === "register") {
        if (user)
          return fail(
            "That username is already taken. Choose another one.",
            409,
          );
        const passwordHash = await hashPassword(password);
        // The unique constraint handles concurrent registration attempts too.
        try {
          const row = db
            .prepare(
              "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            )
            .run(username, passwordHash, now());
          user = { id: Number(row.lastInsertRowid) };
        } catch (error) {
          if (String(error.message).includes("UNIQUE constraint"))
            return fail(
              "That username is already taken. Choose another one.",
              409,
            );
          throw error;
        }
      } else {
        const valid = await verifyPassword(
          password,
          user?.password_hash || dummyHash,
        );
        if (
          !valid ||
          !user ||
          db
            .prepare("SELECT password_hash FROM users WHERE id = ?")
            .get(user.id)?.password_hash !== user.password_hash
        ) {
          return fail(
            "Username or password is incorrect. Check both and try again.",
            401,
          );
        }
        // Only revealed after a correct password, so it leaks nothing.
        if (user.banned_at)
          return fail(
            "This account has been suspended. Contact the organizers if you think this is a mistake.",
            403,
          );
      }
      rotateSession(req, res, user.id);
      res.redirect(303, user.is_admin ? "/admin" : "/dashboard");
    });
  }
  router.post("/logout", requireUser, (req, res) => {
    db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(
      res.locals.session.token_hash,
    );
    res.clearCookie("ph_session", {
      path: "/",
      httpOnly: true,
      sameSite: "lax",
      secure: res.locals.secureCookie,
    });
    res.redirect(303, "/");
  });
  router.get("/account", requireUser, (req, res) =>
    send(
      res,
      account(
        context(res),
        req.query.changed === "1"
          ? "Your password has been changed."
          : req.query.reset === "1"
            ? "Your progress has been reset."
            : "",
      ),
    ),
  );
  router.post("/account/password", requireUser, async (req, res) => {
    const fail = (message) =>
      send(res, account(context(res), message, true), 400);
    if (!loginLimit(`password|${res.locals.user.id}`)) {
      res.set("Retry-After", "60");
      return send(
        res,
        account(
          context(res),
          "Too many attempts. Wait a minute and try again.",
          true,
        ),
        429,
      );
    }
    const { currentPassword, newPassword } = req.body;
    if (
      !validPassword(currentPassword) ||
      !(await verifyPassword(currentPassword, res.locals.user.password_hash))
    )
      return fail("Your current password is incorrect. Try again.");
    if (!validPassword(newPassword))
      return fail("Your new password must contain 8–1,024 characters.");
    const hashed = await hashPassword(newPassword);
    // Recheck the session after asynchronous hashing: logout must not revive it.
    const current = db
      .prepare("SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?")
      .get(res.locals.session.token_hash, now());
    if (!current) return res.redirect(303, "/login");
    db.exec("BEGIN IMMEDIATE");
    try {
      db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(
        hashed,
        res.locals.user.id,
      );
      db.prepare("DELETE FROM sessions WHERE user_id = ?").run(
        res.locals.user.id,
      );
      rotateSession(req, res, res.locals.user.id);
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
    res.redirect(303, "/account?changed=1");
  });
  router.get("/account/reset", requireUser, (req, res) =>
    send(res, resetConfirm(context(res))),
  );
  router.post("/account/reset", requireUser, (req, res) => {
    if (req.body.confirm !== "yes")
      return send(res, resetConfirm(context(res)), 400);
    db.exec("BEGIN IMMEDIATE");
    try {
      db.prepare("DELETE FROM solves WHERE user_id = ?").run(
        res.locals.user.id,
      );
      db.prepare("DELETE FROM hint_unlocks WHERE user_id = ?").run(
        res.locals.user.id,
      );
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
    res.redirect(303, "/account?reset=1");
  });
  return router;
}
