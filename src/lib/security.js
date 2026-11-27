import {
  randomBytes,
  createHash,
  scrypt as scryptCallback,
  timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);
const scryptOptions = { N: 65536, r: 8, p: 2, maxmem: 128 * 1024 * 1024 };
export const token = () => randomBytes(32).toString("hex");
export const hashToken = (value) =>
  createHash("sha256").update(value).digest("hex");
export const validUsername = (value) =>
  typeof value === "string" && /^[a-zA-Z0-9_-]{3,24}$/.test(value);
export const validPassword = (value) =>
  typeof value === "string" && value.length >= 8 && value.length <= 1024;
export async function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const derived = await scrypt(password, salt, 64, scryptOptions);
  return `scrypt$${salt}$${derived.toString("hex")}`;
}
export async function verifyPassword(password, stored) {
  const [algorithm, salt, hash] = String(stored).split("$");
  if (
    algorithm !== "scrypt" ||
    !/^[a-f0-9]{32}$/.test(salt) ||
    !/^[a-f0-9]{128}$/.test(hash)
  )
    return false;
  const derived = await scrypt(password, salt, 64, scryptOptions);
  return timingSafeEqual(derived, Buffer.from(hash, "hex"));
}
export function readCookie(req, name) {
  for (const part of (req.headers.cookie || "").split(";")) {
    const index = part.indexOf("=");
    if (part.slice(0, index).trim() === name) {
      try {
        return decodeURIComponent(part.slice(index + 1));
      } catch {
        return "";
      }
    }
  }
  return "";
}
// Browsers remember to use HTTPS for this host. Only sent when the configured
// origin is HTTPS; no includeSubDomains, so other hosts on the domain are unaffected.
export const strictTransport = (origin) =>
  new URL(origin).protocol === "https:"
    ? (_req, res, next) => {
        res.set("Strict-Transport-Security", "max-age=15552000");
        next();
      }
    : (_req, _res, next) => next();

export function securityHeaders(req, res, next) {
  res.set({
    "Content-Security-Policy":
      "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  });
  next();
}
