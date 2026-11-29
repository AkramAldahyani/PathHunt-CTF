import {
  createHmac,
  createHash,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

export function instanceSecret(config) {
  if (config.secret) return config.secret;
  mkdirSync(config.dataDir, { recursive: true });
  const file = path.join(config.dataDir, "instance.key");
  try {
    writeFileSync(file, randomBytes(32).toString("hex"), {
      flag: "wx",
      mode: 0o600,
    });
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
  }
  const secret = readFileSync(file, "utf8").trim();
  if (!secret)
    throw new Error(
      "The instance key is empty. Restore it or run npm run reset.",
    );
  return secret;
}
// A player's identity: account id plus creation time, so a recycled id never
// inherits another account's flags.
export const playerKey = (player) => `${player.id}.${player.created_at}`;

// Flags are unique per player when `player` (a user row) is given: a flag
// copied from someone else never counts. Without a player, the flag is the
// per-installation value (kept for tools and old tests).
export function flagFor(secret, slug, player = null) {
  const suffix = createHmac("sha256", secret)
    .update(player ? `${slug}/player/${playerKey(player)}` : slug)
    .digest("hex")
    .slice(0, 10);
  return `flag{${slug.replace(/-/g, "_")}_${suffix}}`;
}

// Signed, expiring player identity for the practice site, which cannot see
// the platform session. Each purpose ("entry" links, "practice" cookies) has
// its own derived key, so one can never be replayed as the other.
const purposeKey = (secret, purpose) =>
  createHmac("sha256", secret).update(`pathhunt/identity/${purpose}`).digest();
export function signPlayer(secret, player, purpose, expiresAt) {
  const body = `${playerKey(player)}.${Math.floor(expiresAt)}`;
  const signature = createHmac("sha256", purposeKey(secret, purpose))
    .update(body)
    .digest("base64url");
  return `${body}.${signature}`;
}
export function readPlayer(secret, value, purpose, now) {
  const match =
    /^(\d{1,12})\.(\d{1,15})\.(\d{1,15})\.([A-Za-z0-9_-]{43})$/.exec(
      typeof value === "string" ? value : "",
    );
  if (!match) return null;
  const expected = signPlayer(
    secret,
    { id: match[1], created_at: match[2] },
    purpose,
    Number(match[3]),
  ).split(".")[3];
  if (!constantEqual(match[4], expected) || Number(match[3]) <= now)
    return null;
  return { id: Number(match[1]), created_at: Number(match[2]) };
}
export function constantEqual(a, b) {
  const digest = (value) => createHash("sha256").update(String(value)).digest();
  return timingSafeEqual(digest(a), digest(b));
}
export function verifyFlag(candidate, expected) {
  return (
    typeof candidate === "string" && constantEqual(candidate.trim(), expected)
  );
}
