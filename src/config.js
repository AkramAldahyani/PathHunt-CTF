import path from "node:path";
import { fileURLToPath } from "node:url";

export const root = fileURLToPath(new URL("../", import.meta.url));

// Which reverse proxies may set X-Forwarded-For. Rate limits key on the client
// IP, so behind a proxy this must be set or every visitor shares one address.
// Accepts a hop count ("1") or Express subnet names/CIDRs ("loopback",
// "10.0.0.0/8, loopback"). "true" is refused: trusting every hop would let any
// visitor spoof their IP and dodge the limits.
export function parseTrustProxy(value) {
  const raw = String(value ?? "").trim();
  if (!raw || raw === "false" || raw === "0") return false;
  if (/^[1-9]$/.test(raw)) return Number(raw);
  if (raw === "true")
    throw new Error(
      'TRUST_PROXY=true would trust spoofed client IPs. Use "loopback" (proxy on the same server), a hop count such as "1", or the proxy\'s address.',
    );
  const parts = raw.split(",").map((part) => part.trim());
  const named = ["loopback", "linklocal", "uniquelocal"];
  const cidr = /^[0-9a-fA-F:.]+(\/\d{1,3})?$/;
  if (!parts.every((part) => named.includes(part) || cidr.test(part)))
    throw new Error(
      'TRUST_PROXY must be "loopback", a hop count, or comma-separated proxy addresses/CIDRs.',
    );
  return parts.join(", ");
}

// Optional Discord/Slack-compatible webhook for organizer alerts. It is a
// secret, so it comes from the environment, never from the admin UI.
export function parseWebhook(value) {
  const raw = String(value ?? "").trim();
  if (!raw) return "";
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(
      "ALERT_WEBHOOK_URL must be a full URL, such as a Discord or Slack webhook.",
    );
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback))
    throw new Error("ALERT_WEBHOOK_URL must use https.");
  return url.href;
}

export function loadConfig(env = process.env) {
  const port = (key, fallback) => {
    const value = Number(env[key] ?? fallback);
    if (!Number.isInteger(value) || value < 0 || value > 65535)
      throw new Error(`${key} must be a valid port.`);
    return value;
  };
  const platformPort = port("PLATFORM_PORT", 3000);
  const challengePort = port("CHALLENGE_PORT", 4000);
  const platformUrl = new URL(
    env.PLATFORM_URL || `http://localhost:${platformPort}`,
  );
  const challengeUrl = new URL(
    env.CHALLENGE_URL || `http://127.0.0.1:${challengePort}`,
  );
  for (const url of [platformUrl, challengeUrl]) {
    if (
      !["http:", "https:"].includes(url.protocol) ||
      url.username ||
      url.password ||
      url.pathname !== "/" ||
      url.search ||
      url.hash
    ) {
      throw new Error(
        "App URLs must be HTTP(S) origins without credentials, paths, queries or fragments.",
      );
    }
  }
  if (platformUrl.hostname === challengeUrl.hostname)
    throw new Error(
      "Platform and challenge URLs must use different hostnames to isolate cookies.",
    );
  const unlockMode = env.UNLOCK_MODE || "sequential";
  if (!["sequential", "open"].includes(unlockMode))
    throw new Error("UNLOCK_MODE must be sequential or open.");
  return {
    trustProxy: parseTrustProxy(env.TRUST_PROXY),
    alertWebhookUrl: parseWebhook(env.ALERT_WEBHOOK_URL),
    host: env.HOST || "127.0.0.1",
    platformPort,
    challengePort,
    platformUrl: platformUrl.origin,
    challengeUrl: challengeUrl.origin,
    dataDir: path.resolve(root, env.DATA_DIR || "data"),
    secret: env.PATHHUNT_SECRET,
    unlockMode,
    labUrl: env.LAB_URL || "",
    labKey: env.LAB_CTF_KEY || "",
  };
}
