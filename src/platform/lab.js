import { createHmac } from "node:crypto";
import { readFileSync, mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

export function validateLabUrl(value, platformUrl) {
  const url = new URL(value);
  if (
    !["http:", "https:"].includes(url.protocol) ||
    !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new Error(
      "LAB_URL must be a loopback HTTP(S) origin, for example http://127.0.0.1:3001.",
    );
  }
  if (url.hostname === new URL(platformUrl).hostname)
    throw new Error(
      "LAB_URL must use a different hostname from PLATFORM_URL to isolate session cookies.",
    );
  return url.origin;
}
// Juice Shop's ctfFlag(challenge.name) uses HMAC-SHA1, including the exact name.
// https://github.com/juice-shop/juice-shop/blob/master/lib/utils.ts
export const labFlag = (key, name) =>
  createHmac("sha1", key).update(name).digest("hex");

export function normalizeLabChallenges(data) {
  if (!Array.isArray(data) || data.length === 0 || data.length > 1000)
    throw new Error(
      "Expected a nonempty Juice Shop challenge list (at most 1,000 entries).",
    );
  const keys = new Set();
  return data.map((c) => {
    if (
      !c ||
      !/^[a-zA-Z0-9_-]{1,100}$/.test(c.key) ||
      typeof c.name !== "string" ||
      !c.name ||
      c.name.length > 200 ||
      typeof c.description !== "string" ||
      c.description.length > 10000 ||
      typeof c.category !== "string" ||
      !Number.isInteger(c.difficulty) ||
      c.difficulty < 1 ||
      c.difficulty > 6 ||
      keys.has(c.key)
    ) {
      throw new Error(
        "Invalid or duplicate challenge in the Juice Shop response.",
      );
    }
    keys.add(c.key);
    return {
      key: c.key,
      name: c.name,
      description: c.description,
      category: c.category,
      difficulty: c.difficulty,
    };
  });
}
export async function importLab(config, fetcher = fetch) {
  const url = validateLabUrl(config.labUrl, config.platformUrl);
  const response = await fetcher(`${url}/api/Challenges`, {
    redirect: "error",
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok)
    throw new Error(`Juice Shop returned HTTP ${response.status}.`);
  const text = await response.text();
  if (text.length > 2_000_000)
    throw new Error("Juice Shop response is too large.");
  const data = normalizeLabChallenges(JSON.parse(text).data);
  mkdirSync(config.dataDir, { recursive: true });
  writeFileSync(
    path.join(config.dataDir, "lab-challenges.json"),
    JSON.stringify(data, null, 2),
  );
  return data.length;
}
export function loadLab(config) {
  if (!config.labUrl) return [];
  validateLabUrl(config.labUrl, config.platformUrl);
  if (!config.labKey)
    throw new Error(
      "Set LAB_CTF_KEY to the CTF_KEY used by your Juice Shop instance.",
    );
  let data;
  try {
    data = JSON.parse(
      readFileSync(path.join(config.dataDir, "lab-challenges.json"), "utf8"),
    );
  } catch {
    throw new Error(
      "Import the Juice Shop challenge list first with npm run lab:import.",
    );
  }
  return normalizeLabChallenges(data).map((c) => ({
    id: `lab:${c.key}`,
    key: c.key,
    title: c.name,
    // Strip display markup, then the template escapes all remaining content.
    briefing: c.description.replace(/<[^>]*>/g, ""),
    category: c.category,
    points: c.difficulty * 100,
  }));
}
