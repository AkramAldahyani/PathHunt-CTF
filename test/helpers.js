import { loadConfig } from "../src/config.js";
import { openDatabase } from "../src/platform/db.js";
import { createPlatformApp } from "../src/platform/app.js";
import { createChallengeApp } from "../src/challenges/app.js";
import { listen } from "../server.js";
import { flagFor, signPlayer } from "../src/lib/flags.js";

// A stand-in practice-site identity for tests that only exercise the target.
export const SAMPLE_PLAYER = { id: 999999, created_at: 1 };

export async function fixture(t, overrides = {}) {
  let time = Date.now();
  const config = { ...loadConfig({}), ...overrides };
  const secret =
    overrides.secret || "test-only-instance-key-never-used-in-production";
  const db = openDatabase(":memory:");
  const platform = await listen(
    createPlatformApp({
      db,
      config,
      secret,
      now: () => time,
      lab: overrides.lab || [],
    }),
    0,
  );
  const target = await listen(createChallengeApp({ config, secret }), 0);
  config.platformUrl = `http://localhost:${platform.address().port}`;
  config.challengeUrl = `http://127.0.0.1:${target.address().port}`;
  t.after(async () => {
    await Promise.all(
      [platform, target].map(
        (server) =>
          new Promise((resolve) => {
            server.close(resolve);
            server.closeAllConnections();
          }),
      ),
    );
    db.close();
  });
  const f = {
    config,
    secret,
    db,
    platform,
    target,
    advance: (ms) => {
      time += ms;
    },
    now: () => time,
  };
  f.client = () => new Client(config.platformUrl);
  // The user row behind a client, and that player's own flag for a challenge.
  f.player = (client) =>
    db.prepare("SELECT * FROM users WHERE username = ?").get(client.username);
  f.flag = (client, challenge) =>
    flagFor(secret, challenge.slug, f.player(client));
  f.practiceCookie = (player = SAMPLE_PLAYER) =>
    `ph_player=${signPlayer(secret, player, "practice", time + 30 * 864e5)}`;
  // Practice-site requests carry a player cookie unless `player` is null.
  f.targetFetch = (path, options = {}, player = SAMPLE_PLAYER) => {
    const cookies = [
      player ? f.practiceCookie(player) : "",
      options.headers?.Cookie || "",
    ].filter(Boolean);
    return fetch(new URL(path, config.challengeUrl), {
      ...options,
      headers: {
        ...options.headers,
        ...(cookies.length ? { Cookie: cookies.join("; ") } : {}),
      },
    });
  };
  return f;
}
export class Client {
  constructor(base) {
    this.base = base;
    this.cookie = "";
    this.csrf = "";
  }
  async request(
    path,
    { method = "GET", body, csrf = true, json = false, headers = {} } = {},
  ) {
    const fields = {
      ...(csrf && method === "POST" ? { _csrf: this.csrf } : {}),
      ...body,
    };
    const response = await fetch(`${this.base}${path}`, {
      method,
      redirect: "manual",
      headers: {
        Cookie: this.cookie,
        ...(json ? { Accept: "application/json" } : {}),
        ...headers,
      },
      ...(method === "POST" ? { body: new URLSearchParams(fields) } : {}),
    });
    const cookie = response.headers
      .getSetCookie()
      .find((c) => c.startsWith("ph_session="));
    if (cookie) this.cookie = cookie.split(";")[0];
    const text = await response.text();
    const token = text.match(/name="_csrf" value="([a-f0-9]+)"/);
    if (token) this.csrf = token[1];
    return {
      status: response.status,
      text,
      headers: response.headers,
      data: () => JSON.parse(text),
    };
  }
  get(path, options) {
    return this.request(path, options);
  }
  post(path, body = {}, options = {}) {
    return this.request(path, { ...options, method: "POST", body });
  }
  async register(username = "surveyor", password = "a-good-password") {
    this.username = username;
    await this.get("/register");
    const response = await this.post("/register", { username, password });
    if (response.status === 303) await this.get("/account");
    return response;
  }
  async login(username = "surveyor", password = "a-good-password") {
    this.username = username;
    await this.get("/login");
    const response = await this.post("/login", { username, password });
    if (response.status === 303) await this.get("/account");
    return response;
  }
}
