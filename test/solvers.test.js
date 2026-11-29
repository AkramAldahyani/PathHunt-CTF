import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { fixture, SAMPLE_PLAYER } from "./helpers.js";
import { challenges } from "../src/platform/challenges.js";
import { flagFor } from "../src/lib/flags.js";

const extract = (text) => {
  const result = text.match(/flag\{[a-z0-9_]+\}/);
  assert.ok(result, "Resource should contain a complete flag");
  return result[0];
};
test("a player can solve all ten challenges using their intended techniques", async (t) => {
  const f = await fixture(t);
  const user = f.client();
  await user.register();
  // Like a player: follow the platform's link, which swaps a signed entry
  // token for this player's practice-site cookie, then keep using it.
  let practiceCookie = "";
  const practice = (path, options = {}) =>
    f.targetFetch(
      path,
      {
        ...options,
        headers: {
          ...options.headers,
          Cookie: [practiceCookie, options.headers?.Cookie]
            .filter(Boolean)
            .join("; "),
        },
      },
      null,
    );
  const fetchText = async (path) => {
    const response = await practice(path);
    assert.equal(response.status, 200, path);
    return response.text();
  };
  for (const c of challenges)
    await t.test(`${c.id}: ${c.title}`, async () => {
      const briefing = await user.get(`/challenges/${c.id}`);
      assert.equal(briefing.status, 200);
      const link = briefing.text.match(
        /href="(http:\/\/127\.0\.0\.1:[0-9]+\/[^\"]+)" target="_blank"/,
      )[1];
      assert.match(link, /\?ph=/, "the practice link carries an entry token");
      const entry = await fetch(link, { redirect: "manual" });
      assert.equal(entry.status, 303);
      const target = new URL(entry.headers.get("location"), link).href;
      assert.doesNotMatch(
        target,
        /ph=/,
        "the token is stripped from the address",
      );
      practiceCookie = entry.headers
        .getSetCookie()
        .find((cookie) => cookie.startsWith("ph_player="))
        .split(";")[0];
      const response = await practice(target);
      const source = await response.text();
      let candidate;
      switch (c.id) {
        case "1":
          candidate = extract(source.match(/<!--([\s\S]*?)-->/)[1]);
          break;
        case "2":
          candidate = extract(
            await fetchText(source.match(/href="(\/assets\/[^\"]+\.css)"/)[1]),
          );
          break;
        case "3": {
          const script = await fetchText(
            source.match(/src="(\/assets\/[^\"]+\.js)"/)[1],
          );
          candidate = Buffer.from(
            script.match(/const secret = "([^"]+)"/)[1],
            "base64",
          ).toString();
          assert.equal(
            Buffer.from(
              script.match(/const next = "([^"]+)"/)[1],
              "base64",
            ).toString(),
            challenges[3].path,
          );
          break;
        }
        case "4": {
          const robots = await fetchText("/robots.txt");
          candidate = extract(robots);
          assert.doesNotMatch(robots, /dev-panel/);
          break;
        }
        case "5": {
          assert.doesNotMatch(source, /\/dev-panel\//);
          for (const guess of ["/dev/", "/development/", "/dev-panel/"]) {
            const found = await practice(guess);
            if (found.status === 200) {
              candidate = extract(await found.text());
              break;
            }
          }
          break;
        }
        case "6":
          assert.doesNotMatch(source, /flag\{|x-survey-flag|<meta[^>]+flag/i);
          candidate = response.headers.get("x-survey-flag");
          assert.equal(response.headers.get("x-next-path"), challenges[6].path);
          break;
        case "7": {
          assert.doesNotMatch(source, /flag\{|Admin section/);
          assert.match(response.headers.get("set-cookie"), /role=viewer/);
          candidate = extract(
            await (
              await practice(c.path, { headers: { Cookie: "role=admin" } })
            ).text(),
          );
          break;
        }
        case "8": {
          assert.doesNotMatch(source, /flag\{/);
          const script = await fetchText(
            source.match(/src="(\/assets\/[^\"]+\.js)"/)[1],
          );
          const endpoint = script.match(/fetch\('([^']+)'\)/)[1];
          candidate = (await (await practice(endpoint)).json()).flag;
          break;
        }
        case "9": {
          const script = await fetchText(
            source.match(/src="(\/assets\/[^\"]+\.js)"/)[1],
          );
          let onSubmit;
          const elements = {
            "#target-username": {
              value: script.match(/expectedUsername = '([^']+)'/)[1],
            },
            "#target-password": {
              value: script.match(/expectedPassword = '([^']+)'/)[1],
            },
            "#target-login-button": { disabled: true },
            "#login-result": { textContent: "" },
            "#target-login": {
              addEventListener: (event, listener) => {
                onSubmit = listener;
              },
            },
          };
          vm.runInNewContext(script, {
            document: { querySelector: (selector) => elements[selector] },
          });
          onSubmit({ preventDefault() {} });
          candidate = extract(elements["#login-result"].textContent);
          break;
        }
        case "10": {
          const css = await fetchText(
            source.match(/href="(\/assets\/[^\"]+\.css)"/)[1],
          );
          const script = await fetchText(
            source.match(/src="(\/assets\/[^\"]+\.js)"/)[1],
          );
          candidate =
            source.match(/fragment-1: (\S+) -->/)[1] +
            css.match(/fragment-2: (\S+) \*\//)[1] +
            JSON.parse(script.match(/const fragment3 = ("[^"]+")/)[1]);
          break;
        }
      }
      const accepted = await user.post(
        `/challenges/${c.id}/submit`,
        { flag: candidate },
        { json: true },
      );
      assert.equal(accepted.status, 200, accepted.text);
      assert.equal(accepted.data().correct, true);
      assert.equal(accepted.data().captured, Number(c.id));
    });
  const state = (await user.get("/api/progress", { json: true })).data();
  assert.equal(
    state.score,
    challenges.reduce((sum, c) => sum + c.points, 0),
  );
  assert.equal(state.captured, challenges.length);
  const dashboard = await user.get("/dashboard");
  assert.match(dashboard.text, /Survey complete/);
  assert.ok(
    dashboard.text.includes(
      `You captured ${challenges.length} of ${challenges.length} flags`,
    ),
  );
});

test("cookie output is escaped and malformed values cannot reveal admin content", async (t) => {
  const f = await fixture(t);
  for (const role of ["<img src=x onerror=alert(1)>", "Admin", "admin ", "%"]) {
    const response = await f.targetFetch("/cookie-room.html", {
      headers: { Cookie: `role=${encodeURIComponent(role)}` },
    });
    const source = await response.text();
    assert.doesNotMatch(source, /<img|Admin section|flag\{/);
    if (role.startsWith("<")) assert.match(source, /&lt;img/);
  }
  const malformed = await f.targetFetch("/cookie-room.html", {
    headers: { Cookie: "role=%XX" },
  });
  assert.equal(malformed.status, 200);
});

test("two installations give the same player different flags at request time", async (t) => {
  const a = await fixture(t, { secret: "instance-one" });
  const b = await fixture(t, { secret: "instance-two" });
  const fa = extract(
    await (await a.targetFetch("/inspect-me-H3L.html")).text(),
  );
  const fb = extract(
    await (await b.targetFetch("/inspect-me-H3L.html")).text(),
  );
  assert.notEqual(fa, fb);
  assert.equal(fa, flagFor("instance-one", challenges[0].slug, SAMPLE_PLAYER));
});
