import path from "node:path";
import { pathToFileURL } from "node:url";
import { loadConfig } from "./src/config.js";
import { instanceSecret } from "./src/lib/flags.js";
import { openDatabase } from "./src/platform/db.js";
import { createPlatformApp } from "./src/platform/app.js";
import { createChallengeApp } from "./src/challenges/app.js";
import { loadLab } from "./src/platform/lab.js";

export function listen(app, port, host = "127.0.0.1") {
  return new Promise((resolve, reject) => {
    const server = app.listen(port, host, () => resolve(server));
    server.once("error", reject);
  });
}
export async function startServers(config = loadConfig()) {
  const secret = instanceSecret(config);
  const lab = loadLab(config);
  const db = openDatabase(path.join(config.dataDir, "pathhunt.db"));
  let platform, target;
  const close = async () => {
    await Promise.all(
      [platform, target].filter(Boolean).map(
        (server) =>
          new Promise((resolve) => {
            server.close(resolve);
            server.closeIdleConnections();
          }),
      ),
    );
    db.close();
  };
  try {
    platform = await listen(
      createPlatformApp({ db, config, secret, lab }),
      config.platformPort,
      config.host,
    );
    target = await listen(
      createChallengeApp({ config, secret, db }),
      config.challengePort,
      config.host,
    );
    return { platform, target, db, close };
  } catch (error) {
    await close();
    throw error;
  }
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  try {
    const config = loadConfig();
    const running = await startServers(config);
    console.log(
      `PathHunt platform: ${config.platformUrl}\nChallenge site:    ${config.challengeUrl}\nUnlock mode:       ${config.unlockMode}\nTrust proxy:       ${config.trustProxy || "off"}`,
    );
    let closing = false;
    for (const signal of ["SIGINT", "SIGTERM"])
      process.on(signal, async () => {
        if (closing) return;
        closing = true;
        await running.close();
        process.exitCode = 0;
      });
  } catch (error) {
    console.error(`PathHunt could not start: ${error.message}`);
    process.exitCode = 1;
  }
}
