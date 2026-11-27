import path from "node:path";
import { existsSync, lstatSync, rmSync } from "node:fs";
import { loadConfig, root } from "../src/config.js";
import { instanceSecret } from "../src/lib/flags.js";

const config = loadConfig();
const expected = path.resolve(root, "data");
// Never recursively delete an arbitrary path supplied through an environment variable.
if (
  config.dataDir !== expected ||
  (existsSync(expected) && lstatSync(expected).isSymbolicLink())
) {
  throw new Error(
    "Reset only supports the repository data/ directory, without a symlink. Back up and manage custom DATA_DIR locations manually.",
  );
}
rmSync(expected, { recursive: true, force: true });
instanceSecret({ ...config, secret: undefined });
console.log(
  "Removed accounts, sessions, progress and lab imports. Created a new data/instance.key.",
);
if (config.secret)
  console.log(
    "PATHHUNT_SECRET is set and will override the new key. Change or unset it to rotate active flags.",
  );
