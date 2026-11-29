// Consistent online backup of the database, safe while the server is running.
//   npm run backup            -> data/backups/pathhunt-<timestamp>.db
//   npm run backup -- <file>  -> a path of your choice
// Keep data/instance.key (or PATHHUNT_SECRET) with your backups: without it,
// flags change and existing solves no longer match new submissions.
import path from "node:path";
import { existsSync, mkdirSync } from "node:fs";
import { loadConfig } from "../src/config.js";
import { openDatabase } from "../src/platform/db.js";

const config = loadConfig();
const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
const target = path.resolve(
  process.argv[2] ||
    path.join(config.dataDir, "backups", `pathhunt-${stamp}.db`),
);
if (existsSync(target)) {
  console.error(`${target} already exists. Choose another file name.`);
  process.exit(1);
}
mkdirSync(path.dirname(target), { recursive: true });
const db = openDatabase(path.join(config.dataDir, "pathhunt.db"));
try {
  // VACUUM INTO writes a complete, compacted copy from a single snapshot.
  db.prepare("VACUUM INTO ?").run(target);
  console.log(`Backup written to ${target}`);
} catch (error) {
  console.error(`Backup failed: ${error.message}`);
  process.exitCode = 1;
} finally {
  db.close();
}
