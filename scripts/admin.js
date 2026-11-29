// Grant or revoke admin access from the server's command line.
//   npm run admin -- grant <username>
//   npm run admin -- revoke <username>
//   npm run admin -- list
// The first admin can only be created here, never through the website.
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { openDatabase, logAdminAction } from "../src/platform/db.js";

const [command, username] = process.argv.slice(2);
const usage =
  "Usage: npm run admin -- grant <username> | revoke <username> | list";
const config = loadConfig();
const db = openDatabase(path.join(config.dataDir, "pathhunt.db"));
try {
  if (command === "list") {
    const admins = db
      .prepare(
        "SELECT username, created_at FROM users WHERE is_admin = 1 ORDER BY username",
      )
      .all();
    console.log(
      admins.length
        ? admins.map((a) => `- ${a.username}`).join("\n")
        : "No admins yet. Create an account on the site, then run: npm run admin -- grant <username>",
    );
  } else if (command === "grant" || command === "revoke") {
    if (!username) throw new Error(usage);
    const user = db
      .prepare("SELECT id, username FROM users WHERE username = ?")
      .get(username);
    if (!user)
      throw new Error(
        `No account named "${username}". Create it on the site first, then run this again.`,
      );
    db.prepare("UPDATE users SET is_admin = ? WHERE id = ?").run(
      command === "grant" ? 1 : 0,
      user.id,
    );
    logAdminAction(
      db,
      null,
      command === "grant" ? "promote" : "demote",
      `${user.username} (command line)`,
      Date.now(),
    );
    console.log(
      command === "grant"
        ? `${user.username} is now an admin. Sign in and open /admin.`
        : `${user.username} is no longer an admin.`,
    );
  } else {
    throw new Error(usage);
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  db.close();
}
