import { loadConfig } from "../src/config.js";
import { importLab } from "../src/platform/lab.js";

try {
  const count = await importLab(loadConfig());
  console.log(
    `Imported ${count} Juice Shop challenges. Restart PathHunt to load the lab track.`,
  );
} catch (error) {
  console.error(`Lab import failed: ${error.message}`);
  process.exitCode = 1;
}
