// Competition settings, stored as key/value rows so new ones need no migration.
const DEFAULTS = {
  registrationOpen: true,
  submissionsPaused: false,
  startsAt: null,
  endsAt: null,
  freezeAt: null,
  announcement: "",
};

export function getSettings(db) {
  const rows = db.prepare("SELECT key, value FROM settings").all();
  const stored = Object.fromEntries(rows.map((row) => [row.key, row.value]));
  const time = (key) => {
    const value = Number(stored[key]);
    return Number.isFinite(value) && value > 0 ? value : null;
  };
  return {
    registrationOpen:
      stored.registrationOpen === undefined
        ? DEFAULTS.registrationOpen
        : stored.registrationOpen === "1",
    startsAt: time("startsAt"),
    submissionsPaused: stored.submissionsPaused === "1",
    endsAt: time("endsAt"),
    freezeAt: time("freezeAt"),
    announcement: stored.announcement ?? DEFAULTS.announcement,
  };
}

export function saveSettings(db, settings) {
  const put = db.prepare(
    "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
  );
  const remove = db.prepare("DELETE FROM settings WHERE key = ?");
  db.exec("BEGIN IMMEDIATE");
  try {
    put.run("registrationOpen", settings.registrationOpen ? "1" : "0");
    put.run("submissionsPaused", settings.submissionsPaused ? "1" : "0");
    for (const key of ["startsAt", "endsAt", "freezeAt"])
      settings[key] ? put.run(key, String(settings[key])) : remove.run(key);
    put.run("announcement", settings.announcement || "");
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

// "open" when no window is set, otherwise upcoming / live / ended.
export function competitionPhase(settings, now) {
  if (settings.startsAt && now < settings.startsAt) return "upcoming";
  if (settings.endsAt && now >= settings.endsAt) return "ended";
  return settings.startsAt || settings.endsAt ? "live" : "open";
}

// The scoreboard freezes once freezeAt has passed (until an admin clears it).
export const frozenAt = (settings, now) =>
  settings.freezeAt && now >= settings.freezeAt ? settings.freezeAt : null;

// Admin forms use <input type="datetime-local">, interpreted as UTC.
export function parseUtcInput(value) {
  if (typeof value !== "string" || value === "") return null;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)) return undefined;
  const ms = Date.parse(`${value}:00Z`);
  return Number.isFinite(ms) ? ms : undefined;
}
export const toUtcInput = (ms) =>
  ms ? new Date(ms).toISOString().slice(0, 16) : "";
export const formatUtc = (ms) =>
  `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;
