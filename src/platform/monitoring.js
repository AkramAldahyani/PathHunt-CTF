const HOUR = 3600000;
const DAY = 24 * HOUR;

export function reportWindow(value, now) {
  const range = ["24h", "7d", "30d"].includes(value) ? value : "24h";
  const duration = range === "24h" ? DAY : (range === "7d" ? 7 : 30) * DAY;
  return {
    range,
    since: now - duration,
    until: now,
    bucket: range === "24h" ? HOUR : DAY,
  };
}

export function analytics(db, window, catalogue) {
  const { since, until, bucket } = window;
  const totals = db
    .prepare(
      `SELECT COUNT(*) AS attempts, COALESCE(SUM(s.correct), 0) AS correct,
    COUNT(DISTINCT s.user_id) AS participants,
    COALESCE(SUM(s.shared_from IS NOT NULL), 0) AS shared
    FROM submissions s JOIN users u ON u.id = s.user_id
    WHERE u.is_admin = 0 AND s.submitted_at BETWEEN ? AND ?`,
    )
    .get(since, until);
  const counts = (table, time) =>
    db
      .prepare(
        `SELECT COUNT(*) AS n FROM ${table} s
    JOIN users u ON u.id = s.user_id WHERE u.is_admin = 0 AND s.${time} BETWEEN ? AND ?`,
      )
      .get(since, until).n;
  const stats = {
    ...totals,
    captures: counts("solves", "solved_at"),
    hints: counts("hint_unlocks", "unlocked_at"),
    registrations: db
      .prepare(
        "SELECT COUNT(*) AS n FROM users WHERE is_admin = 0 AND created_at BETWEEN ? AND ?",
      )
      .get(since, until).n,
    active: db
      .prepare(
        `SELECT COUNT(*) AS n FROM users u WHERE u.is_admin = 0 AND u.banned_at IS NULL
      AND u.last_seen_at >= ? AND EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?)`,
      )
      .get(until - 5 * 60000, until).n,
    sessions: db
      .prepare(
        `SELECT COUNT(*) AS n FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE u.is_admin = 0 AND u.banned_at IS NULL AND s.expires_at > ?`,
      )
      .get(until).n,
  };
  const grouped = db
    .prepare(
      `SELECT s.challenge_id, COUNT(*) AS attempts, SUM(s.correct) AS correct,
    COUNT(DISTINCT s.user_id) AS participants, SUM(s.shared_from IS NOT NULL) AS shared
    FROM submissions s JOIN users u ON u.id = s.user_id
    WHERE u.is_admin = 0 AND s.submitted_at BETWEEN ? AND ? GROUP BY s.challenge_id`,
    )
    .all(since, until);
  const byChallenge = new Map(grouped.map((row) => [row.challenge_id, row]));
  const captureCounts = new Map(
    db
      .prepare(
        `SELECT s.challenge_id, COUNT(*) AS n FROM solves s
    JOIN users u ON u.id = s.user_id WHERE u.is_admin = 0 AND s.solved_at BETWEEN ? AND ?
    GROUP BY s.challenge_id`,
      )
      .all(since, until)
      .map((row) => [row.challenge_id, row.n]),
  );
  const hintCounts = new Map(
    db
      .prepare(
        `SELECT s.challenge_id, COUNT(*) AS n FROM hint_unlocks s
    JOIN users u ON u.id = s.user_id WHERE u.is_admin = 0 AND s.unlocked_at BETWEEN ? AND ?
    GROUP BY s.challenge_id`,
      )
      .all(since, until)
      .map((row) => [row.challenge_id, row.n]),
  );
  const known = new Map(catalogue.map((c) => [c.id, c.title]));
  for (const id of [
    ...byChallenge.keys(),
    ...captureCounts.keys(),
    ...hintCounts.keys(),
  ])
    if (!known.has(id)) known.set(id, id || "Unknown challenge");
  const challenges = [...known].map(([id, title]) => ({
    id,
    title,
    attempts: 0,
    correct: 0,
    participants: 0,
    shared: 0,
    ...byChallenge.get(id),
    captures: captureCounts.get(id) || 0,
    hints: hintCounts.get(id) || 0,
  }));
  const buckets = Array.from(
    { length: Math.round((until - since) / bucket) },
    (_, i) => ({
      at: since + i * bucket,
      attempts: 0,
      correct: 0,
    }),
  );
  for (const row of db
    .prepare(
      `SELECT CAST((s.submitted_at - ?) / ? AS INTEGER) AS slot,
    COUNT(*) AS attempts, SUM(s.correct) AS correct FROM submissions s JOIN users u ON u.id = s.user_id
    WHERE u.is_admin = 0 AND s.submitted_at BETWEEN ? AND ? GROUP BY slot`,
    )
    .all(since, bucket, since, until)) {
    const target = buckets[Math.min(row.slot, buckets.length - 1)];
    target.attempts += row.attempts;
    target.correct += row.correct;
  }
  return { stats, challenges, buckets };
}

export function monitoringFilters(query, now) {
  return {
    ...reportWindow(query.range, now),
    q: typeof query.q === "string" ? query.q.trim().slice(0, 80) : "",
    kind: ["registration", "correct", "incorrect", "shared", "hint"].includes(
      query.kind,
    )
      ? query.kind
      : "",
    page:
      typeof query.page === "string" && /^\d{1,6}$/.test(query.page)
        ? Math.max(1, Math.min(10000, Number(query.page)))
        : 1,
  };
}

export function activityReport(
  db,
  filters,
  limit = 50,
  offset = (filters.page - 1) * limit,
) {
  const query = `WITH events AS (
    SELECT 'registration' AS kind, id AS event_id, id AS user_id, created_at AS at,
      NULL AS challenge_id, NULL AS hint_index, NULL AS owner_id FROM users
    UNION ALL
    SELECT CASE WHEN shared_from IS NOT NULL THEN 'shared' WHEN correct = 1 THEN 'correct' ELSE 'incorrect' END,
      id, user_id, submitted_at, challenge_id, NULL, shared_from FROM submissions
    UNION ALL
    SELECT 'hint', rowid, user_id, unlocked_at, challenge_id, hint_index, NULL FROM hint_unlocks
  ) SELECT e.*, u.username, o.username AS owner FROM events e JOIN users u ON u.id = e.user_id
    LEFT JOIN users o ON o.id = e.owner_id
    WHERE e.at BETWEEN :since AND :until AND (:kind = '' OR e.kind = :kind)
      AND (:q = '' OR instr(lower(u.username), lower(:q)) > 0)`;
  const params = {
    since: filters.since,
    until: filters.until,
    kind: filters.kind,
    q: filters.q,
  };
  return {
    total: db.prepare(`SELECT COUNT(*) AS n FROM (${query})`).get(params).n,
    rows: db
      .prepare(
        `${query} ORDER BY e.at DESC, e.kind, e.event_id DESC LIMIT :limit OFFSET :offset`,
      )
      .all({ ...params, limit, offset }),
  };
}

export function auditReport(
  db,
  filters,
  limit = 50,
  offset = (filters.page - 1) * limit,
) {
  const query = `SELECT l.id, l.created_at AS at, l.action, l.detail, u.username
    FROM admin_log l LEFT JOIN users u ON u.id = l.admin_id
    WHERE l.created_at BETWEEN :since AND :until AND (:q = '' OR
      instr(lower(COALESCE(u.username, '')), lower(:q)) > 0 OR
      instr(lower(l.action), lower(:q)) > 0 OR instr(lower(l.detail), lower(:q)) > 0)`;
  const params = { since: filters.since, until: filters.until, q: filters.q };
  return {
    total: db.prepare(`SELECT COUNT(*) AS n FROM (${query})`).get(params).n,
    rows: db
      .prepare(
        `${query} ORDER BY l.created_at DESC, l.id DESC LIMIT :limit OFFSET :offset`,
      )
      .all({ ...params, limit, offset }),
  };
}

// Quote CSV values and neutralize spreadsheet formulas in user-controlled text.
export function toCsv(rows) {
  return (
    rows
      .map((row) =>
        row
          .map((value) => {
            let text = String(value ?? "");
            if (
              typeof value === "string" &&
              (/^[\s]*[=+\-@]/.test(text) || /^[\t\r\n]/.test(text))
            )
              text = `'${text}`;
            return `"${text.replaceAll('"', '""')}"`;
          })
          .join(","),
      )
      .join("\r\n") + "\r\n"
  );
}
