// Organizer alerts sent to a chat webhook. The payload carries both `content`
// (Discord) and `text` (Slack and most other tools), so one URL works with any
// of them. Flags themselves are never included.
const DEDUPE_MS = 10 * 60 * 1000;
const MAX_PER_MINUTE = 20;

export function createAlerts({
  config,
  now = Date.now,
  send = fetch,
  log = console,
}) {
  const url = config.alertWebhookUrl || "";
  const recent = new Map();
  let windowStart = 0;
  let sentInWindow = 0;

  async function post(text, event) {
    if (!url) return { sent: false, reason: "Chat alerts are not configured." };
    try {
      const response = await send(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: "PathHunt",
          content: text,
          text,
          event,
        }),
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok)
        throw new Error(`the webhook answered HTTP ${response.status}`);
      return { sent: true };
    } catch (error) {
      log.error(`Alert webhook failed: ${error.message}`);
      return { sent: false, reason: error.message };
    }
  }

  return {
    enabled: Boolean(url),
    // Only the host is ever shown in the UI: the full URL is a secret.
    host: url ? new URL(url).host : "",
    flagShared({ player, owner, challenge }) {
      const t = now();
      // The same player retrying the same copied flag only alerts once.
      const key = `${player}|${owner}|${challenge}`;
      if (t - (recent.get(key) ?? -Infinity) < DEDUPE_MS)
        return Promise.resolve({ sent: false, reason: "duplicate" });
      if (t - windowStart >= 60000) {
        windowStart = t;
        sentInWindow = 0;
      }
      if (sentInWindow >= MAX_PER_MINUTE)
        return Promise.resolve({ sent: false, reason: "throttled" });
      sentInWindow += 1;
      recent.set(key, t);
      for (const [entry, at] of recent)
        if (t - at >= DEDUPE_MS) recent.delete(entry);
      const review = `${config.platformUrl}/admin/submissions?result=shared`;
      return post(
        `🚩 Flag sharing: \`${player}\` submitted \`${owner}\`'s flag for "${challenge}". Review: ${review}`,
        {
          type: "flag_shared",
          player,
          owner,
          challenge,
          at: new Date(t).toISOString(),
          review,
        },
      );
    },
    test(adminName) {
      return post(
        `✅ PathHunt alerts are working. Test sent by \`${adminName}\` from ${config.platformUrl}.`,
        { type: "test", at: new Date(now()).toISOString() },
      );
    },
  };
}
