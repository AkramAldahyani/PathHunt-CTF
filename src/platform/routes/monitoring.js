import {
  analytics,
  monitoringFilters,
  activityReport,
  auditReport,
  toCsv,
} from "../monitoring.js";
import { analyticsPage, activityPage, auditPage } from "../views/monitoring.js";

// Mounted inside adminRoutes, after its authentication and admin checks.
export function mountMonitoring(
  router,
  { db, now, catalogue, titleOf, context, send },
) {
  const csv = (res, name, rows) =>
    res
      .set("Content-Disposition", `attachment; filename="pathhunt-${name}.csv"`)
      .type("text/csv")
      .send(toCsv(rows));
  for (const download of [false, true]) {
    const suffix = download ? ".csv" : "";
    router.get(`/admin/analytics${suffix}`, (req, res) => {
      const filters = monitoringFilters(req.query, now());
      const report = analytics(db, filters, catalogue);
      if (download)
        return csv(res, "analytics", [
          [
            "From UTC",
            "To UTC",
            "Challenge",
            "Players",
            "Attempts",
            "Correct",
            "Captures",
            "Hints",
            "Shared flags",
          ],
          ...report.challenges.map((c) => [
            new Date(filters.since).toISOString(),
            new Date(filters.until).toISOString(),
            c.title,
            c.participants,
            c.attempts,
            c.correct,
            c.captures,
            c.hints,
            c.shared,
          ]),
        ]);
      send(res, analyticsPage(context(res), { filters, ...report }));
    });
    router.get(`/admin/activity${suffix}`, (req, res) => {
      const filters = monitoringFilters(req.query, now());
      const report = download
        ? activityReport(db, filters, 10000, 0)
        : activityReport(db, filters);
      if (download)
        return csv(res, "activity", [
          ["Time UTC", "Player", "Event", "Challenge", "Hint", "Flag owner"],
          ...report.rows.map((r) => [
            new Date(r.at).toISOString(),
            r.username,
            r.kind,
            r.challenge_id ? titleOf(r.challenge_id) : "",
            r.hint_index === null ? "" : r.hint_index + 1,
            r.owner || "",
          ]),
        ]);
      send(res, activityPage(context(res), { filters, ...report, titleOf }));
    });
    router.get(`/admin/audit${suffix}`, (req, res) => {
      const filters = monitoringFilters(req.query, now());
      const report = download
        ? auditReport(db, filters, 10000, 0)
        : auditReport(db, filters);
      if (download)
        return csv(res, "audit", [
          ["Time UTC", "Admin", "Action", "Details"],
          ...report.rows.map((r) => [
            new Date(r.at).toISOString(),
            r.username || "Command line / deleted admin",
            r.action,
            r.detail,
          ]),
        ]);
      send(res, auditPage(context(res), { filters, ...report }));
    });
  }
}
