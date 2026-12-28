// Data retention purge (see PRIVACY.md). A plain callable function: there is deliberately no timer here;
// the caller (startup / hourly scheduler in src/app.ts) decides when to run it.
//
// Scope: security_events older than the retention window and expired provider_cache rows.
// The audit_log is NOT purged: it is the accountability trail for whitelist/mode changes and
// unauthorized-command attempts (documented decision, revisit in the privacy policy).
import { z } from "zod";
import type { ProviderCacheRepository, SecurityEventsRepository, AuditLogRepository } from "../database/repositories/index.js";
import type { Logger } from "../utils/logger.js";

export interface RetentionDeps {
  events: Pick<SecurityEventsRepository, "purgeOlderThan">;
  cache: Pick<ProviderCacheRepository, "purgeExpired">;
  audit?: Pick<AuditLogRepository, "record">;
  logger?: Logger;
}

export interface RetentionReport {
  eventsRemoved: number;
  cacheRemoved: number;
  /** Names of steps that threw (their counts are 0). */
  failed: Array<"events" | "cache">;
}

// Same bounds as LOG_RETENTION_DAYS in config. Rejecting 0/NaN/negative matters: purgeOlderThan(0)
// would delete every event.
const RetentionDays = z.number().int().min(1).max(3650);

export function purgeExpired(deps: RetentionDeps, retentionDays: number): RetentionReport {
  const days = RetentionDays.parse(retentionDays);
  const report: RetentionReport = { eventsRemoved: 0, cacheRemoved: 0, failed: [] };

  try {
    report.eventsRemoved = deps.events.purgeOlderThan(days);
  } catch (err) {
    report.failed.push("events");
    deps.logger?.error("retention: event purge failed", { error: err });
  }
  try {
    report.cacheRemoved = deps.cache.purgeExpired();
  } catch (err) {
    report.failed.push("cache");
    deps.logger?.error("retention: cache purge failed", { error: err });
  }

  deps.logger?.info("retention purge finished", { ...report, retentionDays: days });
  if (report.eventsRemoved > 0) {
    try {
      deps.audit?.record("retention_purge", `events:${report.eventsRemoved}:older_than_${days}d`, "system");
    } catch (err) {
      deps.logger?.error("audit write failed", { error: err });
    }
  }
  return report;
}
