// Application wiring. Everything is injected so the whole bot can run in tests with a mock
// WhatsApp adapter, fake providers and a fake DNS/transport (no real WhatsApp, no network).
//
// Wiring order: config -> logger -> database -> repositories -> providers -> security engine
//   (+ SSRF-guarded redirect analyzer) -> moderation engine -> admin commands -> message router
//   -> retention (at startup and on an unref'd timer).
// The router is the adapter's ONLY handler; ModerationEngine.start() is deliberately not called.
import { AdminCommandHandler, providerStatusFromConfig } from "./admin/admin-commands.js";
import { MessageRouter } from "./admin/message-router.js";
import { purgeExpired, type RetentionReport } from "./admin/retention.js";
import type { AppConfig } from "./config/environment.js";
import { ModerationEngine } from "./core/moderation-engine.js";
import { SecurityEngine } from "./core/security-engine.js";
import { openDatabase, type Db } from "./database/database.js";
import {
  AuditLogRepository,
  GroupsRepository,
  MemberAllowedDomainsRepository,
  ProviderCacheRepository,
  SecurityEventsRepository,
  TrustedDomainsRepository,
  flushDeletedRecords,
  wipeStoredUserData,
  type WipeUserDataReport,
} from "./database/repositories/index.js";
import type { FetchLike } from "./providers/http-provider-utils.js";
import { LocalIntelligenceProvider } from "./providers/local-intelligence.provider.js";
import { buildProviders } from "./providers/provider-factory.js";
import type { SecurityProvider } from "./providers/security-provider.interface.js";
import { nodeDnsResolver, nodeHopTransport } from "./security/node-network.js";
import { RedirectAnalyzer, type DnsResolver, type HopTransport } from "./security/redirect-analyzer.js";
import { createLogger, type Logger } from "./utils/logger.js";
import type { WhatsAppAdapter } from "./whatsapp/whatsapp-adapter.interface.js";

export interface AppDeps {
  adapter: WhatsAppAdapter;
  logger?: Logger;
  /** Use an existing database (tests). Otherwise config.DATABASE_PATH is opened and closed by the app. */
  db?: Db;
  /** Fetch used by the Google Safe Browsing / VirusTotal providers (tests). Defaults to global fetch. */
  fetch?: FetchLike;
  /** Extra providers appended after the configured ones (tests). */
  extraProviders?: readonly SecurityProvider[];
  /** DNS resolver / hop transport for redirect analysis. Default: real node:dns / node:http(s). */
  network?: { resolveDns?: DnsResolver; transport?: HopTransport };
  /** Local malicious-domain blocklist entries (no file source is configured yet). */
  blocklist?: Iterable<string>;
  /** Retention run interval. Default 1 hour; 0 disables the timer (the startup run still happens). */
  purgeIntervalMs?: number;
  now?: () => Date;
}

export interface App {
  config: AppConfig;
  logger: Logger;
  db: Db;
  repositories: {
    groups: GroupsRepository;
    events: SecurityEventsRepository;
    audit: AuditLogRepository;
    trustedDomains: TrustedDomainsRepository;
    memberAllowedDomains: MemberAllowedDomainsRepository;
    cache: ProviderCacheRepository;
  };
  security: SecurityEngine;
  moderation: ModerationEngine;
  commands: AdminCommandHandler;
  router: MessageRouter;
  /** Runs the retention purge now. Never throws on a database failure (returns undefined then). */
  runRetention(): RetentionReport | undefined;
  /** Wipes stored user, group and event records from the local database. */
  wipeUserData(options?: { clearDomainLists?: boolean }): WipeUserDataReport;
  /** Stops the retention timer and closes the database if the app opened it. Idempotent. */
  stop(): void;
}

export const DEFAULT_PURGE_INTERVAL_MS = 60 * 60 * 1000;

export function buildApp(config: AppConfig, deps: AppDeps): App {
  const logger = deps.logger ?? createLogger({ level: config.LOG_LEVEL });
  const ownsDb = deps.db === undefined;
  const db = deps.db ?? openDatabase(config.DATABASE_PATH);
  const now = deps.now ?? (() => new Date());

  const audit = new AuditLogRepository(db, now);
  const groups = new GroupsRepository(db, now, config.SECURITY_MODE);
  const events = new SecurityEventsRepository(db, now);
  const trustedDomains = new TrustedDomainsRepository(db, audit, now);
  const memberAllowedDomains = new MemberAllowedDomainsRepository(db, audit, now);
  const cache = new ProviderCacheRepository(db, now);

  const local = new LocalIntelligenceProvider({
    ...(deps.blocklist ? { blocklist: deps.blocklist } : {}),
    hasKnownThreat: (urlHash) => events.hasMaliciousRecord(urlHash),
    now,
  });
  const providers = [
    ...buildProviders(config, { local, ...(deps.fetch ? { fetch: deps.fetch } : {}) }),
    ...(deps.extraProviders ?? []),
  ];

  const redirectAnalyzer = new RedirectAnalyzer({
    resolveDns: deps.network?.resolveDns ?? nodeDnsResolver,
    transport: deps.network?.transport ?? nodeHopTransport,
    maxHops: config.REDIRECT_MAX_HOPS,
    logger,
  });

  const security = new SecurityEngine({
    providers,
    trustedDomains,
    timeoutMs: config.PROVIDER_TIMEOUT_MS,
    cache,
    redirectAnalyzer,
    redirectMode: "all",
    now,
    logger,
  });

  const moderation = new ModerationEngine({
    adapter: deps.adapter,
    security,
    groups,
    events,
    audit,
    memberAllowedDomains,
    logger,
  });

  const commands = new AdminCommandHandler({
    adapter: deps.adapter,
    groups,
    trustedDomains,
    memberAllowedDomains,
    events,
    audit,
    providers: providerStatusFromConfig(config),
    retentionDays: config.LOG_RETENTION_DAYS,
    now,
    logger,
  });

  const router = new MessageRouter({ adapter: deps.adapter, commands, moderation, logger });

  const runRetention = (): RetentionReport | undefined => {
    try {
      const report = purgeExpired({ events, cache, audit, logger }, config.LOG_RETENTION_DAYS);
      flushDeletedRecords(db);
      return report;
    } catch (err) {
      logger.error("retention run failed", { error: err });
      return undefined;
    }
  };

  const wipeUserData = (options?: { clearDomainLists?: boolean }): WipeUserDataReport =>
    wipeStoredUserData(db, { ...(options?.clearDomainLists !== undefined ? { clearDomainLists: options.clearDomainLists } : {}), now });

  // Single handler on the adapter: the router (commands first, moderation always).
  router.start();
  runRetention();

  const intervalMs = deps.purgeIntervalMs ?? DEFAULT_PURGE_INTERVAL_MS;
  let timer: NodeJS.Timeout | undefined;
  if (intervalMs > 0) {
    timer = setInterval(runRetention, intervalMs);
    timer.unref?.();
  }

  let stopped = false;
  const stop = (): void => {
    if (stopped) return;
    stopped = true;
    if (timer) clearInterval(timer);
    timer = undefined;
    if (ownsDb) {
      try {
        db.close();
      } catch (err) {
        logger.warn("database close failed", { error: err });
      }
    }
  };

  if (config.SECURITY_MODE === "off") {
    logger.warn("SECURITY_MODE=off: new groups start unprotected (only confirmed malicious links are blocked)");
  }
  logger.info("application wired", {
    defaultSecurityMode: config.SECURITY_MODE,
    providers: providers.map((p) => p.name),
    redirectMaxHops: config.REDIRECT_MAX_HOPS,
    retentionDays: config.LOG_RETENTION_DAYS,
  });

  return {
    config,
    logger,
    db,
    repositories: { groups, events, audit, trustedDomains, memberAllowedDomains, cache },
    security,
    moderation,
    commands,
    router,
    runRetention,
    wipeUserData,
    stop,
  };
}
