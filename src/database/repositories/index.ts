import type { Db } from "../database.js";
import type { DeletionStatus, ModerationAction, SecurityMode, ThreatLevel } from "../../config/security-policy.js";

const iso = (d: Date) => d.toISOString();

// ---------- groups ----------
export interface GroupRow {
  id: number;
  whatsapp_group_id: string;
  group_name: string;
  security_mode: SecurityMode;
  enabled: number;
  created_at: string;
}

export class GroupsRepository {
  constructor(
    private readonly db: Db,
    private readonly now: () => Date = () => new Date(),
    /** Mode given to groups seen for the first time; existing groups keep theirs. */
    private readonly defaultMode: SecurityMode = "strict",
  ) {}

  /** Writes only when something changes. An empty name means "unknown" and keeps the stored one. */
  upsert(whatsappGroupId: string, groupName: string): GroupRow {
    const existing = this.getByWhatsappId(whatsappGroupId);
    if (existing && (groupName === "" || existing.group_name === groupName)) return existing;
    this.db
      .prepare(
        `INSERT INTO groups (whatsapp_group_id, group_name, security_mode, created_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(whatsapp_group_id) DO UPDATE SET group_name = excluded.group_name`,
      )
      .run(whatsappGroupId, groupName, this.defaultMode, iso(this.now()));
    return this.getByWhatsappId(whatsappGroupId) as GroupRow;
  }

  getByWhatsappId(whatsappGroupId: string): GroupRow | undefined {
    return this.db.prepare("SELECT * FROM groups WHERE whatsapp_group_id = ?").get(whatsappGroupId) as
      | GroupRow
      | undefined;
  }

  setSecurityMode(id: number, mode: SecurityMode): void {
    this.db.prepare("UPDATE groups SET security_mode = ? WHERE id = ?").run(mode, id);
  }

  count(): number {
    const row = this.db.prepare("SELECT COUNT(*) AS n FROM groups").get() as { n: number } | undefined;
    return Number(row?.n ?? 0);
  }
}

// ---------- administrators ----------
export class AdministratorsRepository {
  constructor(private readonly db: Db, private readonly now: () => Date = () => new Date()) {}

  /** Replaces the verified admin list for a group with the given user ids. */
  replaceForGroup(groupId: number, userIds: readonly string[]): void {
    this.db.prepare("DELETE FROM administrators WHERE group_id = ?").run(groupId);
    const insert = this.db.prepare(
      "INSERT INTO administrators (group_id, whatsapp_user_id, verified_at) VALUES (?, ?, ?)",
    );
    for (const id of new Set(userIds)) insert.run(groupId, id, iso(this.now()));
  }

  isAdmin(groupId: number, userId: string): boolean {
    return (
      this.db
        .prepare("SELECT 1 AS x FROM administrators WHERE group_id = ? AND whatsapp_user_id = ?")
        .get(groupId, userId) !== undefined
    );
  }

  listForGroup(groupId: number): string[] {
    const rows = this.db
      .prepare("SELECT whatsapp_user_id FROM administrators WHERE group_id = ? ORDER BY id")
      .all(groupId) as Array<{ whatsapp_user_id: string }>;
    return rows.map((r) => r.whatsapp_user_id);
  }
}

// ---------- audit log ----------
export interface AuditRow {
  id: number;
  action: string;
  target: string;
  actor: string;
  created_at: string;
}

export class AuditLogRepository {
  constructor(private readonly db: Db, private readonly now: () => Date = () => new Date()) {}

  record(action: string, target: string, actor: string): void {
    this.db
      .prepare("INSERT INTO audit_log (action, target, actor, created_at) VALUES (?, ?, ?, ?)")
      .run(action, target, actor, iso(this.now()));
  }

  list(limit = 100): AuditRow[] {
    return this.db.prepare("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?").all(limit) as unknown as AuditRow[];
  }
}

// ---------- trusted domains ----------
export interface TrustedDomainRow {
  id: number;
  domain: string;
  approved_by: string;
  created_at: string;
  expires_at: string | null;
}

export class TrustedDomainsRepository {
  constructor(
    private readonly db: Db,
    private readonly audit: AuditLogRepository,
    private readonly now: () => Date = () => new Date(),
  ) {}

  add(domain: string, approvedBy: string, expiresAt?: Date): void {
    const d = domain.trim().toLowerCase();
    this.db
      .prepare(
        `INSERT INTO trusted_domains (domain, approved_by, created_at, expires_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(domain) DO UPDATE SET approved_by = excluded.approved_by, expires_at = excluded.expires_at`,
      )
      .run(d, approvedBy, iso(this.now()), expiresAt ? iso(expiresAt) : null);
    this.audit.record("trusted_domain_added", d, approvedBy);
  }

  remove(domain: string, actor: string): boolean {
    const d = domain.trim().toLowerCase();
    const res = this.db.prepare("DELETE FROM trusted_domains WHERE domain = ?").run(d);
    const removed = Number(res.changes) > 0;
    if (removed) this.audit.record("trusted_domain_removed", d, actor);
    return removed;
  }

  /** True only for an exact, non-expired entry. Trust is per-domain, never a "safe URL" verdict. */
  isTrusted(domain: string): boolean {
    const row = this.db
      .prepare("SELECT expires_at FROM trusted_domains WHERE domain = ?")
      .get(domain.trim().toLowerCase()) as { expires_at: string | null } | undefined;
    if (!row) return false;
    return row.expires_at === null || row.expires_at > iso(this.now());
  }

  list(): TrustedDomainRow[] {
    return this.db.prepare("SELECT * FROM trusted_domains ORDER BY domain").all() as unknown as TrustedDomainRow[];
  }
}

// ---------- member-allowed domains ----------
export interface MemberAllowedDomainRow {
  id: number;
  domain: string;
  approved_by: string;
  created_at: string;
}

/**
 * Domains group MEMBERS may link to (optional administrator-managed exception to the strict member-link rule).
 * The list is persisted, starts empty, and is managed by administrators. A match never makes a URL safe:
 * the policy still requires a SAFE verdict (see policy-engine.ts).
 */
export class MemberAllowedDomainsRepository {
  constructor(
    private readonly db: Db,
    private readonly audit: AuditLogRepository,
    private readonly now: () => Date = () => new Date(),
  ) {}

  add(domain: string, approvedBy: string): void {
    const d = domain.trim().toLowerCase();
    this.db
      .prepare(
        `INSERT INTO member_allowed_domains (domain, approved_by, created_at) VALUES (?, ?, ?)
         ON CONFLICT(domain) DO UPDATE SET approved_by = excluded.approved_by`,
      )
      .run(d, approvedBy, iso(this.now()));
    this.audit.record("member_domain_added", d, approvedBy);
  }

  remove(domain: string, actor: string): boolean {
    const d = domain.trim().toLowerCase();
    const res = this.db.prepare("DELETE FROM member_allowed_domains WHERE domain = ?").run(d);
    const removed = Number(res.changes) > 0;
    if (removed) this.audit.record("member_domain_removed", d, actor);
    return removed;
  }

  list(): MemberAllowedDomainRow[] {
    return this.db
      .prepare("SELECT * FROM member_allowed_domains ORDER BY domain")
      .all() as unknown as MemberAllowedDomainRow[];
  }

  /** True when `hostname` equals a listed domain or is a subdomain of one (label boundary, never a suffix match). */
  matches(hostname: string): boolean {
    const h = hostname.trim().toLowerCase().replace(/\.$/, "");
    if (h === "") return false;
    return this.list().some((row) => h === row.domain || h.endsWith(`.${row.domain}`));
  }
}

// ---------- provider cache ----------
export interface CacheEntry {
  classification: ThreatLevel;
  checked_at: string;
  expires_at: string;
}

export class ProviderCacheRepository {
  constructor(private readonly db: Db, private readonly now: () => Date = () => new Date()) {}

  put(urlHash: string, provider: string, classification: ThreatLevel, ttlMs: number): void {
    const checked = this.now();
    this.db
      .prepare(
        `INSERT INTO provider_cache (url_hash, provider, classification, checked_at, expires_at) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(url_hash, provider) DO UPDATE SET classification = excluded.classification,
           checked_at = excluded.checked_at, expires_at = excluded.expires_at`,
      )
      .run(urlHash, provider, classification, iso(checked), iso(new Date(checked.getTime() + ttlMs)));
  }

  /** Returns the entry only if it has not expired. */
  get(urlHash: string, provider: string): CacheEntry | undefined {
    const row = this.db
      .prepare(
        "SELECT classification, checked_at, expires_at FROM provider_cache WHERE url_hash = ? AND provider = ? AND expires_at > ?",
      )
      .get(urlHash, provider, iso(this.now())) as CacheEntry | undefined;
    return row;
  }

  purgeExpired(): number {
    return Number(this.db.prepare("DELETE FROM provider_cache WHERE expires_at <= ?").run(iso(this.now())).changes);
  }

  deleteAll(): number {
    return Number(this.db.prepare("DELETE FROM provider_cache").run().changes);
  }
}

// ---------- security events ----------
export interface NewSecurityEvent {
  groupId: number;
  senderId: string;
  urlHash: string;
  normalizedDomain: string;
  threatLevel: ThreatLevel;
  threatCategory?: string;
  moderationAction: ModerationAction;
  deletionStatus: DeletionStatus;
}

export interface SecurityEventRow {
  id: number;
  group_id: number;
  sender_id: string;
  url_hash: string;
  normalized_domain: string;
  threat_level: ThreatLevel;
  threat_category: string;
  moderation_action: ModerationAction;
  deletion_status: DeletionStatus;
  created_at: string;
}

export class SecurityEventsRepository {
  constructor(private readonly db: Db, private readonly now: () => Date = () => new Date()) {}

  insert(e: NewSecurityEvent): number {
    const res = this.db
      .prepare(
        `INSERT INTO security_events (group_id, sender_id, url_hash, normalized_domain, threat_level,
           threat_category, moderation_action, deletion_status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        e.groupId,
        e.senderId,
        e.urlHash,
        e.normalizedDomain,
        e.threatLevel,
        e.threatCategory ?? "",
        e.moderationAction,
        e.deletionStatus,
        iso(this.now()),
      );
    return Number(res.lastInsertRowid);
  }

  /** True if a previous event for this URL hash was classified malicious (previously identified threat). */
  hasMaliciousRecord(urlHash: string): boolean {
    return (
      this.db
        .prepare("SELECT 1 AS x FROM security_events WHERE url_hash = ? AND threat_level = 'malicious' LIMIT 1")
        .get(urlHash) !== undefined
    );
  }

  updateDeletionStatus(id: number, status: DeletionStatus): void {
    this.db.prepare("UPDATE security_events SET deletion_status = ? WHERE id = ?").run(status, id);
  }

  listRecent(groupId: number, limit = 20): SecurityEventRow[] {
    return this.db
      .prepare("SELECT * FROM security_events WHERE group_id = ? ORDER BY id DESC LIMIT ?")
      .all(groupId, limit) as unknown as SecurityEventRow[];
  }

  /** Event counts per threat level for one group (levels with no events are 0). */
  countByLevel(groupId: number): Record<ThreatLevel, number> {
    const counts: Record<ThreatLevel, number> = { safe: 0, suspicious: 0, malicious: 0, unknown: 0 };
    const rows = this.db
      .prepare("SELECT threat_level, COUNT(*) AS n FROM security_events WHERE group_id = ? GROUP BY threat_level")
      .all(groupId) as Array<{ threat_level: ThreatLevel; n: number }>;
    for (const r of rows) counts[r.threat_level] = Number(r.n);
    return counts;
  }

  /** Deletes events older than `days` days. Returns number removed. */
  purgeOlderThan(days: number): number {
    const cutoff = new Date(this.now().getTime() - days * 86_400_000);
    return Number(this.db.prepare("DELETE FROM security_events WHERE created_at < ?").run(iso(cutoff)).changes);
  }

  deleteById(id: number): boolean {
    return Number(this.db.prepare("DELETE FROM security_events WHERE id = ?").run(id).changes) > 0;
  }

  deleteByGroup(groupId: number): number {
    return Number(this.db.prepare("DELETE FROM security_events WHERE group_id = ?").run(groupId).changes);
  }

  countAll(): number {
    const row = this.db.prepare("SELECT COUNT(*) AS n FROM security_events").get() as { n: number } | undefined;
    return Number(row?.n ?? 0);
  }

  deleteAll(): number {
    return Number(this.db.prepare("DELETE FROM security_events").run().changes);
  }
}

/**
 * Applies pending changes to the database file and empties the write-ahead log, so that (with secure_delete on)
 * deleted rows are really gone from disk.
 */
export function flushDeletedRecords(db: Db): void {
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
}

export interface WipeUserDataOptions {
  /** Also clear trusted_domains and member_allowed_domains tables (otherwise only redact approved_by). */
  clearDomainLists?: boolean;
  now?: () => Date;
}

export interface WipeUserDataReport {
  eventsRemoved: number;
  groupsRemoved: number;
  auditRemoved: number;
  cacheRemoved: number;
  domainsCleared: boolean;
}

/**
 * Removes stored user, group and event records from SQLite in a single transaction, and either clears or
 * anonymizes the actor column on domain allowlists. Records a fresh audit entry noting the reset.
 */
export function wipeStoredUserData(db: Db, options: WipeUserDataOptions = {}): WipeUserDataReport {
  const now = options.now ?? (() => new Date());
  const clearDomains = options.clearDomainLists === true;
  db.exec("BEGIN");
  try {
    const eventsRemoved = Number(db.prepare("DELETE FROM security_events").run().changes);
    db.prepare("DELETE FROM administrators").run();
    const groupsRemoved = Number(db.prepare("DELETE FROM groups").run().changes);
    const auditRemoved = Number(db.prepare("DELETE FROM audit_log").run().changes);
    const cacheRemoved = Number(db.prepare("DELETE FROM provider_cache").run().changes);
    if (clearDomains) {
      db.prepare("DELETE FROM trusted_domains").run();
      db.prepare("DELETE FROM member_allowed_domains").run();
    } else {
      db.prepare("UPDATE trusted_domains SET approved_by = 'redacted'").run();
      db.prepare("UPDATE member_allowed_domains SET approved_by = 'redacted'").run();
    }
    db.prepare("INSERT INTO audit_log (action, target, actor, created_at) VALUES (?, ?, ?, ?)").run(
      "user_data_wiped",
      clearDomains ? "all_records_and_domains" : "user_and_group_records",
      "local-panel",
      iso(now()),
    );
    db.exec("COMMIT");
    try {
      // Rewrites the file so nothing deleted earlier stays readable in unused pages or the write-ahead log.
      db.exec("VACUUM");
      flushDeletedRecords(db);
    } catch {
      // the wipe itself is committed; SQLite checkpoints again later
    }
    return { eventsRemoved, groupsRemoved, auditRemoved, cacheRemoved, domainsCleared: clearDomains };
  } catch (err) {
    try {
      db.exec("ROLLBACK");
    } catch {
      // ignore rollback error
    }
    throw err;
  }
}
