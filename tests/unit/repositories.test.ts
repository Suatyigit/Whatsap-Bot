import { describe, expect, it } from "vitest";
import { openDatabase } from "../../src/database/database.js";
import {
  AuditLogRepository,
  GroupsRepository,
  ProviderCacheRepository,
  SecurityEventsRepository,
  TrustedDomainsRepository,
} from "../../src/database/repositories/index.js";

function clock(start: string) {
  let t = new Date(start).getTime();
  return { now: () => new Date(t), advance: (ms: number) => void (t += ms) };
}

describe("repositories", () => {
  it("trusted domain add/remove writes audit_log", () => {
    const db = openDatabase(":memory:");
    const audit = new AuditLogRepository(db);
    const repo = new TrustedDomainsRepository(db, audit);
    repo.add("Example.test", "admin1");
    expect(repo.isTrusted("example.test")).toBe(true);
    expect(repo.remove("example.test", "admin1")).toBe(true);
    expect(repo.isTrusted("example.test")).toBe(false);
    expect(audit.list().map((r) => r.action).sort()).toEqual(["trusted_domain_added", "trusted_domain_removed"]);
  });

  it("expired trusted domain is not trusted", () => {
    const db = openDatabase(":memory:");
    const c = clock("2026-01-01T00:00:00Z");
    const repo = new TrustedDomainsRepository(db, new AuditLogRepository(db, c.now), c.now);
    repo.add("example.test", "a", new Date("2026-01-02T00:00:00Z"));
    expect(repo.isTrusted("example.test")).toBe(true);
    c.advance(2 * 86_400_000);
    expect(repo.isTrusted("example.test")).toBe(false);
  });

  it("provider cache honours expiry", () => {
    const db = openDatabase(":memory:");
    const c = clock("2026-01-01T00:00:00Z");
    const cache = new ProviderCacheRepository(db, c.now);
    cache.put("h1", "local", "safe", 1000);
    expect(cache.get("h1", "local")?.classification).toBe("safe");
    c.advance(2000);
    expect(cache.get("h1", "local")).toBeUndefined();
    expect(cache.purgeExpired()).toBe(1);
  });

  it("security events: retention purge and deletion", () => {
    const db = openDatabase(":memory:");
    const c = clock("2026-01-01T00:00:00Z");
    const group = new GroupsRepository(db, c.now).upsert("g1", "Test");
    const events = new SecurityEventsRepository(db, c.now);
    const base = {
      groupId: group.id,
      senderId: "s1",
      urlHash: "h",
      normalizedDomain: "example.test",
      threatLevel: "unknown" as const,
      moderationAction: "block" as const,
      deletionStatus: "classified" as const,
    };
    const oldId = events.insert(base);
    c.advance(40 * 86_400_000);
    const newId = events.insert(base);
    expect(events.purgeOlderThan(30)).toBe(1);
    expect(events.listRecent(group.id).map((e) => e.id)).toEqual([newId]);
    expect(events.deleteById(oldId)).toBe(false);
    expect(events.deleteById(newId)).toBe(true);
    events.insert(base);
    expect(events.deleteByGroup(group.id)).toBe(1);
  });
});
