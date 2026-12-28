// Moderation engine tests: mock WhatsApp adapter + stub/real security engine. No network, no real URLs.
import { beforeEach, describe, expect, it } from "vitest";
import { ModerationEngine, type ModerationOptions } from "../../src/core/moderation-engine.js";
import { SecurityEngine } from "../../src/core/security-engine.js";
import { openDatabase, type Db } from "../../src/database/database.js";
import {
  AuditLogRepository,
  GroupsRepository,
  SecurityEventsRepository,
} from "../../src/database/repositories/index.js";
import type { ThreatLevel } from "../../src/config/security-policy.js";
import type { UrlVerdict } from "../../src/security/threat-classifier.js";
import { createLogger } from "../../src/utils/logger.js";
import { MockProvider } from "../mocks/mock-provider.js";
import { MockWhatsApp, makeMessage } from "../mocks/mock-whatsapp.js";

const SAFE_URL = "https://safe.example.test/page";
const SUS_URL = "https://sus.example.test/login";
const BAD_URL = "https://bad.example.test/pay";
const UNK_URL = "https://unk.example.test/x";

function verdict(level: ThreatLevel, host: string): UrlVerdict {
  return {
    level,
    category: level === "safe" ? "none" : "other",
    confidence: "high",
    reasons: [],
    providers: [],
    trustedDomain: false,
    urlHash: `hash-${host}`,
    hostname: host,
  };
}

/** Stub security engine: level chosen by the URL's first label (safe/sus/bad/unk). */
class StubSecurity {
  readonly calls: string[][] = [];
  throws: Error | undefined;
  async analyzeMany(urls: readonly string[]): Promise<UrlVerdict[]> {
    this.calls.push([...urls]);
    if (this.throws) throw this.throws;
    return urls.map((u) => {
      const host = new URL(u).hostname;
      const level: ThreatLevel = host.startsWith("bad")
        ? "malicious"
        : host.startsWith("sus")
          ? "suspicious"
          : host.startsWith("unk")
            ? "unknown"
            : "safe";
      return verdict(level, host);
    });
  }
}

const ALL_TEXTS = (wa: MockWhatsApp): string[] => [
  ...wa.groupMessages.map((m) => m.text),
  ...wa.directMessages.map((m) => m.text),
];

function expectNoUrlOrDomain(texts: string[]): void {
  for (const t of texts) {
    expect(t).not.toMatch(/https?:\/\//i);
    expect(t).not.toMatch(/www\./i);
    expect(t).not.toMatch(/\b[a-z0-9-]+\.(com|net|org|edu|test|example|xyz|io|ly)\b/i);
  }
}

describe("ModerationEngine", () => {
  let db: Db;
  let wa: MockWhatsApp;
  let security: StubSecurity;
  let groups: GroupsRepository;
  let events: SecurityEventsRepository;
  let audit: AuditLogRepository;
  let logLines: string[];
  let engine: ModerationEngine;

  const build = (overrides: Partial<ModerationOptions> = {}): ModerationEngine =>
    new ModerationEngine({
      adapter: wa,
      security,
      groups,
      events,
      audit,
      logger: createLogger({ sink: (l) => logLines.push(l) }),
      ...overrides,
    });

  const eventRows = () => {
    const g = groups.getByWhatsappId("group1@g.us");
    return g ? events.listRecent(g.id) : [];
  };

  beforeEach(() => {
    db = openDatabase(":memory:");
    wa = new MockWhatsApp();
    wa.admins = new Set(["admin1@c.us", "admin2@c.us"]);
    security = new StubSecurity();
    groups = new GroupsRepository(db);
    events = new SecurityEventsRepository(db);
    audit = new AuditLogRepository(db);
    logLines = [];
    engine = build();
  });

  it("ignores normal text: no analysis, no deletion, no notification, no event", async () => {
    const out = await engine.handleMessage(makeMessage({ body: "see you at 5pm, bring notes.txt please" }));
    expect(out).toEqual({ handled: false, skipped: "no_urls" });
    expect(security.calls).toHaveLength(0);
    expect(wa.deletions).toHaveLength(0);
    expect(ALL_TEXTS(wa)).toHaveLength(0);
    expect(eventRows()).toHaveLength(0);
    expect(logLines).toHaveLength(0);
  });

  it("member sends a safe-looking URL: blocked, deletion confirmed, no alert needed", async () => {
    const out = await engine.handleMessage(makeMessage({ body: `look ${SAFE_URL}` }));
    expect(out).toMatchObject({ handled: true, senderRole: "member", deletion: "confirmed", groupNotification: "not_required" });
    expect(wa.deletions).toEqual([{ groupId: "group1@g.us", messageId: "msg-1" }]);
    expect(ALL_TEXTS(wa)).toHaveLength(0);
    const rows = eventRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      moderation_action: "block",
      deletion_status: "deletion_confirmed",
      normalized_domain: "safe.example.test",
      url_hash: "hash-safe.example.test",
      threat_level: "safe",
    });
  });

  it("member malicious URL: deleted, group AND admins notified, no URL in alerts", async () => {
    const out = await engine.handleMessage(makeMessage({ body: `click ${BAD_URL}` }));
    expect(out).toMatchObject({ handled: true, deletion: "confirmed", groupNotification: "sent" });
    expect(wa.groupMessages).toHaveLength(1);
    expect(wa.groupMessages[0]!.text).toContain("Sender: Group member");
    expect(wa.groupMessages[0]!.text).toContain("Risk level: MALICIOUS");
    expect(wa.groupMessages[0]!.text).toContain("Message blocked");
    expect(wa.directMessages.map((d) => d.userId).sort()).toEqual(["admin1@c.us", "admin2@c.us"]);
    expectNoUrlOrDomain(ALL_TEXTS(wa));
  });

  it("multiple URLs: every URL is analyzed, one bad URL blocks the message, one event per URL", async () => {
    const out = await engine.handleMessage(makeMessage({ body: `${SAFE_URL} and ${UNK_URL} and ${BAD_URL}` }));
    expect(security.calls[0]).toHaveLength(3);
    expect(out).toMatchObject({ handled: true, urlCount: 3, eventsRecorded: 3, deletion: "confirmed" });
    if (out.handled) expect(out.decision.messageLevel).toBe("malicious");
    expect(eventRows()).toHaveLength(3);
    expect(new Set(eventRows().map((r) => r.threat_level))).toEqual(new Set(["safe", "unknown", "malicious"]));
  });

  it("admin safe URL is allowed: nothing deleted or sent, event recorded as allow/classified", async () => {
    const out = await engine.handleMessage(makeMessage({ senderId: "admin1@c.us", body: SAFE_URL }));
    expect(out).toMatchObject({ handled: true, senderRole: "admin", deletion: "not_needed" });
    expect(wa.deletions).toHaveLength(0);
    expect(ALL_TEXTS(wa)).toHaveLength(0);
    expect(eventRows()[0]).toMatchObject({ moderation_action: "allow", deletion_status: "classified" });
  });

  it("admin suspicious URL: blocked and notified with a SUSPICIOUS label", async () => {
    await engine.handleMessage(makeMessage({ senderId: "admin1@c.us", body: SUS_URL }));
    expect(wa.deletions).toHaveLength(1);
    expect(wa.groupMessages[0]!.text).toContain("Sender: Administrator");
    expect(wa.groupMessages[0]!.text).toContain("Risk level: SUSPICIOUS");
    expectNoUrlOrDomain(ALL_TEXTS(wa));
  });

  it("admin malicious URL: blocked and notified with a MALICIOUS label", async () => {
    await engine.handleMessage(makeMessage({ senderId: "admin1@c.us", body: BAD_URL }));
    expect(wa.deletions).toHaveLength(1);
    expect(wa.groupMessages[0]!.text).toContain("Risk level: MALICIOUS");
    expect(wa.directMessages).toHaveLength(2);
  });

  it("admin unknown URL: blocked, labelled UNKNOWN only in alerts (no alert needed by policy)", async () => {
    const out = await engine.handleMessage(makeMessage({ senderId: "admin1@c.us", body: UNK_URL }));
    expect(out).toMatchObject({ handled: true, deletion: "confirmed" });
    if (out.handled) expect(out.decision).toMatchObject({ action: "block", messageLevel: "unknown", notify: false });
    expect(wa.deletions).toHaveLength(1);
    expect(eventRows()[0]).toMatchObject({ threat_level: "unknown", moderation_action: "block" });
  });

  it("URL in a media caption is inspected", async () => {
    const out = await engine.handleMessage(makeMessage({ body: "", caption: `photo ${BAD_URL}` }));
    expect(out).toMatchObject({ handled: true, deletion: "confirmed" });
    expect(security.calls).toHaveLength(1);
  });

  it("same URL in body and caption is analyzed once", async () => {
    await engine.handleMessage(makeMessage({ body: SAFE_URL, caption: SAFE_URL }));
    expect(security.calls[0]).toHaveLength(1);
  });

  it("shortener via the real SecurityEngine: member blocked, admin shortener not allowed", async () => {
    const real = new SecurityEngine({
      providers: [new MockProvider({ name: "mock", classification: "safe" })],
      trustedDomains: { isTrusted: () => false },
      timeoutMs: 1000,
    });
    const e = build({ security: real });
    const m = await e.handleMessage(makeMessage({ body: "https://bit.ly/abc123" }));
    expect(m).toMatchObject({ handled: true, senderRole: "member", deletion: "confirmed" });
    const a = await e.handleMessage(makeMessage({ senderId: "admin1@c.us", messageId: "msg-2", body: "https://bit.ly/abc123" }));
    expect(a).toMatchObject({ handled: true, senderRole: "admin", deletion: "confirmed" });
    if (a.handled) expect(a.decision.action).not.toBe("allow");
  });

  describe("deletion problems", () => {
    it("deletion failed (member, plain block): admins told immediately, group not told 'blocked'", async () => {
      wa.deleteResult = { status: "failed", reason: "boom" };
      const out = await engine.handleMessage(makeMessage({ body: SAFE_URL }));
      expect(out).toMatchObject({ handled: true, deletion: "failed", groupNotification: "not_required" });
      expect(wa.groupMessages).toHaveLength(0);
      expect(wa.directMessages).toHaveLength(2);
      for (const d of wa.directMessages) {
        expect(d.text).toContain("could NOT be removed");
        expect(d.text).not.toMatch(/blocked/i);
      }
      expect(eventRows()[0]).toMatchObject({ deletion_status: "deletion_failed" });
      expectNoUrlOrDomain(ALL_TEXTS(wa));
    });

    it("deletion failed with an alert: group text says NOT removed, never 'blocked'", async () => {
      wa.deleteResult = { status: "failed", reason: "boom" };
      await engine.handleMessage(makeMessage({ body: BAD_URL }));
      expect(wa.groupMessages[0]!.text).toContain("NOT removed");
      expect(wa.groupMessages[0]!.text).not.toMatch(/blocked/i);
      for (const d of wa.directMessages) expect(d.text).not.toMatch(/blocked/i);
      expect(eventRows()[0]).toMatchObject({ deletion_status: "deletion_failed" });
    });

    it("deletion unsupported is reported as not removed", async () => {
      wa.deleteResult = { status: "unsupported", reason: "bot is not admin" };
      const out = await engine.handleMessage(makeMessage({ body: BAD_URL }));
      expect(out).toMatchObject({ handled: true, deletion: "unsupported" });
      expect(wa.groupMessages[0]!.text).toContain("NOT removed");
      expect(wa.directMessages[0]!.text).toContain("not supported");
      expect(eventRows()[0]).toMatchObject({ deletion_status: "deletion_failed" });
    });

    it("adapter throwing during deletion counts as failed", async () => {
      wa.deleteThrows = new Error("socket closed");
      const out = await engine.handleMessage(makeMessage({ body: BAD_URL }));
      expect(out).toMatchObject({ handled: true, deletion: "failed" });
      expect(wa.directMessages).toHaveLength(2);
    });
  });

  describe("notification problems", () => {
    it("group notification fails: admins are still notified and the problem is audited", async () => {
      wa.groupSendThrows = new Error("send failed");
      const out = await engine.handleMessage(makeMessage({ body: BAD_URL }));
      expect(out).toMatchObject({ handled: true, deletion: "confirmed", groupNotification: "failed" });
      expect(wa.directMessages).toHaveLength(2);
      expect(audit.list().map((a) => a.target)).toContain("group_notification_failed");
    });

    it("one admin DM fails: the other admin is still notified and the problem is audited", async () => {
      wa.failDmFor.add("admin1@c.us");
      const out = await engine.handleMessage(makeMessage({ body: BAD_URL }));
      expect(wa.directMessages.map((d) => d.userId)).toEqual(["admin2@c.us"]);
      expect(out).toMatchObject({ adminNotification: { total: 2, sent: 1, failed: 1 } });
      expect(wa.groupMessages).toHaveLength(1);
      expect(audit.list().some((a) => a.target.startsWith("admin_notification_failed"))).toBe(true);
    });

    it("admin list unavailable: group still notified, problem audited", async () => {
      wa.listAdminsThrows = new Error("no participants");
      const out = await engine.handleMessage(makeMessage({ body: BAD_URL }));
      expect(out).toMatchObject({ groupNotification: "sent", adminNotification: { listFailed: true } });
      expect(audit.list().map((a) => a.target)).toContain("admin_list_unavailable");
    });

    it("no administrators to notify is audited, not silently ignored", async () => {
      wa.adminListOverride = [];
      await engine.handleMessage(makeMessage({ body: BAD_URL }));
      expect(audit.list().map((a) => a.target)).toContain("no_admins_to_notify");
    });
  });

  describe("failure handling (fail closed)", () => {
    it("admin verification error: admin is treated as a member (safe URL still blocked)", async () => {
      wa.adminCheckThrows = new Error("cannot read participants");
      const out = await engine.handleMessage(makeMessage({ senderId: "admin1@c.us", body: SAFE_URL }));
      expect(out).toMatchObject({ handled: true, senderRole: "member", deletion: "confirmed" });
      expect(wa.deletions).toHaveLength(1);
    });

    it("security engine failure: message is blocked as unknown, even for an admin", async () => {
      security.throws = new Error("engine down");
      const out = await engine.handleMessage(makeMessage({ senderId: "admin1@c.us", body: SAFE_URL }));
      expect(out).toMatchObject({ handled: true, analysisFailed: true, deletion: "confirmed" });
      if (out.handled) expect(out.decision).toMatchObject({ action: "block", messageLevel: "unknown" });
      expect(eventRows()[0]).toMatchObject({ threat_level: "unknown", url_hash: "unavailable" });
    });

    it("real SecurityEngine with a hanging provider: unknown => admin URL blocked", async () => {
      const real = new SecurityEngine({
        providers: [new MockProvider({ name: "slow", hang: true })],
        trustedDomains: { isTrusted: () => false },
        timeoutMs: 20,
      });
      const e = build({ security: real });
      const out = await e.handleMessage(makeMessage({ senderId: "admin1@c.us", body: SAFE_URL }));
      expect(out).toMatchObject({ handled: true, deletion: "confirmed" });
      expect(wa.deletions).toHaveLength(1);
    });

    it("database failures do not stop deletion or notification", async () => {
      const brokenGroups = {
        upsert: () => {
          throw new Error("db down");
        },
      };
      const brokenEvents = {
        insert: () => {
          throw new Error("db down");
        },
        updateDeletionStatus: () => {
          throw new Error("db down");
        },
      };
      const e = build({ groups: brokenGroups, events: brokenEvents });
      const out = await e.handleMessage(makeMessage({ body: BAD_URL }));
      expect(out).toMatchObject({ handled: true, deletion: "confirmed", eventsRecorded: 0, groupNotification: "sent" });
      expect(wa.deletions).toHaveLength(1);
    });

    it("event insert failure (group row OK) is logged and the flow continues", async () => {
      const brokenEvents = {
        insert: () => {
          throw new Error("disk full");
        },
        updateDeletionStatus: () => undefined,
      };
      const e = build({ events: brokenEvents });
      const out = await e.handleMessage(makeMessage({ body: BAD_URL }));
      expect(out).toMatchObject({ handled: true, deletion: "confirmed", eventsRecorded: 0 });
      expect(logLines.some((l) => l.includes("security event could not be recorded"))).toBe(true);
    });
  });

  describe("group settings", () => {
    it("disabled group is ignored", async () => {
      const g = groups.upsert("group1@g.us", "Test Group");
      db.prepare("UPDATE groups SET enabled = 0 WHERE id = ?").run(g.id);
      const out = await engine.handleMessage(makeMessage({ body: BAD_URL }));
      expect(out).toEqual({ handled: false, skipped: "group_disabled" });
      expect(wa.deletions).toHaveLength(0);
    });

    it("mode off still blocks confirmed malicious URLs but allows others", async () => {
      const g = groups.upsert("group1@g.us", "Test Group");
      groups.setSecurityMode(g.id, "off");
      const safe = await engine.handleMessage(makeMessage({ body: SAFE_URL }));
      expect(safe).toMatchObject({ handled: true, deletion: "not_needed" });
      const bad = await engine.handleMessage(makeMessage({ messageId: "msg-2", body: BAD_URL }));
      expect(bad).toMatchObject({ handled: true, deletion: "confirmed" });
    });
  });

  describe("privacy", () => {
    it("logs and stored events never contain full URLs or message text", async () => {
      await engine.handleMessage(makeMessage({ body: `secret words ${BAD_URL}?token=abc` }));
      const dump = logLines.join("\n") + JSON.stringify(eventRows()) + JSON.stringify(audit.list());
      expect(dump).not.toContain("token=abc");
      expect(dump).not.toContain("secret words");
      expect(dump).not.toContain("/pay");
    });
  });

  it("start() wires the handler; messages arriving through the adapter are moderated", async () => {
    engine.start();
    await wa.emit(makeMessage({ body: BAD_URL }));
    expect(wa.deletions).toHaveLength(1);
    expect(wa.groupMessages).toHaveLength(1);
  });

  it("start() handler never throws even if a collaborator misbehaves", async () => {
    const e = build({
      adapter: Object.assign(wa, {
        sendGroupMessage: () => {
          throw new Error("sync throw");
        },
      }),
    });
    e.start();
    await expect(wa.emit(makeMessage({ body: BAD_URL }))).resolves.toBeUndefined();
  });
});
