// Admin command handler, message router and retention tests. Mock WhatsApp + sample domains only.
import { beforeEach, describe, expect, it } from "vitest";
import {
  AdminCommandHandler,
  providerStatusFromConfig,
  type AdminCommandOptions,
} from "../../src/admin/admin-commands.js";
import { MessageRouter } from "../../src/admin/message-router.js";
import { purgeExpired } from "../../src/admin/retention.js";
import type { ThreatLevel } from "../../src/config/security-policy.js";
import { ModerationEngine } from "../../src/core/moderation-engine.js";
import { SecurityEngine } from "../../src/core/security-engine.js";
import { openDatabase, type Db } from "../../src/database/database.js";
import {
  AuditLogRepository,
  GroupsRepository,
  ProviderCacheRepository,
  SecurityEventsRepository,
  TrustedDomainsRepository,
} from "../../src/database/repositories/index.js";
import { LocalIntelligenceProvider } from "../../src/providers/local-intelligence.provider.js";
import type { UrlVerdict } from "../../src/security/threat-classifier.js";
import { createLogger } from "../../src/utils/logger.js";
import { MockProvider } from "../mocks/mock-provider.js";
import { MockWhatsApp, makeMessage } from "../mocks/mock-whatsapp.js";

const ADMIN = "admin1@c.us";
const MEMBER = "member1@c.us";
const GROUP = "group1@g.us";

const cmd = (text: string, senderId = ADMIN) => ({ groupId: GROUP, groupName: "Test Group", senderId, text });

describe("AdminCommandHandler", () => {
  let db: Db;
  let wa: MockWhatsApp;
  let groups: GroupsRepository;
  let events: SecurityEventsRepository;
  let audit: AuditLogRepository;
  let trusted: TrustedDomainsRepository;
  let handler: AdminCommandHandler;

  const build = (extra: Partial<AdminCommandOptions> = {}) =>
    new AdminCommandHandler({
      adapter: wa,
      groups,
      trustedDomains: trusted,
      events,
      audit,
      providers: { googleSafeBrowsing: false, virusTotal: false },
      logger: createLogger({ sink: () => undefined }),
      ...extra,
    });

  const mode = () => groups.getByWhatsappId(GROUP)?.security_mode;
  const auditActions = () => audit.list().map((r) => r.action);

  beforeEach(() => {
    db = openDatabase(":memory:");
    wa = new MockWhatsApp();
    wa.admins = new Set([ADMIN]);
    groups = new GroupsRepository(db);
    events = new SecurityEventsRepository(db);
    audit = new AuditLogRepository(db);
    trusted = new TrustedDomainsRepository(db, audit);
    groups.upsert(GROUP, "Test Group");
    handler = build();
  });

  // ------------------------------------------------------------ authorization

  it("a regular member cannot run any command: nothing changes, audit + short DM only", async () => {
    const attempts = ["/security off", "/allow-domain school.example", "/events clear confirm", "/reload", "/status"];
    for (const text of attempts) {
      const res = await handler.handle(cmd(text, MEMBER));
      expect(res).toMatchObject({ status: "unauthorized", reason: "not_admin" });
    }
    expect(mode()).toBe("strict");
    expect(trusted.list()).toHaveLength(0);
    expect(auditActions().filter((a) => a === "unauthorized_command")).toHaveLength(attempts.length);
    expect(audit.list().every((r) => r.actor === MEMBER)).toBe(true);
    // Replies are DMs to the member, never group messages, and reveal nothing.
    expect(wa.groupMessages).toHaveLength(0);
    expect(wa.directMessages).toHaveLength(attempts.length);
    expect(wa.directMessages.every((m) => m.userId === MEMBER && /not authorized/i.test(m.text))).toBe(true);
  });

  it("unauthorized attempts with invalid arguments are still unauthorized (no usage leak)", async () => {
    const res = await handler.handle(cmd("/security banana", MEMBER));
    expect(res.status).toBe("unauthorized");
    expect(wa.directMessages[0]?.text).not.toMatch(/usage/i);
  });

  it("admin verification ERROR fails closed: command is not executed", async () => {
    wa.adminCheckThrows = new Error("wwebjs exploded");
    const res = await handler.handle(cmd("/security off"));
    expect(res).toMatchObject({ status: "unauthorized", reason: "verification_failed" });
    expect(mode()).toBe("strict");
    expect(audit.list()[0]).toMatchObject({ action: "unauthorized_command", target: "security:admin_check_failed", actor: ADMIN });
    expect(wa.directMessages[0]?.text).toMatch(/could not be verified/i);
  });

  it("chat that merely starts with a slash is ignored silently for non-admins", async () => {
    for (const text of ["/ban someone", "/5 minutes", "hello"]) {
      expect(await handler.handle(cmd(text, MEMBER))).toEqual({ status: "ignored" });
    }
    expect(audit.list()).toHaveLength(0);
    expect(wa.directMessages).toHaveLength(0);
  });

  it("unknown command from an admin gets short help; invalid arguments get usage", async () => {
    const help = await handler.handle(cmd("/ban someone"));
    expect(help.status).toBe("help");
    if (help.status !== "ignored") expect(help.reply).toMatch(/\/status/);
    const bad = await handler.handle(cmd("/security banana"));
    expect(bad).toMatchObject({ status: "invalid", command: "security" });
    expect(mode()).toBe("strict");
  });

  it("malformed handler input is ignored", async () => {
    expect(await handler.handle({ groupId: "", senderId: ADMIN, text: "/status" })).toEqual({ status: "ignored" });
    expect(await handler.handle({ groupId: GROUP, senderId: "", text: "/status" })).toEqual({ status: "ignored" });
  });

  // ------------------------------------------------------------ commands

  it("/status shows mode, counts, providers; never a key", async () => {
    const SECRET = "AIza-super-secret-key-123";
    const providers = providerStatusFromConfig({
      GOOGLE_SAFE_BROWSING_API_KEY: SECRET,
      VIRUSTOTAL_ENABLED: false,
    });
    const h = build({ providers });
    const g = groups.getByWhatsappId(GROUP)!;
    events.insert({ groupId: g.id, senderId: MEMBER, urlHash: "h1", normalizedDomain: "bad.example", threatLevel: "malicious", moderationAction: "block_and_notify", deletionStatus: "deletion_confirmed" });
    const res = await h.handle(cmd("/status"));
    expect(res.status).toBe("executed");
    const reply = (res as { reply: string }).reply;
    expect(reply).toMatch(/Security mode: strict/);
    expect(reply).toMatch(/malicious 1/);
    expect(reply).toMatch(/Google Safe Browsing configured/);
    expect(reply).toMatch(/VirusTotal disabled/);
    expect(reply).not.toContain(SECRET);
    expect(wa.directMessages.at(-1)?.userId).toBe(ADMIN);
  });

  it("/status warns when no external provider is configured", async () => {
    const res = await handler.handle(cmd("/status"));
    expect((res as { reply: string }).reply).toMatch(/blocked as UNKNOWN/);
  });

  it("/security off writes the mode, warns, and is audited; /security strict restores", async () => {
    const off = await handler.handle(cmd("/security off"));
    expect(mode()).toBe("off");
    expect((off as { reply: string }).reply).toMatch(/only confirmed MALICIOUS/i);
    expect(audit.list()[0]).toMatchObject({ action: "security_mode_changed", actor: ADMIN });
    expect(audit.list()[0]?.target).toMatch(/:off$/);

    await handler.handle(cmd("/security strict"));
    expect(mode()).toBe("strict");
    expect(audit.list()[0]?.target).toMatch(/:strict$/);
  });

  it("/security reports a mode-change failure instead of claiming success", async () => {
    const h = build({
      groups: {
        getByWhatsappId: (id) => groups.getByWhatsappId(id),
        upsert: (id, n) => groups.upsert(id, n),
        setSecurityMode: () => {
          throw new Error("disk full");
        },
      },
    });
    const res = await h.handle(cmd("/security off"));
    expect(res.status).toBe("failed");
    expect((res as { reply: string }).reply).toMatch(/no change is confirmed/i);
    expect(mode()).toBe("strict");
  });

  it("/allow-domain and /remove-domain update the list and write audit records with the admin as actor", async () => {
    const add = await handler.handle(cmd("/allow-domain School.Example.edu"));
    expect(add.status).toBe("executed");
    expect(trusted.isTrusted("school.example.edu")).toBe(true);
    const reply = (add as { reply: string }).reply;
    expect(reply).toMatch(/does not make any URL safe/);
    expect(reply).toMatch(/never overrides a MALICIOUS/);
    expect(reply).not.toMatch(/https?:\/\//);
    expect(reply).toContain("school[.]example[.]edu");
    expect(audit.list()[0]).toMatchObject({ action: "trusted_domain_added", target: "school.example.edu", actor: ADMIN });

    const rm = await handler.handle(cmd("/remove-domain school.example.edu"));
    expect((rm as { reply: string }).reply).toMatch(/removed/);
    expect(trusted.isTrusted("school.example.edu")).toBe(false);
    expect(audit.list()[0]).toMatchObject({ action: "trusted_domain_removed", actor: ADMIN });

    const again = await handler.handle(cmd("/remove-domain school.example.edu"));
    expect((again as { reply: string }).reply).toMatch(/not in the trusted/);
    expect(auditActions().filter((a) => a === "trusted_domain_removed")).toHaveLength(1);
  });

  it("/allow-domain rejects URLs, IPs, userinfo, internal hosts and lookalikes; nothing is stored", async () => {
    const bad = [
      "/allow-domain https://school.example/login",
      "/allow-domain 203.0.113.9",
      "/allow-domain user@school.example",
      "/allow-domain intranet",
      "/allow-domain xn--pple-43d.example",
      "/allow-domain аpple.example",
    ];
    for (const text of bad) {
      const res = await handler.handle(cmd(text));
      expect(res.status, text).toBe("invalid");
    }
    expect(trusted.list()).toHaveLength(0);
    expect(auditActions()).not.toContain("trusted_domain_added");
  });

  it("/events lists hash prefixes and defanged domains only: no URL, no sender, no clickable domain", async () => {
    const g = groups.getByWhatsappId(GROUP)!;
    const levels: ThreatLevel[] = ["malicious", "suspicious", "unknown"];
    for (const [i, level] of levels.entries()) {
      events.insert({
        groupId: g.id,
        senderId: MEMBER,
        urlHash: `abcdef0123456789-${i}`,
        normalizedDomain: `bad${i}.example.test`,
        threatLevel: level,
        threatCategory: "phishing",
        moderationAction: "block_and_notify",
        deletionStatus: "deletion_confirmed",
      });
    }
    const res = await handler.handle(cmd("/events 2"));
    const reply = (res as { reply: string }).reply;
    expect(reply.split("\n").filter((l) => l.startsWith("#"))).toHaveLength(2);
    expect(reply).toMatch(/UNKNOWN/);
    expect(reply).toMatch(/MALICIOUS|SUSPICIOUS/);
    expect(reply).toMatch(/hash=abcdef01/);
    expect(reply).toMatch(/domain=bad\d\[\.\]example\[\.\]test/);
    expect(reply).not.toMatch(/https?:\/\//i);
    expect(reply).not.toMatch(/\b[a-z0-9-]+\.(example|test)\b/i);
    expect(reply).not.toContain(MEMBER);
    expect(reply).not.toContain("abcdef0123456789");
  });

  it("/events on an empty group says so", async () => {
    const res = await handler.handle(cmd("/events"));
    expect((res as { reply: string }).reply).toMatch(/No security events/);
  });

  it("/events clear needs explicit confirmation, deletes only this group's events and is audited", async () => {
    const g = groups.getByWhatsappId(GROUP)!;
    const other = groups.upsert("other@g.us", "Other");
    const ev = (groupId: number) =>
      events.insert({ groupId, senderId: MEMBER, urlHash: "h", normalizedDomain: "x.example", threatLevel: "unknown", moderationAction: "block", deletionStatus: "classified" });
    ev(g.id);
    ev(g.id);
    ev(other.id);

    await handler.handle(cmd("/events clear"));
    expect(events.listRecent(g.id)).toHaveLength(2);

    const res = await handler.handle(cmd("/events clear confirm"));
    expect((res as { reply: string }).reply).toMatch(/Deleted 2/);
    expect(events.listRecent(g.id)).toHaveLength(0);
    expect(events.listRecent(other.id)).toHaveLength(1);
    expect(audit.list()[0]).toMatchObject({ action: "security_events_cleared", actor: ADMIN });
  });

  it("/group-info reports info; a failing admin list is shown as unavailable", async () => {
    trusted.add("school.example.edu", ADMIN);
    wa.admins = new Set([ADMIN, "admin2@c.us"]);
    const ok = await build({ retentionDays: 30 }).handle(cmd("/group-info"));
    const reply = (ok as { reply: string }).reply;
    expect(reply).toMatch(/Name: Test Group/);
    expect(reply).toMatch(/Administrators \(live from WhatsApp\): 2/);
    expect(reply).toMatch(/retention 30 days/);
    expect(reply).toContain("school[.]example[.]edu");
    expect(reply).not.toContain("admin2@c.us");

    wa.listAdminsThrows = new Error("nope");
    const bad = await handler.handle(cmd("/group-info"));
    expect((bad as { reply: string }).reply).toMatch(/Administrators \(live from WhatsApp\): unavailable/);
  });

  it("/reload is honest about what it reloads", async () => {
    const none = await handler.handle(cmd("/reload"));
    const noneReply = (none as { reply: string }).reply;
    expect(noneReply).toMatch(/nothing is cached/);
    expect(noneReply).toMatch(/no reloadable source/);
    expect(noneReply).toMatch(/NOT reloaded/);

    const intel = new LocalIntelligenceProvider({ blocklist: ["old.example"] });
    const h = build({
      reloadBlocklist: () => {
        intel.replaceBlocklist(["a.example", "b.example"]);
        return 2;
      },
    });
    const res = await h.handle(cmd("/reload"));
    expect((res as { reply: string }).reply).toMatch(/reloaded, 2 entries/);
    expect(intel.isBlocklisted("a.example")).toBe(true);
    expect(intel.isBlocklisted("old.example")).toBe(false);
    expect(auditActions()).toContain("reload");
  });

  it("a failing reload source yields a failed result, not a success claim", async () => {
    const h = build({
      reloadBlocklist: () => {
        throw new Error("bad file");
      },
    });
    const res = await h.handle(cmd("/reload"));
    expect(res.status).toBe("failed");
  });

  it("a failed DM reply is reported (delivered=false) but the command still ran", async () => {
    wa.failDmFor.add(ADMIN);
    const res = await handler.handle(cmd("/security off"));
    expect(res).toMatchObject({ status: "executed", delivered: false });
    expect(mode()).toBe("off");
  });

  // ------------------------------------------------------------ trust semantics

  it("a trusted domain never overrides a malicious verdict (local blocklist and provider)", async () => {
    await handler.handle(cmd("/allow-domain evil.example.edu"));
    expect(trusted.isTrusted("evil.example.edu")).toBe(true);

    const blocklisted = new SecurityEngine({
      providers: [new LocalIntelligenceProvider({ blocklist: ["evil.example.edu"] })],
      trustedDomains: trusted,
      timeoutMs: 100,
    });
    const v1 = await blocklisted.analyze("https://evil.example.edu/login");
    expect(v1.level).toBe("malicious");
    expect(v1.trustedDomain).toBe(true);

    const mixed = new SecurityEngine({
      providers: [
        new MockProvider({ name: "gsb", classification: "malicious", category: "phishing" }),
        new MockProvider({ name: "vt", classification: "safe" }),
      ],
      trustedDomains: trusted,
      timeoutMs: 100,
    });
    expect((await mixed.analyze("https://evil.example.edu/login")).level).toBe("malicious");
  });

  it("a trusted domain without positive provider evidence is not a safe URL", async () => {
    await handler.handle(cmd("/allow-domain school.example.edu"));
    const engine = new SecurityEngine({
      providers: [new LocalIntelligenceProvider()],
      trustedDomains: trusted,
      timeoutMs: 100,
    });
    const v = await engine.analyze("https://school.example.edu/portal");
    expect(v.trustedDomain).toBe(true);
    expect(v.level).not.toBe("safe");
  });
});

// ---------------------------------------------------------------------------------------------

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

class StubSecurity {
  readonly calls: string[][] = [];
  async analyzeMany(urls: readonly string[]): Promise<UrlVerdict[]> {
    this.calls.push([...urls]);
    return urls.map((u) => {
      const host = new URL(/^https?:\/\//i.test(u) ? u : `http://${u}`).hostname;
      return verdict(host.startsWith("bad") ? "malicious" : host.startsWith("safe") ? "safe" : "unknown", host);
    });
  }
}

describe("MessageRouter (commands never bypass moderation)", () => {
  let db: Db;
  let wa: MockWhatsApp;
  let security: StubSecurity;
  let groups: GroupsRepository;
  let audit: AuditLogRepository;
  let trusted: TrustedDomainsRepository;
  let commands: AdminCommandHandler;
  let router: MessageRouter;

  beforeEach(() => {
    db = openDatabase(":memory:");
    wa = new MockWhatsApp();
    wa.admins = new Set([ADMIN]);
    security = new StubSecurity();
    groups = new GroupsRepository(db);
    audit = new AuditLogRepository(db);
    trusted = new TrustedDomainsRepository(db, audit);
    const events = new SecurityEventsRepository(db);
    const logger = createLogger({ sink: () => undefined });
    commands = new AdminCommandHandler({
      adapter: wa,
      groups,
      trustedDomains: trusted,
      events,
      audit,
      providers: { googleSafeBrowsing: false, virusTotal: false },
      logger,
    });
    const moderation = new ModerationEngine({ adapter: wa, security, groups, events, audit, logger });
    router = new MessageRouter({ adapter: wa, commands, moderation, logger });
  });

  it("member command carrying a URL: refused as a command AND the message is still moderated and deleted", async () => {
    const out = await router.route(makeMessage({ senderId: MEMBER, body: "/allow-domain https://bad.example.test/x" }));
    expect(out.command).toMatchObject({ status: "unauthorized" });
    expect(out.moderation).toMatchObject({ handled: true, senderRole: "member", deletion: "confirmed" });
    expect(security.calls).toHaveLength(1);
    expect(wa.deletions).toHaveLength(1);
    expect(trusted.list()).toHaveLength(0);
  });

  it("admin command with a URL argument: invalid as a command, and the URL is still analyzed", async () => {
    const out = await router.route(makeMessage({ senderId: ADMIN, body: "/allow-domain https://bad.example.test/x" }));
    expect(out.command).toMatchObject({ status: "invalid" });
    expect(out.moderation).toMatchObject({ handled: true, senderRole: "admin", deletion: "confirmed" });
    expect(trusted.list()).toHaveLength(0);
    expect(wa.deletions).toHaveLength(1);
  });

  it("admin /allow-domain with a bare domain executes and the domain text is still scanned", async () => {
    const out = await router.route(makeMessage({ senderId: ADMIN, body: "/allow-domain school.edu" }));
    expect(out.command).toMatchObject({ status: "executed", command: "allow-domain" });
    expect(trusted.isTrusted("school.edu")).toBe(true);
    expect(out.moderation.handled).toBe(true);
    expect(security.calls).toHaveLength(1); // moderation was NOT skipped
  });

  it("a crashing command handler does not stop moderation", async () => {
    const crashing = new MessageRouter({
      adapter: wa,
      commands: {
        handle: async () => {
          throw new Error("boom");
        },
      },
      moderation: new ModerationEngine({
        adapter: wa,
        security,
        groups,
        events: new SecurityEventsRepository(db),
        audit,
      }),
    });
    const out = await crashing.route(makeMessage({ senderId: MEMBER, body: "/x https://bad.example.test/y" }));
    expect(out.command).toBeUndefined();
    expect(out.moderation).toMatchObject({ handled: true, deletion: "confirmed" });
  });

  it("plain messages skip the command path entirely; start() wires the adapter handler", async () => {
    router.start();
    await wa.emit(makeMessage({ senderId: MEMBER, body: "see you tomorrow" }));
    await wa.emit(makeMessage({ senderId: MEMBER, body: "/status" }));
    expect(audit.list().map((r) => r.action)).toEqual(["unauthorized_command"]);
    expect(security.calls).toHaveLength(0);
    // A thrown error inside routing never escapes the adapter callback.
    const bad = new MessageRouter({
      adapter: wa,
      commands,
      moderation: {
        handleMessage: async () => {
          throw new Error("x");
        },
      },
    });
    bad.start();
    await expect(wa.emit(makeMessage({ body: "hi" }))).resolves.toBeUndefined();
  });
});

// ---------------------------------------------------------------------------------------------

describe("retention purgeExpired", () => {
  function setup() {
    let t = new Date("2026-11-05T00:00:00Z").getTime();
    const clock = { now: () => new Date(t), advanceDays: (d: number) => void (t += d * 86_400_000) };
    const db = openDatabase(":memory:");
    const groups = new GroupsRepository(db);
    const g = groups.upsert(GROUP, "Test Group");
    const events = new SecurityEventsRepository(db, clock.now);
    const cache = new ProviderCacheRepository(db, clock.now);
    const audit = new AuditLogRepository(db, clock.now);
    const ev = (hash: string) =>
      events.insert({ groupId: g.id, senderId: MEMBER, urlHash: hash, normalizedDomain: "x.example", threatLevel: "unknown", moderationAction: "block", deletionStatus: "classified" });
    return { clock, g, events, cache, audit, ev };
  }

  it("removes events older than the window and expired cache rows, keeps the rest, and audits", () => {
    const { clock, g, events, cache, audit, ev } = setup();
    ev("old");
    cache.put("hc-old", "gsb", "safe", 60_000);
    clock.advanceDays(40);
    ev("new");
    cache.put("hc-new", "gsb", "safe", 3_600_000);

    const report = purgeExpired({ events, cache, audit }, 30);
    expect(report).toEqual({ eventsRemoved: 1, cacheRemoved: 1, failed: [] });
    expect(events.listRecent(g.id).map((e) => e.url_hash)).toEqual(["new"]);
    expect(cache.get("hc-new", "gsb")).toBeDefined();
    expect(audit.list()[0]).toMatchObject({ action: "retention_purge", actor: "system" });
  });

  it("rejects invalid retention values without deleting anything", () => {
    const { g, events, cache, ev } = setup();
    ev("a");
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 100000]) {
      expect(() => purgeExpired({ events, cache }, bad), String(bad)).toThrow();
    }
    expect(events.listRecent(g.id)).toHaveLength(1);
  });

  it("one failing step does not block the other", () => {
    const { cache } = setup();
    const report = purgeExpired(
      {
        events: {
          purgeOlderThan: () => {
            throw new Error("db locked");
          },
        },
        cache,
      },
      30,
    );
    expect(report.failed).toEqual(["events"]);
    expect(report.eventsRemoved).toBe(0);
  });
});
