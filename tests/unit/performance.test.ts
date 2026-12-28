// Guards for the performance work: less work per message, without changing any moderation decision.
import { afterEach, describe, expect, it, vi } from "vitest";
import { needsMessageDetails } from "../../src/admin/message-router.js";
import { ModerationEngine } from "../../src/core/moderation-engine.js";
import { SecurityEngine } from "../../src/core/security-engine.js";
import { openDatabase } from "../../src/database/database.js";
import {
  AuditLogRepository,
  GroupsRepository,
  MemberAllowedDomainsRepository,
  SecurityEventsRepository,
} from "../../src/database/repositories/index.js";
import type { SecurityProvider } from "../../src/providers/security-provider.interface.js";
import type { RedirectAnalysis } from "../../src/security/redirect-analyzer.js";
import type { UrlVerdict } from "../../src/security/threat-classifier.js";
import { extractUrls } from "../../src/security/url-extractor.js";
import type { GroupMessage } from "../../src/whatsapp/whatsapp-adapter.interface.js";
import { WwebjsAdapter, type WwebjsLoader } from "../../src/whatsapp/wwebjs-adapter.js";
import { MockProvider } from "../mocks/mock-provider.js";
import { MockWhatsApp, makeMessage } from "../mocks/mock-whatsapp.js";

const tick = () => new Promise((r) => setTimeout(r, 5));

describe("url extraction cost", () => {
  it("stays fast on a maximum-length message of closing brackets", () => {
    const started = performance.now();
    expect(extractUrls(`http://x.test/${")".repeat(65_000)}`).map((u) => u.raw)).toEqual(["http://x.test/"]);
    expect(performance.now() - started).toBeLessThan(1000); // was ~12 s
  });

  it("still keeps balanced brackets and drops unbalanced ones", () => {
    const raw = (t: string) => extractUrls(t).map((u) => u.raw);
    expect(raw("(see https://x.test/a_(b))")).toEqual(["https://x.test/a_(b)"]);
    expect(raw("https://x.test/a).]}!")).toEqual(["https://x.test/a"]);
  });
});

describe("adapter lookups per message", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  async function setup(pupPage?: unknown) {
    const listeners = new Map<string, (m: unknown) => Promise<void>>();
    class FakeClient {
      pupPage = pupPage;
      on(event: string, cb: (m: unknown) => Promise<void>) {
        listeners.set(event, cb);
      }
      async getChatById() {
        return { isGroup: true, participants: [{ id: { _serialized: "library@c.us" }, isAdmin: true }] };
      }
    }
    const loader: WwebjsLoader = async () => ({ Client: FakeClient as never, LocalAuth: class {} as never });
    const adapter = await WwebjsAdapter.create({ loader, needsDetails: needsMessageDetails });
    const got: GroupMessage[] = [];
    adapter.onGroupMessage((m) => void got.push(m));
    return { adapter, got, receive: (m: unknown) => listeners.get("message")!(m) };
  }
  const incoming = (body: string, extra: object = {}) => ({
    id: { _serialized: "m1" }, from: "g1@g.us", author: "member@c.us", body, timestamp: 1_700_000_000,
    getChat: vi.fn(async () => ({ name: "Class A" })),
    getContact: vi.fn(async () => ({ pushname: "Ada", number: "15550100123" })),
    ...extra,
  });

  it("skips group and sender lookups for ordinary chat but still delivers the message", async () => {
    const { got, receive } = await setup();
    const msg = incoming("see you tomorrow at 5pm");
    await receive(msg);
    expect(msg.getChat).not.toHaveBeenCalled();
    expect(msg.getContact).not.toHaveBeenCalled();
    expect(got).toHaveLength(1);
  });

  it.each(["look https://x.test/a", "x[.]com", "/status", "  /status"])("resolves both for %j", async (body) => {
    const { got, receive } = await setup();
    await receive(incoming(body));
    expect(got[0]).toMatchObject({ groupName: "Class A", senderName: "Ada", senderPhone: "15550100123" });
  });

  it("a hanging group lookup cannot hold back moderation", async () => {
    vi.useFakeTimers();
    const { got, receive } = await setup();
    const done = receive(incoming("https://x.test/a", { getChat: () => new Promise(() => undefined) }));
    await vi.advanceTimersByTimeAsync(3000);
    await done;
    expect(got[0]).toMatchObject({ senderName: "Ada" });
    expect(got[0]).not.toHaveProperty("groupName");
  });

  it("reads administrators from the page, converting only administrators; falls back when the list is empty", async () => {
    const toPn = vi.fn((id: string) => id.replace("@lid", "@c.us"));
    let participants: unknown[] = [
      { id: "1@lid", isAdmin: true },
      { id: "2@lid", isSuperAdmin: true },
      ...Array.from({ length: 500 }, (_, i) => ({ id: `m${i}@lid` })),
    ];
    const modules: Record<string, unknown> = {
      WAWebWidFactory: { createWid: (s: string) => s },
      WAWebLidMigrationUtils: { toPn },
      WAWebCollections: {
        Chat: { get: () => ({ groupMetadata: { participants: { getModelsArray: () => participants } } }) },
        Msg: { getModelsArray: () => [] },
      },
    };
    vi.stubGlobal("window", { require: (n: string) => modules[n] });
    const { adapter } = await setup({ evaluate: async (fn: (...a: unknown[]) => unknown, ...a: unknown[]) => fn(...a) });

    expect(await adapter.listGroupAdmins("g1@g.us")).toEqual(["1@c.us", "2@c.us"]);
    expect(toPn).toHaveBeenCalledTimes(2);
    expect(await adapter.isSenderAdmin("g1@g.us", "1@lid")).toBe(true);
    expect(await adapter.isSenderAdmin("g1@g.us", "2@c.us")).toBe(true);
    expect(await adapter.isSenderAdmin("g1@g.us", "m3@lid")).toBe(false);

    participants = [{ id: "m1@lid" }]; // loaded, but nobody is an administrator: no fallback
    expect(await adapter.listGroupAdmins("g1@g.us")).toEqual([]);
    participants = [];
    expect(await adapter.listGroupAdmins("g1@g.us")).toEqual(["library@c.us"]);
  });
});

describe("early deletion", () => {
  function setup() {
    const db = openDatabase(":memory:");
    const wa = new MockWhatsApp();
    const audit = new AuditLogRepository(db);
    const allowed = new MemberAllowedDomainsRepository(db, audit);
    const groups = new GroupsRepository(db);
    const events = new SecurityEventsRepository(db);
    let finish!: (level: UrlVerdict["level"]) => void;
    const security = {
      analyzeMany: (urls: readonly string[]) =>
        new Promise<UrlVerdict[]>((resolve) => {
          finish = (level) =>
            resolve(urls.map((u) => ({
              level, category: "other", confidence: "high", reasons: [], providers: [], trustedDomain: false,
              urlHash: "h", hostname: new URL(u).hostname,
            })));
        }),
    };
    const engine = new ModerationEngine({ adapter: wa, security, groups, events, audit, memberAllowedDomains: allowed });
    return { wa, allowed, groups, events, engine, finish: (l: UrlVerdict["level"]) => finish(l) };
  }

  it("removes a member link while the analysis is still running, then alerts and records as before", async () => {
    const s = setup();
    const out = s.engine.handleMessage(makeMessage({ body: "https://evil.test/a" }));
    await tick();
    expect(s.wa.deletions).toHaveLength(1);
    expect(s.wa.groupMessages).toHaveLength(0);
    s.finish("malicious");
    expect(await out).toMatchObject({ deletion: "confirmed", decision: { action: "block_and_notify" }, groupNotification: "sent" });
    expect(s.wa.deletions).toHaveLength(1);
    expect(s.events.listRecent(1)[0]).toMatchObject({ threat_level: "malicious", deletion_status: "deletion_confirmed" });
  });

  it("waits for the analysis for administrators, allow-listed hosts and security mode off", async () => {
    const admin = setup();
    const a = admin.engine.handleMessage(makeMessage({ senderId: "admin1@c.us", body: "https://ok.test/" }));
    const listed = setup();
    listed.allowed.add("ok.test", "admin1@c.us");
    const l = listed.engine.handleMessage(makeMessage({ body: "https://www.ok.test/" }));
    const off = setup();
    off.groups.setSecurityMode(off.groups.upsert("group1@g.us", "Test Group").id, "off");
    const o = off.engine.handleMessage(makeMessage({ body: "https://ok.test/" }));
    await tick();
    for (const s of [admin, listed, off]) {
      expect(s.wa.deletions).toHaveLength(0);
      s.finish("safe");
    }
    for (const out of await Promise.all([a, l, o])) expect(out).toMatchObject({ deletion: "not_needed" });
  });

  it("an allow-list change during the analysis cannot turn a removed message into an allowed one", async () => {
    const s = setup();
    const out = s.engine.handleMessage(makeMessage({ body: "https://ok.test/" }));
    await tick();
    s.allowed.add("ok.test", "admin1@c.us");
    s.finish("safe");
    expect(await out).toMatchObject({ deletion: "confirmed", decision: { action: "block" } });
  });
});

describe("security engine concurrency", () => {
  const engine = (providers: SecurityProvider[], extra: object = {}) =>
    new SecurityEngine({ providers, trustedDomains: { isTrusted: () => false }, timeoutMs: 500, ...extra });

  it("shares a running analysis of the same link, but not between differently flagged forms", async () => {
    const p = new MockProvider({ name: "p", classification: "safe", delayMs: 10 });
    const e = engine([p]);
    const [a, b, tricky] = await Promise.all(
      ["https://example.com/a", "https://example.com/a", "https://user@example.com/a"].map((u) => e.analyze(u)),
    );
    expect(p.calls).toHaveLength(2);
    expect(a!.level).toBe("safe");
    expect(b).toEqual(a);
    expect(tricky!.level).not.toBe("safe");
    await e.analyze("https://example.com/a"); // finished analyses are not reused
    expect(p.calls).toHaveLength(3);
  });

  it("bounds parallel analyses and keeps the verdict order", async () => {
    let active = 0;
    let peak = 0;
    const p: SecurityProvider = {
      name: "p",
      async checkUrl() {
        peak = Math.max(peak, ++active);
        await new Promise((r) => setTimeout(r, 1));
        active--;
        return { provider: "p", classification: "safe", category: "none", confidence: "high", timestamp: new Date() };
      },
    };
    const hosts = Array.from({ length: 100 }, (_, i) => `h${i}.example.com`);
    const verdicts = await engine([p]).analyzeMany(hosts.map((h) => `https://${h}/`));
    expect(verdicts.map((v) => v.hostname)).toEqual(hosts);
    expect(peak).toBe(16);
  });

  it("checks all redirect hops at the same time", async () => {
    let active = 0;
    let peak = 0;
    const p: SecurityProvider = {
      name: "p",
      async checkUrl() {
        peak = Math.max(peak, ++active);
        await tick();
        active--;
        return { provider: "p", classification: "safe", category: "none", confidence: "high", timestamp: new Date() };
      },
    };
    const chainUrls = ["https://example.com/", "https://example.com/b", "https://example.com/c", "https://example.com/d"];
    const analysis: RedirectAnalysis = {
      status: "final", reason: "resolved", redirectCount: 3, chainUrls, chainHostnames: chainUrls.map(() => "example.com"),
      finalUrl: chainUrls[3]!, finalHostname: "example.com", finalUrlHash: "x", finalStatusCode: 200, crossDomain: false,
    };
    await engine([p], { redirectAnalyzer: { analyze: async () => analysis } }).analyze(chainUrls[0]!);
    expect(peak).toBe(3);
  });
});

describe("database", () => {
  it("uses indexes for the per-URL and per-group lookups", () => {
    const db = openDatabase(":memory:");
    const plan = (sql: string) => JSON.stringify(db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all());
    expect(plan("SELECT 1 FROM security_events WHERE url_hash = ? AND threat_level = 'malicious' LIMIT 1")).toContain("idx_security_events_malicious_hash");
    expect(plan("SELECT * FROM security_events WHERE group_id = ? ORDER BY id DESC LIMIT 20")).toContain("idx_security_events_group");
    expect(plan("DELETE FROM provider_cache WHERE expires_at <= ?")).toContain("idx_provider_cache_expires_at");
  });

  it("group upsert keeps the stored name when the new one is unknown, and still renames", () => {
    const groups = new GroupsRepository(openDatabase(":memory:"));
    groups.upsert("g1", "Class A");
    expect(groups.upsert("g1", "").group_name).toBe("Class A");
    expect(groups.upsert("g1", "Class B").group_name).toBe("Class B");
    expect(groups.count()).toBe(1);
  });
});
