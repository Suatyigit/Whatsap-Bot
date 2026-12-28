// End-to-end tests of the wired application (buildApp): MockWhatsApp + fake reputation providers +
// fake DNS/transport + in-memory SQLite. No real WhatsApp, no network, no real URLs (example.test only).
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildApp, type App } from "../../src/app.js";
import { loadConfig } from "../../src/config/environment.js";
import type { ThreatLevel } from "../../src/config/security-policy.js";
import { SecurityEventsRepository } from "../../src/database/repositories/index.js";
import type { SecurityProvider, SecurityResult } from "../../src/providers/security-provider.interface.js";
import type { DnsResolver, HopResponse, HopTransport } from "../../src/security/redirect-analyzer.js";
import { createLogger } from "../../src/utils/logger.js";
import { MockWhatsApp, makeMessage } from "../mocks/mock-whatsapp.js";

type Rule = ThreatLevel | "hang" | "throw";

/** Reputation provider keyed by hostname; unlisted hosts get `fallback`. */
class HostProvider implements SecurityProvider {
  readonly calls: string[] = [];
  constructor(
    readonly name: string,
    private readonly rules: Record<string, Rule>,
    private readonly fallback: Rule = "unknown",
  ) {}

  async checkUrl(url: string): Promise<SecurityResult> {
    const host = new URL(url).hostname;
    this.calls.push(host);
    const rule = this.rules[host] ?? this.fallback;
    if (rule === "hang") return new Promise<SecurityResult>(() => undefined);
    if (rule === "throw") throw new Error("provider exploded");
    return {
      provider: this.name,
      classification: rule,
      category: rule === "safe" ? "none" : rule === "malicious" ? "phishing" : "other",
      confidence: "high",
      timestamp: new Date(),
    };
  }
}

const DEFAULT_RULES: Record<string, Rule> = {
  "safe.example.test": "safe",
  "sus.example.test": "suspicious",
  "bad.example.test": "malicious",
};

const publicDns: DnsResolver = async () => [{ address: "8.8.8.8", family: 4 }];

interface Setup {
  providers?: SecurityProvider[];
  hops?: Record<string, HopResponse>;
  env?: Record<string, string>;
}

let current: App | undefined;
afterEach(() => {
  current?.stop();
  current = undefined;
  vi.useRealTimers();
});

function setup(opts: Setup = {}) {
  const wa = new MockWhatsApp();
  const logLines: string[] = [];
  const logger = createLogger({ level: "debug", sink: (l) => logLines.push(l) });
  const config = loadConfig({ DATABASE_PATH: ":memory:", PROVIDER_TIMEOUT_MS: "200", ...opts.env });
  const hops = opts.hops ?? {};
  const requested: string[] = [];
  const transport: HopTransport = async (req) => {
    const host = new URL(req.url).hostname;
    requested.push(host);
    return hops[host] ?? { status: 200, location: null };
  };
  const app = buildApp(config, {
    adapter: wa,
    logger,
    extraProviders: opts.providers ?? [new HostProvider("test-reputation", DEFAULT_RULES)],
    network: { resolveDns: publicDns, transport },
    purgeIntervalMs: 0,
  });
  current = app;
  const send = (body: string, senderId = "member1@c.us", extra: Partial<Parameters<typeof makeMessage>[0]> = {}) =>
    wa.emit(makeMessage({ body, senderId, ...extra }));
  const events = () => {
    const group = app.repositories.groups.getByWhatsappId("group1@g.us");
    return group ? app.repositories.events.listRecent(group.id, 50) : [];
  };
  return { wa, app, send, events, logLines, requested };
}

const ADMIN = "admin1@c.us";
const MEMBER = "member1@c.us";

describe("app wiring", () => {
  it("registers the router as the single adapter handler", () => {
    const { wa } = setup();
    expect(wa.handler).toBeTypeOf("function");
  });
});

describe("normal messages and URLs", () => {
  it("normal text: untouched, no event, no notification, no analysis", async () => {
    const { wa, send, events } = setup();
    await send("good morning, the exam is at 10.");
    expect(wa.deletions).toHaveLength(0);
    expect(wa.groupMessages).toHaveLength(0);
    expect(wa.directMessages).toHaveLength(0);
    expect(events()).toHaveLength(0);
  });

  it("member single URL (even a reputable one): deleted, event recorded as deletion_confirmed", async () => {
    const { wa, send, events } = setup();
    await send("see https://safe.example.test/page");
    expect(wa.deletions).toEqual([{ groupId: "group1@g.us", messageId: "msg-1" }]);
    const [e] = events();
    expect(e).toMatchObject({ threat_level: "safe", moderation_action: "block", deletion_status: "deletion_confirmed" });
    expect(e?.url_hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("member suspicious URL: deleted, group AND administrators notified, no URL in alerts", async () => {
    const { wa, send } = setup();
    await send("login https://sus.example.test/login");
    expect(wa.deletions).toHaveLength(1);
    expect(wa.groupMessages).toHaveLength(1);
    expect(wa.directMessages.map((d) => d.userId)).toEqual([ADMIN]);
    for (const t of [...wa.groupMessages.map((m) => m.text), ...wa.directMessages.map((m) => m.text)]) {
      expect(t).not.toMatch(/https?:\/\//i);
      expect(t).not.toMatch(/example\.test/i);
      expect(t).toMatch(/SUSPICIOUS/);
    }
  });

  it("multiple URLs: every URL is analyzed; one malicious URL blocks the whole admin message", async () => {
    const provider = new HostProvider("test-reputation", DEFAULT_RULES);
    const { wa, send, events } = setup({ providers: [provider] });
    await send("a https://safe.example.test/x b https://bad.example.test/y", ADMIN);
    expect(new Set(provider.calls)).toEqual(new Set(["safe.example.test", "bad.example.test"]));
    expect(wa.deletions).toHaveLength(1);
    expect(events().map((e) => e.threat_level).sort()).toEqual(["malicious", "safe"]);
    expect(wa.groupMessages[0]?.text).toMatch(/MALICIOUS/);
  });

  it("caption URL is inspected", async () => {
    const { wa, send } = setup();
    await send("", MEMBER, { caption: "photo https://safe.example.test/p" });
    expect(wa.deletions).toHaveLength(1);
  });
});

describe("administrator messages", () => {
  it("admin SAFE URL is allowed (no deletion, no alert); the event stays 'classified'", async () => {
    const { wa, send, events } = setup();
    await send("official page https://safe.example.test/info", ADMIN);
    expect(wa.deletions).toHaveLength(0);
    expect(wa.groupMessages).toHaveLength(0);
    expect(events()[0]).toMatchObject({ threat_level: "safe", moderation_action: "allow", deletion_status: "classified" });
  });

  it("admin SUSPICIOUS URL: blocked and notified", async () => {
    const { wa, send } = setup();
    await send("https://sus.example.test/a", ADMIN);
    expect(wa.deletions).toHaveLength(1);
    expect(wa.groupMessages[0]?.text).toMatch(/SUSPICIOUS/);
  });

  it("admin MALICIOUS URL: blocked and notified; admin status does not make it safe", async () => {
    const { wa, send, events } = setup();
    await send("https://bad.example.test/a", ADMIN);
    expect(wa.deletions).toHaveLength(1);
    expect(wa.groupMessages[0]?.text).toMatch(/MALICIOUS/);
    expect(events()[0]).toMatchObject({ threat_level: "malicious", moderation_action: "block_and_notify" });
  });

  it("unknown domain (no provider evidence): blocked as UNKNOWN, not reported as suspicious/malicious", async () => {
    const { wa, send, events } = setup();
    await send("https://nobody-knows.example.test/a", ADMIN);
    expect(wa.deletions).toHaveLength(1);
    expect(events()[0]).toMatchObject({ threat_level: "unknown", moderation_action: "block" });
    expect(wa.groupMessages).toHaveLength(0);
  });

  it("no external provider configured: admin URL is never assumed safe", async () => {
    const { wa, send } = setup({ providers: [] });
    await send("https://safe.example.test/a", ADMIN);
    expect(wa.deletions).toHaveLength(1);
  });
});

describe("shorteners, redirects and structural tricks", () => {
  it("URL shortener: admin message blocked even when the reputation provider says safe", async () => {
    const { wa, send } = setup({ providers: [new HostProvider("test-reputation", {}, "safe")] });
    await send("https://bit.ly/abc123", ADMIN);
    expect(wa.deletions).toHaveLength(1);
  });

  it("redirect chain: shortener -> malicious destination is classified malicious", async () => {
    const { wa, send, events } = setup({
      hops: { "bit.ly": { status: 301, location: "https://bad.example.test/landing" } },
    });
    await send("https://bit.ly/abc123", ADMIN);
    expect(wa.deletions).toHaveLength(1);
    expect(events()[0]?.threat_level).toBe("malicious");
  });

  it("redirect chain from a reputable host to a suspicious host: admin message blocked", async () => {
    const { wa, send, events } = setup({
      hops: { "safe.example.test": { status: 302, location: "https://sus.example.test/x" } },
    });
    await send("https://safe.example.test/start", ADMIN);
    expect(wa.deletions).toHaveLength(1);
    expect(events()[0]?.threat_level).not.toBe("safe");
  });

  it("redirect to an internal address: never contacted, URL not safe", async () => {
    const { wa, send, requested } = setup({
      hops: { "safe.example.test": { status: 302, location: "http://127.0.0.1/admin" } },
    });
    await send("https://safe.example.test/start", ADMIN);
    expect(wa.deletions).toHaveLength(1);
    expect(requested).not.toContain("127.0.0.1");
  });

  it("confirmed malicious URL is never contacted by the redirect analyzer", async () => {
    const { send, requested } = setup();
    await send("https://bad.example.test/a", ADMIN);
    expect(requested).not.toContain("bad.example.test");
  });

  it("punycode domain: member blocked; admin blocked when the provider has no evidence", async () => {
    const { wa, send } = setup();
    await send("https://xn--e1afmkfd.example.test/", MEMBER);
    await send("https://xn--e1afmkfd.example.test/", ADMIN, { messageId: "msg-2" });
    expect(wa.deletions.map((d) => d.messageId)).toEqual(["msg-1", "msg-2"]);
  });

  it("Unicode homograph (Cyrillic a): admin message blocked even if the provider says safe", async () => {
    const { wa, send } = setup({ providers: [new HostProvider("test-reputation", {}, "safe")] });
    await send("https://аdmin.example.test/login", ADMIN);
    expect(wa.deletions).toHaveLength(1);
  });

  it("IP-based URL: admin message blocked even if the provider says safe", async () => {
    const { wa, send } = setup({ providers: [new HostProvider("test-reputation", {}, "safe")] });
    await send("http://8.8.8.8/login", ADMIN);
    expect(wa.deletions).toHaveLength(1);
  });

  it("malformed URL: blocked as unknown, no crash", async () => {
    const { wa, send } = setup({ providers: [new HostProvider("test-reputation", {}, "safe")] });
    await send("https://exa^mple.test/x", ADMIN);
    expect(wa.deletions).toHaveLength(1);
  });
});

describe("provider failures", () => {
  it("provider timeout: admin URL is unknown and blocked (never safe)", async () => {
    const { wa, send, events } = setup({
      providers: [new HostProvider("slow", { "safe.example.test": "hang" })],
    });
    await send("https://safe.example.test/a", ADMIN);
    expect(wa.deletions).toHaveLength(1);
    expect(events()[0]?.threat_level).toBe("unknown");
  });

  it("one provider hangs, another says safe: still not safe", async () => {
    const { wa, send, events } = setup({
      providers: [
        new HostProvider("slow", { "safe.example.test": "hang" }),
        new HostProvider("fast", { "safe.example.test": "safe" }),
      ],
    });
    await send("https://safe.example.test/a", ADMIN);
    expect(wa.deletions).toHaveLength(1);
    expect(events()[0]?.threat_level).not.toBe("safe");
  });

  it("provider throws: treated as unavailable, URL blocked", async () => {
    const { wa, send } = setup({ providers: [new HostProvider("broken", { "safe.example.test": "throw" })] });
    await send("https://safe.example.test/a", ADMIN);
    expect(wa.deletions).toHaveLength(1);
  });

  it("provider disagreement: safe vs malicious => malicious wins (no majority vote)", async () => {
    const { wa, send, events } = setup({
      providers: [
        new HostProvider("p1", { "bad.example.test": "safe" }),
        new HostProvider("p2", { "bad.example.test": "safe" }),
        new HostProvider("p3", { "bad.example.test": "malicious" }),
      ],
    });
    await send("https://bad.example.test/a", ADMIN);
    expect(wa.deletions).toHaveLength(1);
    expect(events()[0]?.threat_level).toBe("malicious");
    expect(wa.groupMessages[0]?.text).toMatch(/MALICIOUS/);
  });

  it("local blocklist entry overrides a safe provider result and a trusted domain entry", async () => {
    const wa = new MockWhatsApp();
    const config = loadConfig({ DATABASE_PATH: ":memory:" });
    const app = buildApp(config, {
      adapter: wa,
      logger: createLogger({ level: "error", sink: () => undefined }),
      blocklist: ["safe.example.test"],
      extraProviders: [new HostProvider("test-reputation", {}, "safe")],
      network: { resolveDns: publicDns, transport: async () => ({ status: 200, location: null }) },
      purgeIntervalMs: 0,
    });
    current = app;
    app.repositories.trustedDomains.add("example.test", ADMIN);
    await wa.emit(makeMessage({ body: "https://safe.example.test/a", senderId: ADMIN }));
    expect(wa.deletions).toHaveLength(1);
    expect(wa.groupMessages[0]?.text).toMatch(/MALICIOUS/);
  });
});

describe("failure handling", () => {
  it("database failure: message is still deleted and administrators/group are still notified", async () => {
    const { wa, app, send, logLines } = setup();
    app.db.exec("DROP TABLE security_events");
    app.db.exec("DROP TABLE provider_cache");
    await send("https://bad.example.test/a", MEMBER);
    expect(wa.deletions).toHaveLength(1);
    expect(wa.groupMessages).toHaveLength(1);
    expect(wa.directMessages.map((d) => d.userId)).toEqual([ADMIN]);
    expect(logLines.join("\n")).toContain("security event could not be recorded");
  });

  it("database failure never turns a member link into an allowed one", async () => {
    const { wa, app, send } = setup();
    app.db.exec("DROP TABLE security_events");
    await send("https://safe.example.test/a", MEMBER);
    expect(wa.deletions).toHaveLength(1);
  });

  it("deletion failure: administrators get an urgent notice, nobody is told 'blocked', event = deletion_failed", async () => {
    const { wa, send, events } = setup();
    wa.deleteResult = { status: "failed", reason: "not allowed" };
    await send("https://bad.example.test/a", MEMBER);
    expect(events()[0]?.deletion_status).toBe("deletion_failed");
    const texts = [...wa.groupMessages.map((m) => m.text), ...wa.directMessages.map((m) => m.text)];
    expect(texts.length).toBeGreaterThan(0);
    for (const t of texts) expect(t).not.toMatch(/Message blocked/);
    expect(wa.groupMessages[0]?.text).toMatch(/NOT removed/);
    expect(wa.directMessages.some((d) => d.userId === ADMIN)).toBe(true);
  });

  it("deletion throws: handled like a failure, flow continues", async () => {
    const { wa, send, events } = setup();
    wa.deleteThrows = new Error("socket closed");
    await send("https://sus.example.test/a", MEMBER);
    expect(events()[0]?.deletion_status).toBe("deletion_failed");
    expect(wa.directMessages.length).toBeGreaterThan(0);
  });

  it("notification failure: deletion stays confirmed and the problem is audited", async () => {
    const { wa, app, send, events } = setup();
    wa.groupSendThrows = new Error("send failed");
    wa.failDmFor.add(ADMIN);
    await send("https://bad.example.test/a", MEMBER);
    expect(wa.deletions).toHaveLength(1);
    expect(events()[0]?.deletion_status).toBe("deletion_confirmed");
    const problems = app.repositories.audit.list().filter((r) => r.action === "notification_problem");
    expect(problems.map((p) => p.target)).toEqual(
      expect.arrayContaining(["group_notification_failed", "admin_notification_failed:1/1"]),
    );
  });

  it("admin verification failure: sender is treated as a member (link removed)", async () => {
    const { wa, send } = setup();
    wa.adminCheckThrows = new Error("participants unavailable");
    await send("https://safe.example.test/a", ADMIN);
    expect(wa.deletions).toHaveLength(1);
  });
});

describe("administrator commands", () => {
  it("authorized /status: DM reply to the admin, nothing in the group, no moderation noise", async () => {
    const { wa, send } = setup();
    await send("/status", ADMIN);
    expect(wa.groupMessages).toHaveLength(0);
    expect(wa.directMessages).toHaveLength(1);
    expect(wa.directMessages[0]).toMatchObject({ userId: ADMIN });
    expect(wa.directMessages[0]?.text).toContain("STATUS");
    expect(wa.deletions).toHaveLength(0);
  });

  it("unauthorized command from a member: not executed, audited, short DM refusal", async () => {
    const { wa, app, send } = setup();
    await send("/security off", MEMBER);
    const group = app.repositories.groups.getByWhatsappId("group1@g.us");
    expect(group?.security_mode ?? "strict").toBe("strict");
    expect(app.repositories.audit.list().some((r) => r.action === "unauthorized_command")).toBe(true);
    expect(wa.directMessages[0]).toMatchObject({ userId: MEMBER });
    expect(wa.directMessages[0]?.text).toMatch(/not authorized/i);
  });

  it("member cannot whitelist a domain; the bare-domain command text is itself moderated", async () => {
    const { wa, app, send } = setup();
    await send("/allow-domain school.edu", MEMBER);
    expect(app.repositories.trustedDomains.list()).toHaveLength(0);
    expect(wa.deletions).toHaveLength(1);
  });

  it("admin /allow-domain writes the trusted domain and an audit record; trust is not 'safe'", async () => {
    const { app, send } = setup();
    await send("/allow-domain school.edu", ADMIN);
    expect(app.repositories.trustedDomains.isTrusted("school.edu")).toBe(true);
    expect(app.repositories.audit.list().some((r) => r.action === "trusted_domain_added" && r.actor === ADMIN)).toBe(true);
  });

  it("admin /security off then a member link: only confirmed malicious is blocked", async () => {
    const { wa, send } = setup();
    await send("/security off", ADMIN);
    await send("https://safe.example.test/a", MEMBER, { messageId: "m2" });
    expect(wa.deletions).toHaveLength(0);
    await send("https://bad.example.test/a", MEMBER, { messageId: "m3" });
    expect(wa.deletions).toEqual([{ groupId: "group1@g.us", messageId: "m3" }]);
  });
});

describe("retention", () => {
  it("runRetention removes events older than LOG_RETENTION_DAYS and keeps recent ones", async () => {
    const { app, send, events } = setup({ env: { LOG_RETENTION_DAYS: "30" } });
    await send("https://safe.example.test/a", MEMBER); // creates the group row + a fresh event
    const group = app.repositories.groups.getByWhatsappId("group1@g.us")!;
    const old = new SecurityEventsRepository(app.db, () => new Date(Date.now() - 60 * 86_400_000));
    old.insert({
      groupId: group.id,
      senderId: MEMBER,
      urlHash: "0".repeat(64),
      normalizedDomain: "old.example.test",
      threatLevel: "unknown",
      moderationAction: "block",
      deletionStatus: "deletion_confirmed",
    });
    expect(events()).toHaveLength(2);
    const report = app.runRetention();
    expect(report).toMatchObject({ eventsRemoved: 1, failed: [] });
    expect(events()).toHaveLength(1);
    expect(events()[0]?.normalized_domain).toBe("safe.example.test");
  });

  it("the retention timer runs periodically and stops after stop()", () => {
    vi.useFakeTimers();
    const wa = new MockWhatsApp();
    const lines: string[] = [];
    const app = buildApp(loadConfig({ DATABASE_PATH: ":memory:" }), {
      adapter: wa,
      logger: createLogger({ level: "info", sink: (l) => lines.push(l) }),
      purgeIntervalMs: 1000,
    });
    const runs = () => lines.filter((l) => l.includes("retention purge finished")).length;
    expect(runs()).toBe(1); // startup run
    vi.advanceTimersByTime(3000);
    expect(runs()).toBe(4);
    app.stop();
    vi.advanceTimersByTime(5000);
    expect(runs()).toBe(4);
  });
});

describe("privacy and secrets in the wired app", () => {
  it("logs and database rows contain no full URL path/query", async () => {
    const { send, logLines, app } = setup();
    await send("https://sus.example.test/very/secret/path?token=abc123", MEMBER);
    const logs = logLines.join("\n");
    expect(logs).not.toContain("very/secret/path");
    expect(logs).not.toContain("abc123");
    const rows = JSON.stringify(app.db.prepare("SELECT * FROM security_events").all());
    expect(rows).not.toContain("secret");
    expect(rows).not.toContain("abc123");
  });
});
