import { describe, expect, it } from "vitest";
import { decideModeration } from "../../src/core/policy-engine.js";
import { SecurityEngine, withTimeout } from "../../src/core/security-engine.js";
import { openDatabase } from "../../src/database/database.js";
import {
  AuditLogRepository,
  ProviderCacheRepository,
  TrustedDomainsRepository,
} from "../../src/database/repositories/index.js";
import { LocalIntelligenceProvider } from "../../src/providers/local-intelligence.provider.js";
import type { SecurityProvider } from "../../src/providers/security-provider.interface.js";
import { createLogger } from "../../src/utils/logger.js";
import { MockProvider } from "../mocks/mock-provider.js";

const noTrust = { isTrusted: () => false };

function engine(providers: SecurityProvider[], extra: Partial<ConstructorParameters<typeof SecurityEngine>[0]> = {}) {
  return new SecurityEngine({ providers, trustedDomains: noTrust, timeoutMs: 50, ...extra });
}

describe("withTimeout", () => {
  it("resolves with the value or 'timeout'", async () => {
    expect(await withTimeout(Promise.resolve(1), 50)).toBe(1);
    expect(await withTimeout(new Promise<number>(() => undefined), 10)).toBe("timeout");
  });
});

describe("SecurityEngine", () => {
  it("safe provider result gives SAFE", async () => {
    const v = await engine([new MockProvider({ name: "p1", classification: "safe" })]).analyze("https://example.com/a");
    expect(v.level).toBe("safe");
  });

  it("malformed input is unknown and no provider is called", async () => {
    const p = new MockProvider({ name: "p1", classification: "safe" });
    const v = await engine([p]).analyze("javascript:alert(1)");
    expect(v).toMatchObject({ level: "unknown", category: "malformed" });
    expect(p.calls).toHaveLength(0);
  });

  it("provider timeout is unknown/provider_unavailable (never safe)", async () => {
    const v = await engine([new MockProvider({ name: "slow", hang: true })]).analyze("https://example.com/a");
    expect(v.level).toBe("unknown");
    expect(v.category).toBe("provider_unavailable");
    expect(v.reasons).toEqual(["provider_error:slow:timeout"]);
  });

  it("slow-but-answering provider past the deadline counts as timeout", async () => {
    const p = new MockProvider({ name: "slow", classification: "safe", delayMs: 200 });
    const v = await engine([p], { timeoutMs: 20 }).analyze("https://example.com/a");
    expect(v.level).toBe("unknown");
    expect(v.providers[0]?.errorCode).toBe("timeout");
  });

  it("a throwing provider is isolated; other providers still count", async () => {
    const v = await engine([
      new MockProvider({ name: "boom", throws: new Error("kaput") }),
      new MockProvider({ name: "ok", classification: "malicious", category: "phishing" }),
    ]).analyze("https://example.com/a");
    expect(v.level).toBe("malicious");
  });

  it("invalid provider output is treated as an error", async () => {
    const v = await engine([
      new MockProvider({ name: "buggy", rawResult: { provider: "buggy", classification: "great" } }),
      new MockProvider({ name: "ok", classification: "safe" }),
    ]).analyze("https://example.com/a");
    expect(v.level).toBe("unknown");
    expect(v.providers.find((p) => p.provider === "buggy")?.errorCode).toBe("invalid_response");
  });

  it("provider disagreement: safe vs malicious -> malicious", async () => {
    const v = await engine([
      new MockProvider({ name: "a", classification: "safe" }),
      new MockProvider({ name: "b", classification: "malicious", category: "malware" }),
    ]).analyze("https://example.com/a");
    expect(v.level).toBe("malicious");
    expect(v.category).toBe("malware");
  });

  it("provider disagreement: safe vs suspicious -> suspicious", async () => {
    const v = await engine([
      new MockProvider({ name: "a", classification: "safe" }),
      new MockProvider({ name: "b", classification: "suspicious" }),
    ]).analyze("https://example.com/a");
    expect(v.level).toBe("suspicious");
    expect(v.category).toBe("provider_disagreement");
  });

  it("no providers configured: unknown (never safe)", async () => {
    const v = await engine([]).analyze("https://example.com/a");
    expect(v).toMatchObject({ level: "unknown", reasons: ["no_providers"] });
  });

  it("local blocklist hit blocks even when an external provider says safe", async () => {
    const v = await engine([
      new LocalIntelligenceProvider({ blocklist: ["evil.example"] }),
      new MockProvider({ name: "gsb", classification: "safe" }),
    ]).analyze("https://login.evil.example/x");
    expect(v.level).toBe("malicious");
    expect(v.category).toBe("blocklisted");
  });

  it("trusted domain is not an override: blocklisted trusted domain is still malicious", async () => {
    const db = openDatabase(":memory:");
    const trusted = new TrustedDomainsRepository(db, new AuditLogRepository(db));
    trusted.add("evil.example", "admin1");
    const v = await engine([new LocalIntelligenceProvider({ blocklist: ["evil.example"] })], {
      trustedDomains: trusted,
    }).analyze("https://evil.example/");
    expect(v.level).toBe("malicious");
    expect(v.trustedDomain).toBe(true);
  });

  it("trusted domain without provider evidence is not safe", async () => {
    const v = await engine([new LocalIntelligenceProvider()], { trustedDomains: { isTrusted: (d) => d === "school.example" } })
      .analyze("https://school.example/portal");
    expect(v.trustedDomain).toBe(true);
    expect(v.level).toBe("unknown");
  });

  it("trust covers subdomains of a trusted registrable domain but not lookalike chains", async () => {
    const trustedDomains = { isTrusted: (d: string) => d === "school.example" };
    const p = new MockProvider({ name: "gsb", classification: "safe" });
    const e = engine([p], { trustedDomains });
    expect((await e.analyze("https://portal.school.example/")).trustedDomain).toBe(true);
    expect((await e.analyze("https://school.example.evil.test/")).trustedDomain).toBe(false);
    expect((await e.analyze("https://notschool.example/")).trustedDomain).toBe(false);
  });

  it("failing trusted-domain lookup falls back to untrusted", async () => {
    const v = await engine([new MockProvider({ name: "gsb", classification: "safe" })], {
      trustedDomains: {
        isTrusted: () => {
          throw new Error("db down");
        },
      },
    }).analyze("https://example.com/");
    expect(v.trustedDomain).toBe(false);
    expect(v.level).toBe("safe");
  });

  it("analyzeMany inspects every URL", async () => {
    const p = new MockProvider({ name: "gsb", classification: "safe" });
    const vs = await engine([p]).analyzeMany(["https://example.com/a", "https://example.org/b", "not a url ::"]);
    expect(vs).toHaveLength(3);
    expect(p.calls).toHaveLength(2);
    expect(vs[2]?.level).toBe("unknown");
  });

  it("url shortener is suspicious even if the provider says safe", async () => {
    const v = await engine([new MockProvider({ name: "gsb", classification: "safe" })]).analyze("https://bit.ly/abc123");
    expect(v.level).toBe("suspicious");
  });

  it("punycode homograph domain is suspicious", async () => {
    const v = await engine([new MockProvider({ name: "gsb", classification: "safe" })]).analyze("https://exаmple.com/"); // Cyrillic а
    expect(v.level).toBe("suspicious");
  });

  it("IP-based URL is suspicious", async () => {
    const v = await engine([new MockProvider({ name: "gsb", classification: "safe" })]).analyze("http://198.51.100.7/login");
    expect(v.level).toBe("suspicious");
  });

  it("unknown domain (provider has no data) is unknown", async () => {
    const v = await engine([new MockProvider({ name: "gsb", classification: "unknown" })]).analyze("https://example.com/a");
    expect(v.level).toBe("unknown");
  });

  it("logs hash/hostname only, never the full URL", async () => {
    const lines: string[] = [];
    const logger = createLogger({ sink: (l) => lines.push(l) });
    await engine([new MockProvider({ name: "gsb", classification: "safe" })], { logger }).analyze(
      "https://example.com/very/secret/path?token=abc",
    );
    const out = lines.join("\n");
    expect(out).toContain("example.com");
    expect(out).not.toContain("secret");
    expect(out).not.toContain("token=abc");
  });
});

describe("SecurityEngine provider cache", () => {
  it("serves repeat lookups from cache and honours expiry", async () => {
    const db = openDatabase(":memory:");
    let t = new Date("2026-06-01T00:00:00Z").getTime();
    const now = () => new Date(t);
    const cache = new ProviderCacheRepository(db, now);
    const p = new MockProvider({ name: "gsb", classification: "safe", timestamp: new Date(t) });
    const e = engine([p], { cache, now, cacheTtlMs: { safe: 1000, other: 5000 } });
    expect((await e.analyze("https://example.com/a")).level).toBe("safe");
    expect((await e.analyze("https://example.com/a")).level).toBe("safe");
    expect(p.calls).toHaveLength(1);
    t += 2000;
    await e.analyze("https://example.com/a");
    expect(p.calls).toHaveLength(2);
  });

  it("does not cache errors/unknown, nor non-cacheable providers", async () => {
    const db = openDatabase(":memory:");
    const cache = new ProviderCacheRepository(db);
    const failing = new MockProvider({ name: "bad", errorCode: "unavailable" });
    const unknown = new MockProvider({ name: "idk", classification: "unknown" });
    const local = new MockProvider({ name: "local", classification: "malicious", cacheable: false });
    const e = engine([failing, unknown, local], { cache });
    await e.analyze("https://example.com/a");
    await e.analyze("https://example.com/a");
    expect(failing.calls).toHaveLength(2);
    expect(unknown.calls).toHaveLength(2);
    expect(local.calls).toHaveLength(2);
  });

  it("a cached malicious result still blocks", async () => {
    const db = openDatabase(":memory:");
    const cache = new ProviderCacheRepository(db);
    const p = new MockProvider({ name: "gsb", classification: "malicious" });
    const e = engine([p], { cache });
    await e.analyze("https://example.com/a");
    expect((await e.analyze("https://example.com/a")).level).toBe("malicious");
    expect(p.calls).toHaveLength(1);
  });

  it("database failure in the cache degrades to live provider calls", async () => {
    const brokenCache = {
      get: () => {
        throw new Error("db down");
      },
      put: () => {
        throw new Error("db down");
      },
    } as unknown as ProviderCacheRepository;
    const p = new MockProvider({ name: "gsb", classification: "safe" });
    const v = await engine([p], { cache: brokenCache }).analyze("https://example.com/a");
    expect(v.level).toBe("safe");
    expect(p.calls).toHaveLength(1);
  });
});

describe("engine + policy (end to end, mocks only)", () => {
  const run = async (role: "admin" | "member", providers: SecurityProvider[], urls: string[]) => {
    const verdicts = await engine(providers).analyzeMany(urls);
    return decideModeration({ mode: "strict", senderRole: role, verdicts });
  };

  it("admin + safe URL: allow", async () => {
    const d = await run("admin", [new MockProvider({ name: "gsb", classification: "safe" })], ["https://example.com/a"]);
    expect(d.action).toBe("allow");
  });

  it("admin + provider outage: block (security provider unavailable is not safe)", async () => {
    const d = await run("admin", [new MockProvider({ name: "gsb", hang: true })], ["https://example.com/a"]);
    expect(d).toMatchObject({ action: "block", messageLevel: "unknown" });
  });

  it("admin + mixed safe/malicious URLs: block_and_notify", async () => {
    const d = await run(
      "admin",
      [new LocalIntelligenceProvider({ blocklist: ["evil.example"] }), new MockProvider({ name: "gsb", classification: "safe" })],
      ["https://example.com/a", "https://evil.example/b"],
    );
    expect(d).toMatchObject({ action: "block_and_notify", messageLevel: "malicious" });
  });

  it("member + safe URL: still blocked", async () => {
    const d = await run("member", [new MockProvider({ name: "gsb", classification: "safe" })], ["https://example.com/a"]);
    expect(d.action).toBe("block");
  });
});
