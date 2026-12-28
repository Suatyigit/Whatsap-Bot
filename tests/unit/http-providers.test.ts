import { describe, expect, it } from "vitest";
import { buildProviders } from "../../src/providers/provider-factory.js";
import { GoogleSafeBrowsingProvider, GSB_ENDPOINT } from "../../src/providers/google-safe-browsing.provider.js";
import type { FetchLike } from "../../src/providers/http-provider-utils.js";
import { LocalIntelligenceProvider } from "../../src/providers/local-intelligence.provider.js";
import { isValidSecurityResult } from "../../src/providers/security-provider.interface.js";
import { VirusTotalProvider, virusTotalUrlId } from "../../src/providers/virustotal.provider.js";
import { RateLimiter } from "../../src/utils/rate-limiter.js";
import { createLogger } from "../../src/utils/logger.js";
import { classifyThreat } from "../../src/security/threat-classifier.js";
import { normalizeUrl } from "../../src/security/url-normalizer.js";

// Fake API keys and example domains only. fetch is always a mock: no network access.
const KEY = "TEST-KEY-NOT-REAL";
const URL_UNDER_TEST = "https://phish.example.com/login?x=1";
const NOW = new Date("2026-11-05T12:00:00Z");

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

interface Recorded {
  url: string;
  init: RequestInit | undefined;
}
function mockFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>) {
  const calls: Recorded[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    calls.push({ url, init });
    return handler(url, init);
  };
  return { fetchImpl, calls };
}

describe("RateLimiter", () => {
  it("allows up to max requests per window, then refuses until the window slides", () => {
    let t = 0;
    const rl = new RateLimiter(2, 1000, () => t);
    expect(rl.tryAcquire()).toBe(true);
    expect(rl.tryAcquire()).toBe(true);
    expect(rl.tryAcquire()).toBe(false);
    t = 999;
    expect(rl.tryAcquire()).toBe(false);
    t = 1000;
    expect(rl.tryAcquire()).toBe(true);
  });

  it("rejects invalid configuration", () => {
    expect(() => new RateLimiter(0, 1000)).toThrow();
    expect(() => new RateLimiter(1, 0)).toThrow();
  });
});

describe("GoogleSafeBrowsingProvider", () => {
  const make = (handler: Parameters<typeof mockFetch>[0], extra: Partial<ConstructorParameters<typeof GoogleSafeBrowsingProvider>[0]> = {}) => {
    const m = mockFetch(handler);
    const provider = new GoogleSafeBrowsingProvider({ apiKey: KEY, fetch: m.fetchImpl, now: () => NOW, ...extra });
    return { provider, ...m };
  };

  it("sends a threatMatches:find POST with the URL in threatEntries and the key only in the query string", async () => {
    const { provider, calls } = make(() => jsonResponse({}));
    await provider.checkUrl(URL_UNDER_TEST);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url.startsWith(`${GSB_ENDPOINT}?key=`)).toBe(true);
    expect(calls[0]!.init?.method).toBe("POST");
    const body = JSON.parse(String(calls[0]!.init?.body));
    expect(body.threatInfo.threatEntries).toEqual([{ url: URL_UNDER_TEST }]);
    expect(body.threatInfo.threatEntryTypes).toEqual(["URL"]);
    expect(body.threatInfo.threatTypes).toContain("SOCIAL_ENGINEERING");
    expect(String(calls[0]!.init?.body)).not.toContain(KEY);
  });

  it("empty response -> safe with MEDIUM confidence (absence of a known threat, not proof)", async () => {
    const { provider } = make(() => jsonResponse({}));
    const r = await provider.checkUrl(URL_UNDER_TEST);
    expect(r).toMatchObject({ provider: "google-safe-browsing", classification: "safe", category: "none", confidence: "medium" });
    expect(r.error).toBeUndefined();
  });

  it.each([
    ["SOCIAL_ENGINEERING", "phishing"],
    ["MALWARE", "malware"],
    ["UNWANTED_SOFTWARE", "unwanted_software"],
    ["POTENTIALLY_HARMFUL_APPLICATION", "malware"],
    ["SOMETHING_NEW", "other"],
  ])("match %s -> malicious / %s / high confidence", async (threatType, category) => {
    const { provider } = make(() => jsonResponse({ matches: [{ threatType, platformType: "ANY_PLATFORM" }] }));
    const r = await provider.checkUrl(URL_UNDER_TEST);
    expect(r).toMatchObject({ classification: "malicious", category, confidence: "high" });
  });

  it("multiple matches report the most severe category", async () => {
    const { provider } = make(() =>
      jsonResponse({ matches: [{ threatType: "UNWANTED_SOFTWARE" }, { threatType: "SOCIAL_ENGINEERING" }] }),
    );
    expect((await provider.checkUrl(URL_UNDER_TEST)).category).toBe("phishing");
  });

  it.each([
    [429, "rate_limited"],
    [403, "unavailable"],
    [500, "unavailable"],
  ])("HTTP %i -> errored result %s (never safe)", async (status, code) => {
    const { provider } = make(() => jsonResponse({ error: "x" }, status));
    const r = await provider.checkUrl(URL_UNDER_TEST);
    expect(r.error?.code).toBe(code);
    expect(r.classification).toBe("unknown");
  });

  it("non-JSON or wrongly shaped body -> invalid_response", async () => {
    const bad = make(() => new Response("<html>oops</html>", { status: 200 }));
    expect((await bad.provider.checkUrl(URL_UNDER_TEST)).error?.code).toBe("invalid_response");
    const shape = make(() => jsonResponse({ matches: "nope" }));
    expect((await shape.provider.checkUrl(URL_UNDER_TEST)).error?.code).toBe("invalid_response");
  });

  it("network failure and timeout -> errored results without leaking the URL or key", async () => {
    const down = make(() => {
      throw new Error(`connect failed ${GSB_ENDPOINT}?key=${KEY} ${URL_UNDER_TEST}`);
    });
    const r1 = await down.provider.checkUrl(URL_UNDER_TEST);
    expect(r1.error?.code).toBe("unavailable");
    expect(JSON.stringify(r1)).not.toContain(KEY);
    expect(JSON.stringify(r1)).not.toContain("phish.example.com");

    const slow = make(() => {
      const e = new Error("aborted");
      e.name = "TimeoutError";
      throw e;
    });
    expect((await slow.provider.checkUrl(URL_UNDER_TEST)).error?.code).toBe("timeout");
  });

  it("a real hanging fetch is cut off by timeoutMs", async () => {
    const { provider } = make(
      (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(init.signal?.reason ?? new Error("aborted")));
        }),
      { timeoutMs: 20 },
    );
    const r = await provider.checkUrl(URL_UNDER_TEST);
    expect(r.error?.code).toBe("timeout");
  });

  it("client-side rate limit stops requests before they are sent", async () => {
    const { provider, calls } = make(() => jsonResponse({}), { rateLimiter: new RateLimiter(1, 60_000) });
    expect((await provider.checkUrl(URL_UNDER_TEST)).error).toBeUndefined();
    const second = await provider.checkUrl(URL_UNDER_TEST);
    expect(second.error?.code).toBe("rate_limited");
    expect(calls).toHaveLength(1);
  });

  it("requires a non-empty API key", () => {
    expect(() => new GoogleSafeBrowsingProvider({ apiKey: "  " })).toThrow();
  });

  it("results are structurally valid SecurityResults", async () => {
    const { provider } = make(() => jsonResponse({}));
    expect(isValidSecurityResult(await provider.checkUrl(URL_UNDER_TEST))).toBe(true);
  });
});

describe("VirusTotalProvider", () => {
  const analysisDate = Math.floor(NOW.getTime() / 1000) - 3600;
  const report = (stats: Record<string, number>, date: number | undefined = analysisDate) =>
    jsonResponse({ data: { attributes: { last_analysis_stats: stats, ...(date !== undefined ? { last_analysis_date: date } : {}) } } });

  const make = (handler: Parameters<typeof mockFetch>[0], extra: Partial<ConstructorParameters<typeof VirusTotalProvider>[0]> = {}) => {
    const m = mockFetch(handler);
    const provider = new VirusTotalProvider({ apiKey: KEY, fetch: m.fetchImpl, now: () => NOW, ...extra });
    return { provider, ...m };
  };

  it("looks up an existing report by base64url id with the key in a header (GET, never a submission)", async () => {
    const { provider, calls } = make(() => report({ malicious: 0, suspicious: 0, harmless: 70, undetected: 5 }));
    await provider.checkUrl(URL_UNDER_TEST);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.init?.method).toBe("GET");
    expect(calls[0]!.url.endsWith(`/urls/${virusTotalUrlId(URL_UNDER_TEST)}`)).toBe(true);
    expect((calls[0]!.init?.headers as Record<string, string>)["x-apikey"]).toBe(KEY);
    expect(calls[0]!.url).not.toContain(KEY);
    expect(calls[0]!.init?.body).toBeUndefined();
  });

  it("virusTotalUrlId is unpadded base64url", () => {
    const id = virusTotalUrlId("https://a.example.com/?a=b&c=d~~~");
    expect(id).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(Buffer.from(id, "base64url").toString("utf8")).toBe("https://a.example.com/?a=b&c=d~~~");
  });

  it("many malicious engines -> malicious/high", async () => {
    const { provider } = make(() => report({ malicious: 7, suspicious: 1, harmless: 50, undetected: 10 }));
    expect(await provider.checkUrl(URL_UNDER_TEST)).toMatchObject({ classification: "malicious", confidence: "high" });
  });

  it("one or two malicious engines -> suspicious (never safe), configurable threshold", async () => {
    const { provider } = make(() => report({ malicious: 1, harmless: 80 }));
    expect(await provider.checkUrl(URL_UNDER_TEST)).toMatchObject({ classification: "suspicious", confidence: "medium" });
    const strict = make(() => report({ malicious: 1, harmless: 80 }), { thresholds: { maliciousMin: 1 } });
    expect((await strict.provider.checkUrl(URL_UNDER_TEST)).classification).toBe("malicious");
  });

  it("only suspicious engines -> suspicious with low confidence", async () => {
    const { provider } = make(() => report({ malicious: 0, suspicious: 2, harmless: 80 }));
    expect(await provider.checkUrl(URL_UNDER_TEST)).toMatchObject({ classification: "suspicious", confidence: "low" });
  });

  it("clean report -> safe/medium, timestamped with the ANALYSIS date (freshness)", async () => {
    const { provider } = make(() => report({ malicious: 0, suspicious: 0, harmless: 70, undetected: 5 }));
    const r = await provider.checkUrl(URL_UNDER_TEST);
    expect(r).toMatchObject({ classification: "safe", confidence: "medium" });
    expect(r.timestamp.getTime()).toBe(analysisDate * 1000);
  });

  it("a stale clean report is not fresh positive evidence for the classifier", async () => {
    const old = Math.floor(NOW.getTime() / 1000) - 10 * 24 * 3600;
    const { provider } = make(() => report({ harmless: 70 }, old));
    const result = await provider.checkUrl(URL_UNDER_TEST);
    const verdict = classifyThreat({ url: normalizeUrl("https://a.example.com/x"), results: [result], trustedDomain: false, now: NOW });
    expect(verdict.level).toBe("unknown");
  });

  it("404 (no report) -> inconclusive unknown, no error, and the URL is NOT submitted", async () => {
    const { provider, calls } = make(() => jsonResponse({ error: { code: "NotFoundError" } }, 404));
    const r = await provider.checkUrl(URL_UNDER_TEST);
    expect(r).toMatchObject({ classification: "unknown", category: "no_evidence" });
    expect(r.error).toBeUndefined();
    expect(calls.every((c) => c.init?.method === "GET")).toBe(true);
  });

  it("report without analysis stats -> unknown/no_evidence", async () => {
    const { provider } = make(() => jsonResponse({ data: { attributes: {} } }));
    expect(await provider.checkUrl(URL_UNDER_TEST)).toMatchObject({ classification: "unknown", category: "no_evidence" });
  });

  it.each([
    [429, "rate_limited"],
    [401, "unavailable"],
    [503, "unavailable"],
  ])("HTTP %i -> errored result %s", async (status, code) => {
    const { provider } = make(() => jsonResponse({}, status));
    expect((await provider.checkUrl(URL_UNDER_TEST)).error?.code).toBe(code);
  });

  it("malformed body -> invalid_response; network failure -> unavailable", async () => {
    const bad = make(() => jsonResponse({ data: 5 }));
    expect((await bad.provider.checkUrl(URL_UNDER_TEST)).error?.code).toBe("invalid_response");
    const down = make(() => {
      throw new Error("boom");
    });
    expect((await down.provider.checkUrl(URL_UNDER_TEST)).error?.code).toBe("unavailable");
  });

  it("default budget is 4 requests per minute (assumed free tier) and refuses locally beyond it", async () => {
    const { provider, calls } = make(() => report({ harmless: 10 }));
    for (let i = 0; i < 4; i++) expect((await provider.checkUrl(URL_UNDER_TEST)).error).toBeUndefined();
    expect((await provider.checkUrl(URL_UNDER_TEST)).error?.code).toBe("rate_limited");
    expect(calls).toHaveLength(4);
  });
});

describe("provider logging hygiene", () => {
  it("the logger redacts API keys placed in fields", () => {
    const lines: string[] = [];
    const log = createLogger({ sink: (l) => lines.push(l), level: "debug" });
    log.info("provider call", { apiKey: KEY, url: URL_UNDER_TEST });
    expect(lines.join("")).not.toContain(KEY);
    expect(lines.join("")).not.toContain("/login?x=1");
  });
});

describe("buildProviders", () => {
  const local = new LocalIntelligenceProvider();
  const base = { PROVIDER_TIMEOUT_MS: 5000, VIRUSTOTAL_ENABLED: false } as const;

  it("always includes local intelligence; no keys means no network providers", () => {
    expect(buildProviders({ ...base }, { local }).map((p) => p.name)).toEqual(["local-intel"]);
  });

  it("adds Google Safe Browsing only when a key is configured", () => {
    const names = buildProviders({ ...base, GOOGLE_SAFE_BROWSING_API_KEY: KEY }, { local }).map((p) => p.name);
    expect(names).toEqual(["local-intel", "google-safe-browsing"]);
  });

  it("VirusTotal is off by default, even when a key is present", () => {
    const names = buildProviders({ ...base, VIRUSTOTAL_API_KEY: KEY }, { local }).map((p) => p.name);
    expect(names).not.toContain("virustotal");
  });

  it("VirusTotal is added only when enabled AND keyed", () => {
    const enabledNoKey = buildProviders({ ...base, VIRUSTOTAL_ENABLED: true }, { local }).map((p) => p.name);
    expect(enabledNoKey).not.toContain("virustotal");
    const both = buildProviders({ ...base, VIRUSTOTAL_ENABLED: true, VIRUSTOTAL_API_KEY: KEY }, { local }).map((p) => p.name);
    expect(both).toContain("virustotal");
  });
});
