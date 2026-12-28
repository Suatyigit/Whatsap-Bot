import { describe, expect, it } from "vitest";
import { decideModeration } from "../../src/core/policy-engine.js";
import { SecurityEngine } from "../../src/core/security-engine.js";
import {
  type SecurityProvider,
  type SecurityResult,
} from "../../src/providers/security-provider.interface.js";
import {
  RedirectAnalyzer,
  type DnsResolver,
  type HopResponse,
  type HopTransport,
  type RedirectAnalysis,
} from "../../src/security/redirect-analyzer.js";
import { levelForRedirectStatus, mergeRedirectVerdict } from "../../src/security/redirect-verdict.js";
import type { UrlVerdict } from "../../src/security/threat-classifier.js";

// Mock-only: hostnames are fake, DNS and HTTP are injected, nothing touches the network.
const noTrust = { isTrusted: () => false };
const PUBLIC_V4 = "93.184.216.34";

/** Provider that answers per URL substring: "evil" -> malicious, otherwise safe. Records every URL it receives. */
class RulesProvider implements SecurityProvider {
  readonly name = "rules";
  readonly seen: string[] = [];
  async checkUrl(url: string): Promise<SecurityResult> {
    this.seen.push(url);
    const evil = url.includes("evil");
    return {
      provider: this.name,
      classification: evil ? "malicious" : "safe",
      category: evil ? "phishing" : "none",
      confidence: "high",
      timestamp: new Date(),
    };
  }
}

function analyzerFor(table: Record<string, HopResponse>, dns?: DnsResolver) {
  const transport: HopTransport = async (req) => {
    const entry = table[req.url];
    if (!entry) throw new Error("unexpected request");
    return entry;
  };
  return new RedirectAnalyzer({
    resolveDns: dns ?? (async () => [{ address: PUBLIC_V4, family: 4 }]),
    transport,
    maxHops: 5,
    hopTimeoutMs: 100,
  });
}

const ok: HopResponse = { status: 200, location: null };
const to = (location: string): HopResponse => ({ status: 302, location });

function engineWith(
  provider: SecurityProvider,
  analyzer: { analyze(u: string): Promise<RedirectAnalysis> } | undefined,
  mode?: "all" | "shorteners",
) {
  return new SecurityEngine({
    providers: [provider],
    trustedDomains: noTrust,
    timeoutMs: 200,
    ...(analyzer ? { redirectAnalyzer: analyzer } : {}),
    ...(mode ? { redirectMode: mode } : {}),
  });
}

describe("SecurityEngine + redirect analysis", () => {
  it("without an analyzer behavior is unchanged (no redirect summary)", async () => {
    const v = await engineWith(new RulesProvider(), undefined).analyze("https://good.example.org/a");
    expect(v.level).toBe("safe");
    expect(v.redirect).toBeUndefined();
  });

  it("safe URL with a safe, resolvable chain stays safe and every hop is classified", async () => {
    const provider = new RulesProvider();
    const analyzer = analyzerFor({
      "https://good.example.org/a": to("https://other.example.net/b"),
      "https://other.example.net/b": ok,
    });
    const v = await engineWith(provider, analyzer).analyze("https://good.example.org/a");
    expect(v.level).toBe("safe");
    expect(v.redirect).toMatchObject({ status: "final", redirectCount: 1, finalHostname: "other.example.net", crossDomain: true });
    expect(provider.seen).toEqual(["https://good.example.org/a", "https://other.example.net/b"]);
    expect(v.reasons).toContain("redirect_cross_domain");
  });

  it("a malicious destination makes the whole chain malicious even though the entry URL looked safe", async () => {
    const analyzer = analyzerFor({
      "https://good.example.org/a": to("https://evil.example.net/login"),
      "https://evil.example.net/login": ok,
    });
    const v = await engineWith(new RulesProvider(), analyzer).analyze("https://good.example.org/a");
    expect(v.level).toBe("malicious");
    expect(v.category).toBe("phishing");
    expect(v.reasons).toContain("redirect_destination:malicious");
    // The merged verdict still identifies the URL the user posted.
    expect(v.hostname).toBe("good.example.org");
  });

  it("a malicious INTERMEDIATE hop is not rescued by a safe landing page", async () => {
    const analyzer = analyzerFor({
      "https://good.example.org/a": to("https://evil.example.net/hop"),
      "https://evil.example.net/hop": to("https://clean.example.com/end"),
      "https://clean.example.com/end": ok,
    });
    const v = await engineWith(new RulesProvider(), analyzer).analyze("https://good.example.org/a");
    expect(v.level).toBe("malicious");
  });

  it("shortener -> malicious destination is malicious (not merely suspicious)", async () => {
    const analyzer = analyzerFor({
      "https://bit.ly/abc": to("https://evil.example.net/x"),
      "https://evil.example.net/x": ok,
    });
    const v = await engineWith(new RulesProvider(), analyzer).analyze("https://bit.ly/abc");
    expect(v.level).toBe("malicious");
  });

  it("shortener -> safe destination is still suspicious (shortener flag is hard)", async () => {
    const analyzer = analyzerFor({
      "https://bit.ly/abc": to("https://good.example.org/x"),
      "https://good.example.org/x": ok,
    });
    const v = await engineWith(new RulesProvider(), analyzer).analyze("https://bit.ly/abc");
    expect(v.level).toBe("suspicious");
    expect(v.reasons).toContain("flag:url_shortener");
  });

  it("redirect to an internal address: suspicious, never contacted, never sent to providers", async () => {
    const provider = new RulesProvider();
    const analyzer = analyzerFor({ "https://good.example.org/a": to("http://127.0.0.1/admin") });
    const v = await engineWith(provider, analyzer).analyze("https://good.example.org/a");
    expect(v.level).toBe("suspicious");
    expect(v.redirect?.status).toBe("unsafe_destination");
    expect(provider.seen.some((u) => u.includes("127.0.0.1"))).toBe(false);
  });

  it("unresolvable destination (DNS error) is unknown even if the provider said safe", async () => {
    const v = await engineWith(
      new RulesProvider(),
      analyzerFor({}, async () => {
        throw new Error("ENOTFOUND");
      }),
    ).analyze("https://good.example.org/a");
    expect(v.level).toBe("unknown");
    expect(v.reasons.some((r) => r.startsWith("redirect:dns_error"))).toBe(true);
  });

  it("too many hops is suspicious", async () => {
    const table: Record<string, HopResponse> = {};
    for (let i = 0; i < 10; i++) table[`https://good.example.org/${i}`] = to(`https://good.example.org/${i + 1}`);
    const v = await engineWith(new RulesProvider(), analyzerFor(table)).analyze("https://good.example.org/0");
    expect(v.level).toBe("suspicious");
    expect(v.redirect?.status).toBe("too_many_hops");
  });

  it("a confirmed-malicious URL is never contacted", async () => {
    let called = 0;
    const analyzer = {
      async analyze(): Promise<RedirectAnalysis> {
        called += 1;
        throw new Error("must not be called");
      },
    };
    const v = await engineWith(new RulesProvider(), analyzer).analyze("https://evil.example.net/a");
    expect(v.level).toBe("malicious");
    expect(called).toBe(0);
  });

  it("an analyzer that throws yields unknown (fail closed)", async () => {
    const analyzer = {
      async analyze(): Promise<RedirectAnalysis> {
        throw new Error("kaput");
      },
    };
    const v = await engineWith(new RulesProvider(), analyzer).analyze("https://good.example.org/a");
    expect(v.level).toBe("unknown");
    expect(v.redirect?.status).toBe("network_error");
  });

  it('redirectMode "shorteners" skips analysis for ordinary URLs but analyzes shorteners', async () => {
    let called = 0;
    const analyzer = {
      async analyze(): Promise<RedirectAnalysis> {
        called += 1;
        throw new Error("x");
      },
    };
    const engine = engineWith(new RulesProvider(), analyzer, "shorteners");
    expect((await engine.analyze("https://good.example.org/a")).level).toBe("safe");
    expect(called).toBe(0);
    await engine.analyze("https://bit.ly/abc");
    expect(called).toBe(1);
  });

  it("malformed URL does not reach the analyzer", async () => {
    let called = 0;
    const analyzer = {
      async analyze(): Promise<RedirectAnalysis> {
        called += 1;
        throw new Error("x");
      },
    };
    const v = await engineWith(new RulesProvider(), analyzer).analyze("javascript:alert(1)");
    expect(v).toMatchObject({ level: "unknown", category: "malformed" });
    expect(called).toBe(0);
  });

  it("policy: admin URL whose chain is unresolved is blocked (not notified as malicious), member is always blocked", async () => {
    const v = await engineWith(
      new RulesProvider(),
      analyzerFor({}, async () => {
        throw new Error("ENOTFOUND");
      }),
    ).analyze("https://good.example.org/a");
    expect(decideModeration({ mode: "strict", senderRole: "admin", verdicts: [v] })).toMatchObject({
      action: "block",
      messageLevel: "unknown",
    });
    expect(decideModeration({ mode: "strict", senderRole: "member", verdicts: [v] }).action).toBe("block");
  });

  it("policy: admin URL with a safe, fully resolved chain is allowed", async () => {
    const v = await engineWith(
      new RulesProvider(),
      analyzerFor({ "https://good.example.org/a": ok }),
    ).analyze("https://good.example.org/a");
    expect(decideModeration({ mode: "strict", senderRole: "admin", verdicts: [v] }).action).toBe("allow");
  });
});

describe("redirect-verdict helpers", () => {
  const verdict = (level: UrlVerdict["level"]): UrlVerdict => ({
    level,
    category: level === "safe" ? "none" : "other",
    confidence: "medium",
    reasons: [`r:${level}`],
    providers: [],
    trustedDomain: false,
    urlHash: "h",
    hostname: "a.example.com",
  });
  const analysis = (status: RedirectAnalysis["status"], crossDomain = false): RedirectAnalysis => ({
    status,
    reason: "test",
    redirectCount: 1,
    chainUrls: [],
    chainHostnames: ["a.example.com"],
    finalUrl: null,
    finalHostname: null,
    finalUrlHash: null,
    finalStatusCode: null,
    crossDomain,
  });

  it("maps statuses: verification failures are unknown, risky behavior is suspicious, final adds nothing", () => {
    expect(levelForRedirectStatus("final")).toBeNull();
    for (const s of ["dns_error", "timeout", "network_error"] as const) expect(levelForRedirectStatus(s)).toBe("unknown");
    for (const s of [
      "unsafe_destination",
      "unsafe_protocol",
      "too_many_hops",
      "redirect_loop",
      "malformed_redirect",
      "malformed_url",
    ] as const) {
      expect(levelForRedirectStatus(s)).toBe("suspicious");
    }
  });

  it("merge never downgrades: worst of original, hops and redirect status wins", () => {
    expect(mergeRedirectVerdict(verdict("safe"), [verdict("safe")], analysis("final")).level).toBe("safe");
    expect(mergeRedirectVerdict(verdict("suspicious"), [verdict("safe")], analysis("final")).level).toBe("suspicious");
    expect(mergeRedirectVerdict(verdict("safe"), [verdict("malicious")], analysis("final")).level).toBe("malicious");
    expect(mergeRedirectVerdict(verdict("malicious"), [verdict("safe")], analysis("timeout")).level).toBe("malicious");
    expect(mergeRedirectVerdict(verdict("suspicious"), [], analysis("dns_error")).level).toBe("suspicious");
    expect(mergeRedirectVerdict(verdict("safe"), [], analysis("redirect_loop")).level).toBe("suspicious");
    expect(mergeRedirectVerdict(verdict("unknown"), [], analysis("redirect_loop")).level).toBe("suspicious");
  });

  it("merged verdict carries only hashes/hostnames in the redirect summary", () => {
    const merged = mergeRedirectVerdict(verdict("safe"), [], analysis("final", true));
    expect(merged.redirect).toBeDefined();
    expect(JSON.stringify(merged.redirect)).not.toMatch(/https?:\/\//);
    expect(merged.reasons).toContain("redirect_cross_domain");
  });
});
