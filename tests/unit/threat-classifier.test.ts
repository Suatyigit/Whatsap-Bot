import { describe, expect, it } from "vitest";
import type { ThreatLevel } from "../../src/config/security-policy.js";
import type { Confidence, SecurityResult, ThreatCategory } from "../../src/providers/security-provider.interface.js";
import { classifyThreat } from "../../src/security/threat-classifier.js";
import { normalizeUrl } from "../../src/security/url-normalizer.js";

const NOW = new Date("2026-06-01T12:00:00Z");

function res(
  provider: string,
  classification: ThreatLevel,
  opts: { confidence?: Confidence; category?: ThreatCategory; ageMs?: number; error?: boolean } = {},
): SecurityResult {
  return {
    provider,
    classification,
    category: opts.category ?? (classification === "safe" ? "none" : "phishing"),
    confidence: opts.confidence ?? "high",
    timestamp: new Date(NOW.getTime() - (opts.ageMs ?? 0)),
    ...(opts.error ? { error: { code: "timeout" as const, message: "t" } } : {}),
  };
}

function classify(raw: string, results: SecurityResult[], trustedDomain = false) {
  return classifyThreat({ url: normalizeUrl(raw), results, trustedDomain, now: NOW });
}

describe("classifyThreat", () => {
  it("malformed URL is unknown/malformed", () => {
    const v = classify("javascript:alert(1)", []);
    expect(v.level).toBe("unknown");
    expect(v.category).toBe("malformed");
    expect(v.urlHash).toBeNull();
  });

  it("a single high-confidence malicious result is sufficient", () => {
    const v = classify("https://example.com/a", [res("a", "malicious")]);
    expect(v.level).toBe("malicious");
    expect(v.category).toBe("phishing");
  });

  it("malicious beats safe from another provider (no majority vote)", () => {
    const v = classify("https://example.com/a", [
      res("a", "safe"),
      res("b", "safe"),
      res("c", "malicious", { confidence: "medium" }),
    ]);
    expect(v.level).toBe("malicious");
  });

  it("an errored result claiming malicious is ignored as evidence", () => {
    const v = classify("https://example.com/a", [res("a", "malicious", { error: true })]);
    expect(v.level).toBe("unknown");
    expect(v.category).toBe("provider_unavailable");
  });

  it("low-confidence malicious is only suspicious", () => {
    const v = classify("https://example.com/a", [res("a", "malicious", { confidence: "low" })]);
    expect(v.level).toBe("suspicious");
  });

  it("safe + suspicious from another provider is suspicious (provider_disagreement)", () => {
    const v = classify("https://example.com/a", [res("a", "safe"), res("b", "suspicious")]);
    expect(v.level).toBe("suspicious");
    expect(v.category).toBe("provider_disagreement");
    expect(v.reasons).toContain("provider_disagreement");
  });

  it("suspicious alone keeps the provider category", () => {
    const v = classify("https://example.com/a", [res("b", "suspicious", { category: "social_engineering" })]);
    expect(v.level).toBe("suspicious");
    expect(v.category).toBe("social_engineering");
  });

  it("SAFE needs positive provider evidence", () => {
    expect(classify("https://example.com/a", [res("a", "safe")]).level).toBe("safe");
    const none = classify("https://example.com/a", []);
    expect(none.level).toBe("unknown");
    expect(none.reasons).toEqual(["no_providers"]);
    expect(classify("https://example.com/a", [res("a", "unknown")]).level).toBe("unknown");
  });

  it("provider outage next to a safe result is not safe", () => {
    const v = classify("https://example.com/a", [res("a", "safe"), res("b", "unknown", { error: true })]);
    expect(v.level).toBe("unknown");
    expect(v.category).toBe("provider_unavailable");
  });

  it("stale or low-confidence safe evidence does not count", () => {
    const stale = classify("https://example.com/a", [res("a", "safe", { ageMs: 48 * 3600_000 })]);
    expect(stale.level).toBe("unknown");
    expect(stale.reasons).toEqual(["evidence_stale_or_weak"]);
    expect(classify("https://example.com/a", [res("a", "safe", { confidence: "low" })]).level).toBe("unknown");
  });

  it("stale malicious evidence still blocks", () => {
    const v = classify("https://example.com/a", [res("a", "malicious", { ageMs: 90 * 24 * 3600_000 })]);
    expect(v.level).toBe("malicious");
  });

  it("hard structural flags make a provider-safe URL suspicious", () => {
    const shortener = classify("https://bit.ly/abc", [res("a", "safe")]);
    expect(shortener.level).toBe("suspicious");
    expect(shortener.reasons).toContain("flag:url_shortener");
    expect(classify("http://203.0.113.5/login", [res("a", "safe")]).level).toBe("suspicious");
    expect(classify("https://user:pw@example.com/", [res("a", "safe")]).level).toBe("suspicious");
    expect(classify("http://localhost/x", [res("a", "safe")]).level).toBe("suspicious");
  });

  it("homograph hostname is suspicious even when providers say safe", () => {
    const v = classify("https://exаmple.com/", [res("a", "safe")]); // Cyrillic "а"
    expect(v.level).toBe("suspicious");
  });

  it("soft flags are waived only for trusted domains with positive provider evidence", () => {
    const notTrusted = classify("https://school.xyz/", [res("a", "safe")]);
    expect(notTrusted.level).toBe("suspicious");
    const trusted = classify("https://school.xyz/", [res("a", "safe")], true);
    expect(trusted.level).toBe("safe");
    expect(trusted.reasons).toContain("trusted_domain");
    const trustedNoEvidence = classify("https://school.xyz/", [], true);
    expect(trustedNoEvidence.level).toBe("suspicious");
  });

  it("trusted domain alone is not safe, and does not waive hard flags", () => {
    expect(classify("https://example.com/", [], true).level).toBe("unknown");
    expect(classify("https://bit.ly/x", [res("a", "safe")], true).level).toBe("suspicious");
  });

  it("trusted domain cannot override malicious", () => {
    expect(classify("https://example.com/", [res("a", "malicious")], true).level).toBe("malicious");
  });

  it("verdict carries no full URL", () => {
    const v = classify("https://example.com/secret/path?token=abc", [res("a", "safe")]);
    expect(JSON.stringify(v)).not.toContain("secret");
    expect(v.hostname).toBe("example.com");
  });
});
