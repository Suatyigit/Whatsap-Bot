import { describe, expect, it } from "vitest";
import type { SecurityMode, ThreatLevel } from "../../src/config/security-policy.js";
import { decideModeration, worstLevel, type SenderRole } from "../../src/core/policy-engine.js";
import type { UrlVerdict } from "../../src/security/threat-classifier.js";

function verdict(level: ThreatLevel, extra: Partial<UrlVerdict> = {}): UrlVerdict {
  return {
    level,
    category: level === "safe" ? "none" : "other",
    confidence: "high",
    reasons: [],
    providers: [],
    trustedDomain: false,
    urlHash: "h",
    hostname: "example.com",
    ...extra,
  };
}

const decide = (role: SenderRole, levels: ThreatLevel[], mode: SecurityMode = "strict") =>
  decideModeration({ mode, senderRole: role, verdicts: levels.map((l) => verdict(l)) });

describe("decideModeration (strict)", () => {
  it("message without URLs is allowed", () => {
    expect(decide("member", [])).toMatchObject({ action: "allow", reason: "no_urls", notify: false });
  });

  it("admin + SAFE URL is allowed", () => {
    expect(decide("admin", ["safe"])).toMatchObject({ action: "allow", reason: "admin_url_safe", notify: false });
  });

  it("admin + SUSPICIOUS URL is blocked and notified", () => {
    expect(decide("admin", ["suspicious"])).toMatchObject({
      action: "block_and_notify",
      messageLevel: "suspicious",
      reason: "admin_url_suspicious",
      notify: true,
    });
  });

  it("admin + MALICIOUS URL is blocked and notified", () => {
    expect(decide("admin", ["malicious"])).toMatchObject({
      action: "block_and_notify",
      messageLevel: "malicious",
      reason: "admin_url_malicious",
    });
  });

  it("admin + UNKNOWN URL is blocked, kept distinct from suspicious/malicious", () => {
    expect(decide("admin", ["unknown"])).toMatchObject({
      action: "block",
      messageLevel: "unknown",
      reason: "admin_url_unknown",
    });
  });

  it("member URL is blocked regardless of reputation", () => {
    for (const level of ["safe", "unknown", "suspicious", "malicious"] as const) {
      const d = decide("member", [level]);
      expect(d.action).not.toBe("allow");
      expect(d.reason).toBe("member_url_not_allowed");
      expect(d.messageLevel).toBe(level);
    }
    expect(decide("member", ["safe"]).action).toBe("block");
    expect(decide("member", ["malicious"]).action).toBe("block_and_notify");
  });

  it("one bad URL blocks the whole message", () => {
    expect(decide("admin", ["safe", "safe", "malicious"]).action).toBe("block_and_notify");
    expect(decide("admin", ["safe", "unknown"]).action).toBe("block");
    expect(decide("admin", ["safe", "safe"]).action).toBe("allow");
  });

  it("worst level ordering: malicious > suspicious > unknown > safe", () => {
    const w = (l: ThreatLevel[]) => worstLevel(l.map((x) => verdict(x)));
    expect(w(["safe", "unknown"])).toBe("unknown");
    expect(w(["unknown", "suspicious"])).toBe("suspicious");
    expect(w(["suspicious", "malicious", "safe"])).toBe("malicious");
    expect(w([])).toBe("safe");
  });

  it("administrator status or trusted domain never turns a non-safe verdict into allow", () => {
    const d = decideModeration({
      mode: "strict",
      senderRole: "admin",
      verdicts: [verdict("malicious", { trustedDomain: true })],
    });
    expect(d.action).toBe("block_and_notify");
  });

  it("an unexpected mode value fails closed to strict", () => {
    const d = decideModeration({
      mode: "bogus" as SecurityMode,
      senderRole: "member",
      verdicts: [verdict("safe")],
    });
    expect(d.action).toBe("block");
  });
});

describe("decideModeration (off)", () => {
  it("allows non-malicious URLs", () => {
    expect(decide("member", ["safe"], "off")).toMatchObject({ action: "allow", reason: "security_off" });
    expect(decide("member", ["unknown", "suspicious"], "off").action).toBe("allow");
  });

  it("still blocks confirmed malicious URLs", () => {
    expect(decide("admin", ["malicious"], "off")).toMatchObject({
      action: "block_and_notify",
      reason: "security_off_malicious",
    });
  });
});
