import { describe, expect, it } from "vitest";
import { openDatabase } from "../../src/database/database.js";
import { GroupsRepository, SecurityEventsRepository } from "../../src/database/repositories/index.js";
import { LocalIntelligenceProvider } from "../../src/providers/local-intelligence.provider.js";
import { normalizeUrl } from "../../src/security/url-normalizer.js";

describe("LocalIntelligenceProvider", () => {
  it("flags blocklisted domains and their subdomains as malicious/blocklisted", async () => {
    const p = new LocalIntelligenceProvider({ blocklist: ["Evil.example", " .bad.example. "] });
    const hit = await p.checkUrl("https://evil.example/login");
    expect(hit).toMatchObject({ classification: "malicious", category: "blocklisted", confidence: "high" });
    expect((await p.checkUrl("https://a.b.evil.example/")).classification).toBe("malicious");
    expect((await p.checkUrl("https://x.bad.example/")).classification).toBe("malicious");
  });

  it("does not match lookalike suffixes", async () => {
    const p = new LocalIntelligenceProvider({ blocklist: ["evil.example"] });
    expect((await p.checkUrl("https://notevil.example/")).classification).toBe("unknown");
    expect((await p.checkUrl("https://evil.example.org/")).classification).toBe("unknown");
  });

  it("never reports safe: a miss is unknown", async () => {
    const p = new LocalIntelligenceProvider({ blocklist: [] });
    expect(await p.checkUrl("https://example.com/")).toMatchObject({ classification: "unknown", confidence: "low" });
  });

  it("blocklist can be replaced and extended", async () => {
    const p = new LocalIntelligenceProvider({ blocklist: ["a.example"] });
    p.addToBlocklist("b.example");
    expect((await p.checkUrl("https://b.example/")).classification).toBe("malicious");
    p.replaceBlocklist(["c.example"]);
    expect((await p.checkUrl("https://a.example/")).classification).toBe("unknown");
    expect((await p.checkUrl("https://c.example/")).classification).toBe("malicious");
  });

  it("uses previously identified threat records (by URL hash)", async () => {
    const db = openDatabase(":memory:");
    const group = new GroupsRepository(db).upsert("g1@g.us", "Test");
    const events = new SecurityEventsRepository(db);
    const n = normalizeUrl("https://threat.example/phish?id=1");
    if (!n.ok) throw new Error("fixture must normalize");
    events.insert({
      groupId: group.id,
      senderId: "u1",
      urlHash: n.urlHash,
      normalizedDomain: n.hostname,
      threatLevel: "malicious",
      moderationAction: "block_and_notify",
      deletionStatus: "classified",
    });
    const p = new LocalIntelligenceProvider({ hasKnownThreat: (h) => events.hasMaliciousRecord(h) });
    expect(await p.checkUrl(n.normalizedUrl)).toMatchObject({ classification: "malicious", category: "known_threat" });
    expect((await p.checkUrl("https://threat.example/other")).classification).toBe("unknown");
  });

  it("a failing threat record lookup is reported as an error, not as safe", async () => {
    const p = new LocalIntelligenceProvider({
      hasKnownThreat: () => {
        throw new Error("db down");
      },
    });
    const r = await p.checkUrl("https://example.com/");
    expect(r.error?.code).toBe("unavailable");
    expect(r.classification).toBe("unknown");
  });
});
