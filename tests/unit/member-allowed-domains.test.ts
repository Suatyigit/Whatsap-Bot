// Member-allowed domains (optional administrator-managed exception to "members may not share links").
// Mock WhatsApp + sample domains only; no network and no real URLs.
import { beforeEach, describe, expect, it } from "vitest";
import { AdminCommandHandler } from "../../src/admin/admin-commands.js";
import { checkDomainArgument, parseAdminCommand } from "../../src/admin/command-parser.js";
import type { ThreatLevel } from "../../src/config/security-policy.js";
import { ModerationEngine } from "../../src/core/moderation-engine.js";
import { decideModeration } from "../../src/core/policy-engine.js";
import { openDatabase, type Db } from "../../src/database/database.js";
import {
  AuditLogRepository,
  GroupsRepository,
  MemberAllowedDomainsRepository,
  SecurityEventsRepository,
  TrustedDomainsRepository,
} from "../../src/database/repositories/index.js";
import type { UrlVerdict } from "../../src/security/threat-classifier.js";
import { createLogger } from "../../src/utils/logger.js";
import { MockWhatsApp, makeMessage } from "../mocks/mock-whatsapp.js";

function verdict(level: ThreatLevel, host: string, extra: Partial<UrlVerdict> = {}): UrlVerdict {
  return {
    level,
    category: level === "safe" ? "none" : "other",
    confidence: "high",
    reasons: [],
    providers: [],
    trustedDomain: false,
    urlHash: `hash-${host}`,
    hostname: host,
    ...extra,
  };
}

describe("MemberAllowedDomainsRepository", () => {
  let db: Db;
  let audit: AuditLogRepository;
  let repo: MemberAllowedDomainsRepository;

  beforeEach(() => {
    db = openDatabase(":memory:");
    audit = new AuditLogRepository(db);
    repo = new MemberAllowedDomainsRepository(db, audit);
  });

  it("starts empty, so nothing is allowed by default", () => {
    expect(repo.list()).toEqual([]);
    expect(repo.matches("video.example")).toBe(false);
  });

  it("matches the exact domain and its subdomains only at a label boundary", () => {
    repo.add("Video.Example", "admin1");
    expect(repo.matches("video.example")).toBe(true);
    expect(repo.matches("www.video.example")).toBe(true);
    expect(repo.matches("WWW.VIDEO.EXAMPLE.")).toBe(true);
    expect(repo.matches("evilvideo.example")).toBe(false);
    expect(repo.matches("video.example.evil.test")).toBe(false);
    expect(repo.matches("example")).toBe(false);
    expect(repo.matches("")).toBe(false);
  });

  it("is persisted, can be removed later, and every change is audited", () => {
    repo.add("video.example", "admin1");
    repo.add("video.example", "admin2"); // re-adding is idempotent
    expect(repo.list().map((r) => r.domain)).toEqual(["video.example"]);
    // a fresh repository object over the same database still sees it (persistence)
    expect(new MemberAllowedDomainsRepository(db, audit).matches("video.example")).toBe(true);
    expect(repo.remove("video.example", "admin1")).toBe(true);
    expect(repo.remove("video.example", "admin1")).toBe(false);
    expect(repo.matches("video.example")).toBe(false);
    expect(audit.list().map((r) => r.action)).toEqual([
      "member_domain_removed",
      "member_domain_added",
      "member_domain_added",
    ]);
  });
});

describe("decideModeration with a member allow-list", () => {
  const allowVideo = (v: UrlVerdict) => v.hostname === "video.example";
  const member = (verdicts: UrlVerdict[], extra: { mode?: "strict" | "off" } = {}) =>
    decideModeration({ mode: extra.mode ?? "strict", senderRole: "member", verdicts, memberAllowed: allowVideo });

  it("allows a member link that is on the list AND safe", () => {
    expect(member([verdict("safe", "video.example")])).toMatchObject({
      action: "allow",
      reason: "member_url_allowed_domain",
      notify: false,
    });
  });

  it("never excuses unknown, suspicious or malicious links, even on the list", () => {
    expect(member([verdict("unknown", "video.example")])).toMatchObject({ action: "block", reason: "member_url_not_allowed" });
    expect(member([verdict("suspicious", "video.example")])).toMatchObject({ action: "block_and_notify" });
    expect(member([verdict("malicious", "video.example")])).toMatchObject({ action: "block_and_notify" });
  });

  it("blocks the whole message when any one URL is not allowed", () => {
    expect(member([verdict("safe", "video.example"), verdict("safe", "other.example")])).toMatchObject({
      action: "block",
      reason: "member_url_not_allowed",
    });
    expect(member([verdict("safe", "video.example"), verdict("unknown", "video.example")])).toMatchObject({ action: "block" });
  });

  it("is not used when no list is supplied (strict behavior unchanged)", () => {
    expect(decideModeration({ mode: "strict", senderRole: "member", verdicts: [verdict("safe", "video.example")] })).toMatchObject({
      action: "block",
      reason: "member_url_not_allowed",
    });
  });

  it("does not change administrator decisions", () => {
    expect(decideModeration({ mode: "strict", senderRole: "admin", verdicts: [verdict("unknown", "video.example")], memberAllowed: allowVideo })).toMatchObject({
      action: "block",
      reason: "admin_url_unknown",
    });
  });
});

describe("member allow-list commands", () => {
  it("parses add/remove/list and validates the domain like /allow-domain", () => {
    expect(parseAdminCommand("/allow-member-domain Video.Example")).toMatchObject({
      kind: "command",
      command: { name: "allow-member-domain", domain: "video.example" },
    });
    expect(parseAdminCommand("/remove-member-domain video.example")).toMatchObject({
      kind: "command",
      command: { name: "remove-member-domain", domain: "video.example" },
    });
    expect(parseAdminCommand("/member-domains")).toMatchObject({ kind: "command", command: { name: "member-domains" } });
    expect(parseAdminCommand("/member-domains extra")).toMatchObject({ kind: "invalid" });
    for (const bad of ["https://video.example/x", "192.0.2.10", "*.video.example", "a b", ""]) {
      expect(parseAdminCommand(`/allow-member-domain ${bad}`).kind).toBe("invalid");
    }
    expect(checkDomainArgument("bit.ly", "add").ok).toBe(false); // shorteners are refused
  });
});

describe("end to end: handler + moderation engine", () => {
  const ADMIN = "admin1@c.us";
  const GROUP = "group1@g.us";
  let db: Db;
  let wa: MockWhatsApp;
  let repo: MemberAllowedDomainsRepository;
  let handler: AdminCommandHandler;
  let engine: ModerationEngine;
  let levels: Record<string, UrlVerdict>;

  beforeEach(() => {
    db = openDatabase(":memory:");
    wa = new MockWhatsApp();
    wa.admins = new Set([ADMIN]);
    const audit = new AuditLogRepository(db);
    const groups = new GroupsRepository(db);
    const events = new SecurityEventsRepository(db);
    repo = new MemberAllowedDomainsRepository(db, audit);
    handler = new AdminCommandHandler({
      adapter: wa,
      groups,
      trustedDomains: new TrustedDomainsRepository(db, audit),
      memberAllowedDomains: repo,
      events,
      audit,
      providers: { googleSafeBrowsing: false, virusTotal: false },
    });
    levels = {
      "www.video.example": verdict("safe", "www.video.example"),
      "video.example": verdict("safe", "video.example"),
      "other.example": verdict("safe", "other.example"),
      "bad.video.example": verdict("malicious", "bad.video.example"),
    };
    const security = {
      analyzeMany: async (urls: readonly string[]) => urls.map((u) => levels[new URL(u).hostname] ?? verdict("unknown", new URL(u).hostname)),
    };
    engine = new ModerationEngine({
      adapter: wa,
      security,
      groups,
      events,
      audit,
      memberAllowedDomains: repo,
      logger: createLogger({ sink: () => undefined }),
    });
  });

  const send = (url: string, n = 1) => engine.handleMessage(makeMessage({ body: `look ${url}`, messageId: `m${n}` }));

  it("blocks member links until an administrator adds the domain, then allows them, then blocks again after removal", async () => {
    expect((await send("https://www.video.example/watch?v=1", 1)).handled && wa.deletions.length).toBe(1);

    const added = await handler.handle({ groupId: GROUP, senderId: ADMIN, text: "/allow-member-domain video.example" });
    expect(added.status).toBe("executed");
    expect(wa.directMessages.at(-1)!.text).toContain("video[.]example");
    expect(wa.directMessages.at(-1)!.text).not.toMatch(/https?:\/\//);

    const allowed = await send("https://www.video.example/watch?v=2", 2);
    expect(allowed).toMatchObject({ handled: true, deletion: "not_needed", decision: { action: "allow", reason: "member_url_allowed_domain" } });
    expect(wa.deletions).toHaveLength(1); // still only the first message

    await handler.handle({ groupId: GROUP, senderId: ADMIN, text: "/member-domains" });
    expect(wa.directMessages.at(-1)!.text).toContain("video[.]example");

    await handler.handle({ groupId: GROUP, senderId: ADMIN, text: "/remove-member-domain video.example" });
    await send("https://www.video.example/watch?v=3", 3);
    expect(wa.deletions).toHaveLength(2);
  });

  it("still removes other domains, malicious links on a listed domain, and redirects that leave the list", async () => {
    repo.add("video.example", ADMIN);
    await send("https://other.example/page", 1);
    await send("https://bad.video.example/pay", 2);
    levels["video.example"] = verdict("safe", "video.example", {
      redirect: {
        status: "final",
        reason: "",
        redirectCount: 1,
        chainHostnames: ["video.example", "other.example"],
        finalHostname: "other.example",
        finalUrlHash: "h",
        crossDomain: true,
      },
    });
    await send("https://video.example/go", 3);
    expect(wa.deletions.map((d) => d.messageId)).toEqual(["m1", "m2", "m3"]);
  });

  it("does not let a non-administrator change the list", async () => {
    const res = await handler.handle({ groupId: GROUP, senderId: "member1@c.us", text: "/allow-member-domain video.example" });
    expect(res.status).toBe("unauthorized");
    expect(repo.list()).toEqual([]);
  });
});
