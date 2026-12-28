import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { openDatabase } from "../../src/database/database.js";
import {
  AuditLogRepository,
  GroupsRepository,
  MemberAllowedDomainsRepository,
  SecurityEventsRepository,
  TrustedDomainsRepository,
  wipeStoredUserData,
} from "../../src/database/repositories/index.js";
import { startControlPanel, type RunningControlPanel } from "../../src/panel/control-panel.js";
import {
  isSafeSessionDirectory,
  maskAccountId,
  resolveBrowserExecutablePath,
  WwebjsAdapter,
  type WwebjsLoader,
} from "../../src/whatsapp/wwebjs-adapter.js";

describe("WwebjsAdapter session safety and reset", () => {
  it("resolves explicit or system browser executable when bundled Chromium is missing", () => {
    expect(resolveBrowserExecutablePath("/custom/chrome", () => false, () => true)).toBe("/custom/chrome");
    expect(resolveBrowserExecutablePath(undefined, () => true, () => true)).toBeUndefined();
    const detected = resolveBrowserExecutablePath(undefined, () => true, () => false);
    expect(typeof detected).toBe("string");
    expect(detected!.length).toBeGreaterThan(0);
  });

  it("masks account numbers without exposing full digits", () => {
    expect(maskAccountId("15550100123@c.us")).toBe("+15****23");
    expect(maskAccountId(undefined)).toBeUndefined();
  });

  it("refuses unsafe session wipe directories", () => {
    expect(isSafeSessionDirectory("")).toBe(false);
    expect(isSafeSessionDirectory(".")).toBe(false);
    expect(isSafeSessionDirectory("..")).toBe(false);
    expect(isSafeSessionDirectory("./.wwebjs_auth")).toBe(true);
  });

  it("swallows Windows EBUSY errors thrown inside LocalAuth.logout without crashing", async () => {
    let capturedAuth: { logout?: () => Promise<void> } | undefined;
    const loader: WwebjsLoader = async () => {
      class FakeLocalAuth {
        async logout() {
          throw new Error("EBUSY: resource busy or locked, unlink 'session/lockfile'");
        }
      }
      class FakeClient {
        constructor(opts: { authStrategy?: { logout?: () => Promise<void> } }) {
          capturedAuth = opts.authStrategy;
        }
        on() {}
        async initialize() {}
        async destroy() {}
        async getChatById() {
          return { isGroup: true, participants: [] };
        }
        async sendMessage() {}
      }
      return { Client: FakeClient as never, LocalAuth: FakeLocalAuth as never };
    };

    await WwebjsAdapter.create({ loader });
    await expect(capturedAuth?.logout?.()).resolves.toBeUndefined();
  });

  it("waits for WAWebSocketModel.Socket to become non-null before running Client.inject() and sets a modern User-Agent", async () => {
    let passedUserAgent: string | undefined;
    let probeCalls = 0;
    let origInjectRanAtProbe = 0;

    const loader: WwebjsLoader = async () => {
      class FakeClient {
        pupPage = {
          evaluate: async () => {
            probeCalls++;
            return probeCalls < 3 ? "waiting:core(sock=false)" : "ready:all";
          },
        };
        constructor(opts: { userAgent?: string }) {
          passedUserAgent = opts.userAgent;
        }
        on() {}
        async inject() {
          origInjectRanAtProbe = probeCalls;
        }
        async initialize() {
          await this.inject();
        }
        async destroy() {}
        async getChatById() {
          return { isGroup: true, participants: [] };
        }
        async sendMessage() {}
      }
      return { Client: FakeClient as never, LocalAuth: class {} as never };
    };

    const adapter = await WwebjsAdapter.create({ loader });
    await adapter.start();
    expect(passedUserAgent).toContain("Chrome/136.");
    expect(origInjectRanAtProbe).toBe(3);
  });

  it("logs out, deletes session files, clears selfIds, and re-initializes for a new QR", async () => {
    const tempRoot = mkdtempSync(join(tmpdir(), "wabot-session-test-"));
    const sessionDir = join(tempRoot, ".wwebjs_auth");
    mkdirSync(sessionDir, { recursive: true });
    writeFileSync(join(sessionDir, "session.json"), "secret");

    let clientCount = 0;
    let logoutCalls = 0;
    let destroyCalls = 0;
    const listenersByGen: Array<Map<string, (...a: unknown[]) => unknown>> = [];

    const loader: WwebjsLoader = async () => {
      class FakeClient {
        private readonly map = new Map<string, (...a: unknown[]) => unknown>();
        info = { wid: { user: "15550100123" } };
        constructor() {
          clientCount++;
          listenersByGen.push(this.map);
        }
        on(ev: string, cb: (...a: unknown[]) => unknown) {
          this.map.set(ev, cb);
        }
        async initialize() {}
        async logout() {
          logoutCalls++;
        }
        async destroy() {
          destroyCalls++;
        }
        async getChatById() {
          return { isGroup: true, participants: [] };
        }
        async sendMessage() {}
      }
      return { Client: FakeClient as never, LocalAuth: class {} as never };
    };

    try {
      const qrs: string[] = [];
      const adapter = await WwebjsAdapter.create({
        loader,
        sessionPath: sessionDir,
        onQr: (q) => qrs.push(q),
      });
      await adapter.start();

      // Simulate authenticated self command and ready state on client #1
      listenersByGen[0]!.get("ready")?.();
      expect(adapter.getSessionStatus().state).toBe("ready");
      expect(adapter.getSessionStatus().linkedAccountMasked).toBe("+15****23");
      expect(adapter.getSessionStatus().hasSavedSessionFiles).toBe(true);

      const reset = await adapter.resetSession({ restart: true });
      expect(reset.loggedOut).toBe(true);
      expect(reset.restarted).toBe(true);
      expect(logoutCalls).toBe(1);
      expect(destroyCalls).toBe(1);
      expect(clientCount).toBe(2);
      expect(existsSync(sessionDir)).toBe(false);
      expect(adapter.getSessionStatus().linkedAccountMasked).toBeUndefined();
      expect(adapter.getSessionStatus().hasSavedSessionFiles).toBe(false);

      // New client emits a fresh QR code
      listenersByGen[1]!.get("qr")?.("fresh-qr-after-wipe");
      expect(qrs).toEqual(["fresh-qr-after-wipe"]);
      expect(adapter.getSessionStatus().state).toBe("qr_pending");
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });
});

describe("local control panel", () => {
  const panels: RunningControlPanel[] = [];
  afterEach(async () => {
    while (panels.length > 0) {
      await panels.pop()!.stop();
    }
  });

  it("serves UI, blocks CSRF / spoofed Host, and wipes registered user data when authorized", async () => {
    const db = openDatabase(":memory:");
    const audit = new AuditLogRepository(db);
    const groups = new GroupsRepository(db);
    const events = new SecurityEventsRepository(db);
    const trusted = new TrustedDomainsRepository(db, audit);
    const memberDomains = new MemberAllowedDomainsRepository(db, audit);

    const g = groups.upsert("group1@g.us", "Sample Group");
    events.insert({
      groupId: g.id,
      senderId: "user1@c.us",
      urlHash: "a".repeat(64),
      normalizedDomain: "example.com",
      threatLevel: "unknown",
      moderationAction: "block",
      deletionStatus: "deletion_confirmed",
    });
    trusted.add("school.edu", "admin1@c.us");
    memberDomains.add("youtube.com", "admin1@c.us");

    let wipeCount = 0;
    const token = "test-panel-token-123456";
    const panel = await startControlPanel({
      port: 0,
      token,
      getSessionStatus: () => ({
        state: wipeCount === 0 ? "ready" : "qr_pending",
        ...(wipeCount === 0 ? { linkedAccountMasked: "+15****23" } : {}),
        hasSavedSessionFiles: wipeCount === 0,
        updatedAt: new Date().toISOString(),
      }),
      getStats: () => ({
        groups: groups.count(),
        securityEvents: events.countAll(),
        trustedDomains: trusted.list().length,
        memberAllowedDomains: memberDomains.list().length,
      }),
      onWipeUserData: async ({ clearDatabase, clearDomainLists }) => {
        wipeCount++;
        const databaseReport = clearDatabase ? wipeStoredUserData(db, { clearDomainLists }) : undefined;
        return {
          sessionReset: { loggedOut: true, removedPaths: ["./.wwebjs_auth"], restarted: true },
          ...(databaseReport ? { databaseReport } : {}),
        };
      },
      onClearEvents: async () => ({
        eventsRemoved: events.deleteAll(),
        cacheRemoved: 0,
      }),
    });
    panels.push(panel);

    // 1. Serves HTML with strict security headers
    const htmlRes = await fetch(`${panel.url}/`);
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("x-frame-options")).toBe("DENY");
    const html = await htmlRes.text();
    expect(html).toContain("Kayıtlı Kişinin Verilerini Sil");

    // 2. Rejects missing token (CSRF guard)
    const noTokenRes = await fetch(`${panel.url}/api/wipe-user-data`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(noTokenRes.status).toBe(403);
    expect(wipeCount).toBe(0);

    // 3. Rejects foreign Origin header
    const badOriginRes = await fetch(`${panel.url}/api/wipe-user-data`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Panel-Token": token,
        Origin: "https://attacker.example",
      },
      body: "{}",
    });
    expect(badOriginRes.status).toBe(403);
    expect(wipeCount).toBe(0);

    // 4. Authorized wipe clears user/group/event records and redacts actor IDs on kept domain lists
    const okRes = await fetch(`${panel.url}/api/wipe-user-data`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Panel-Token": token,
      },
      body: JSON.stringify({ clearDatabase: true, clearDomainLists: false }),
    });
    expect(okRes.status).toBe(200);
    const body = (await okRes.json()) as { ok: boolean; session: { state: string } };
    expect(body.ok).toBe(true);
    expect(body.session.state).toBe("qr_pending");
    expect(groups.count()).toBe(0);
    expect(events.countAll()).toBe(0);
    expect(trusted.list()[0]?.approved_by).toBe("redacted");
    expect(memberDomains.list()[0]?.approved_by).toBe("redacted");

    db.close();
  });
});
