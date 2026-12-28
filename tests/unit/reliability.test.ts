// Reconnecting after connection loss, on-disk deletion, default mode and internal-address privacy.
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildApp } from "../../src/app.js";
import { loadConfig } from "../../src/config/environment.js";
import { SecurityEngine } from "../../src/core/security-engine.js";
import { LocalIntelligenceProvider } from "../../src/providers/local-intelligence.provider.js";
import { WwebjsAdapter, type WwebjsLoader } from "../../src/whatsapp/wwebjs-adapter.js";
import { MockProvider } from "../mocks/mock-provider.js";
import { MockWhatsApp, makeMessage } from "../mocks/mock-whatsapp.js";

describe("automatic reconnect", () => {
  beforeEach(() => void vi.useFakeTimers());
  afterEach(() => void vi.useRealTimers());

  async function setup() {
    const clients: FakeClient[] = [];
    const state = { failInit: false };
    class FakeClient {
      listeners = new Map<string, (d?: unknown) => void>();
      destroyed = 0;
      crash: () => void = () => undefined;
      pupBrowser = { once: (_: string, cb: () => void) => void (this.crash = cb) };
      constructor() {
        clients.push(this);
      }
      on(event: string, cb: (d?: unknown) => void) {
        this.listeners.set(event, cb);
      }
      emit(event: string, detail?: unknown) {
        this.listeners.get(event)!(detail);
      }
      async initialize() {
        if (state.failInit) throw new Error("net::ERR_INTERNET_DISCONNECTED");
      }
      async destroy() {
        this.destroyed++;
      }
    }
    const loader: WwebjsLoader = async () => ({ Client: FakeClient as never, LocalAuth: class {} as never });
    const adapter = await WwebjsAdapter.create({ loader, reconnect: { initialMs: 1000, maxMs: 4000 } });
    await adapter.start();
    clients[0]!.emit("ready");
    return { adapter, clients, state };
  }

  it("replaces the client after a dropped connection, once, and ignores the old one", async () => {
    const { adapter, clients } = await setup();
    clients[0]!.emit("disconnected", "CONFLICT");
    clients[0]!.crash(); // the library closes the browser right after
    expect(adapter.getSessionStatus().state).toBe("reconnecting");
    await vi.advanceTimersByTimeAsync(1000);
    expect(clients).toHaveLength(2);
    expect(clients[0]!.destroyed).toBe(1);
    clients[1]!.emit("ready");
    clients[0]!.emit("disconnected", "CONFLICT");
    await vi.advanceTimersByTimeAsync(10_000);
    expect(clients).toHaveLength(2);
    expect(adapter.getSessionStatus().state).toBe("ready");
  });

  it("notices a browser crash and keeps retrying with growing, capped delays until it succeeds", async () => {
    const { adapter, clients, state } = await setup();
    state.failInit = true;
    clients[0]!.crash();
    const seen: number[] = [];
    for (const wait of [1000, 2000, 4000, 4000]) {
      await vi.advanceTimersByTimeAsync(wait - 1);
      const before = clients.length;
      await vi.advanceTimersByTimeAsync(1);
      seen.push(clients.length - before);
    }
    expect(seen).toEqual([1, 1, 1, 1]);
    state.failInit = false;
    await vi.advanceTimersByTimeAsync(4000);
    clients.at(-1)!.emit("ready");
    expect(adapter.getSessionStatus().state).toBe("ready");
    const count = clients.length;
    clients.at(-1)!.crash();
    await vi.advanceTimersByTimeAsync(1000); // the delay starts over after a successful connection
    expect(clients).toHaveLength(count + 1);
  });

  it("does not reconnect after stop() or when WhatsApp blocked the account", async () => {
    const stopped = await setup();
    stopped.clients[0]!.emit("disconnected", "CONFLICT");
    await stopped.adapter.stop();
    const blocked = await setup();
    blocked.clients[0]!.emit("disconnected", "TOS_BLOCK");
    blocked.clients[0]!.crash();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(stopped.clients).toHaveLength(1);
    expect(blocked.clients).toHaveLength(1);
    expect(blocked.adapter.getSessionStatus().state).toBe("disconnected");
  });
});

describe("stored data", () => {
  let dir: string;
  beforeEach(() => void (dir = mkdtempSync(join(tmpdir(), "bot-test-"))));
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const app = (env: Record<string, string> = {}) =>
    buildApp(loadConfig({ LOG_LEVEL: "error", DATABASE_PATH: join(dir, "bot.db"), ...env }), {
      adapter: new MockWhatsApp(),
      purgeIntervalMs: 0,
      network: { resolveDns: async () => [] },
    });
  const onDisk = (text: string) => readdirSync(dir).some((f) => readFileSync(join(dir, f)).includes(text));

  it("a data wipe leaves no sender id behind in any database file", async () => {
    const a = app();
    try {
      for (let i = 0; i < 50; i++) {
        await a.moderation.handleMessage(makeMessage({ senderId: `SENDER-MARK-${i}@c.us`, body: `https://x${i}.test/` }));
      }
      expect(onDisk("SENDER-MARK")).toBe(true);
      a.wipeUserData();
      expect(onDisk("SENDER-MARK")).toBe(false);
    } finally {
      a.stop();
    }
  });

  it("SECURITY_MODE applies to new groups only", () => {
    const first = app({ SECURITY_MODE: "off" });
    expect(first.repositories.groups.upsert("g1", "A").security_mode).toBe("off");
    first.stop();
    const second = app();
    expect(second.repositories.groups.upsert("g1", "B").security_mode).toBe("off");
    expect(second.repositories.groups.upsert("g2", "C").security_mode).toBe("strict");
    second.stop();
  });
});

describe("internal addresses", () => {
  it.each(["http://192.168.1.1/admin", "http://router.local/"])("%s is only shown to local providers", async (url) => {
    const external = new MockProvider({ name: "external", classification: "safe" });
    const local = new LocalIntelligenceProvider();
    const check = vi.spyOn(local, "checkUrl");
    const engine = new SecurityEngine({ providers: [local, external], trustedDomains: { isTrusted: () => false }, timeoutMs: 100 });
    expect((await engine.analyze(url)).level).toBe("suspicious");
    expect(external.calls).toEqual([]);
    expect(check).toHaveBeenCalledTimes(1);
  });
});
