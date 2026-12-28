// Startup tests: no real WhatsApp, no network, no files (":memory:" database).
import { describe, expect, it } from "vitest";
import { ConfigError } from "../../src/config/environment.js";
import { start } from "../../src/index.js";
import type { WwebjsLoader } from "../../src/whatsapp/wwebjs-adapter.js";

function fakeLoader(state: { initialized: number; destroyed: number; listeners: Map<string, unknown> }): WwebjsLoader {
  class FakeClient {
    on(event: string, cb: unknown) {
      state.listeners.set(event, cb);
    }
    async initialize() {
      state.initialized++;
    }
    async destroy() {
      state.destroyed++;
    }
    async getChatById() {
      return { isGroup: true, participants: [] };
    }
    async sendMessage() {}
  }
  return async () => ({ Client: FakeClient as never, LocalAuth: class {} as never });
}

const quiet = { logger: { debug() {}, info() {}, warn() {}, error() {} } };

describe("start()", () => {
  it("fails with a configuration error before touching WhatsApp", async () => {
    await expect(start({ env: { LOG_RETENTION_DAYS: "0", DATABASE_PATH: ":memory:" }, appDeps: quiet })).rejects.toBeInstanceOf(
      ConfigError,
    );
  });

  it("fails with a clear message when whatsapp-web.js is missing (no database is opened)", async () => {
    const loader: WwebjsLoader = async () => {
      throw new Error('whatsapp-web.js could not be loaded (is it installed? run "npm install whatsapp-web.js")');
    };
    await expect(start({ env: { DATABASE_PATH: ":memory:" }, loader, appDeps: quiet })).rejects.toThrow(/npm install whatsapp-web\.js/);
  });

  it("wires, connects and stops cleanly with a fake library; message and QR handlers are registered", async () => {
    const state = { initialized: 0, destroyed: 0, listeners: new Map<string, unknown>() };
    const qrs: string[] = [];
    const bot = await start({
      env: { DATABASE_PATH: ":memory:", PANEL_PORT: "0" },
      loader: fakeLoader(state),
      onQr: (q) => qrs.push(q),
      appDeps: { ...quiet, purgeIntervalMs: 0 },
    });
    expect(state.initialized).toBe(1);
    expect(bot.panelUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
    expect(state.listeners.has("message")).toBe(true);
    (state.listeners.get("qr") as (q: string) => void)("fake-qr-payload");
    expect(qrs).toEqual(["fake-qr-payload"]);
    await bot.stop();
    await bot.stop(); // idempotent
    expect(state.destroyed).toBe(1);
  });
});
