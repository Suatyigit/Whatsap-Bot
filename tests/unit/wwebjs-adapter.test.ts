// wwebjs adapter tests against a FAKE library (no real WhatsApp, no network, package not installed).
// These verify only our mapping logic; real library behavior stays an ASSUMPTION (live test required).
import { describe, expect, it } from "vitest";
import { extractSenderId, jidText, WwebjsAdapter, type WwebjsLoader } from "../../src/whatsapp/wwebjs-adapter.js";
import type { GroupMessage } from "../../src/whatsapp/whatsapp-adapter.interface.js";

interface FakeMsg {
  id: { _serialized: string };
  from: string;
  author?: string;
  body: string;
  timestamp: number;
  fromMe?: boolean;
  type?: string;
  delete: (everyone?: boolean) => Promise<void>;
  getChat?: () => Promise<{ name?: string }>;
}

function makeFake(opts: { revokeOnDelete?: boolean; withLookup?: boolean; deleteThrows?: boolean } = {}) {
  const listeners = new Map<string, (...a: unknown[]) => unknown>();
  const store = new Map<string, FakeMsg>();
  const sent: Array<{ to: string; text: string }> = [];
  const participants = [
    { id: { _serialized: "admin@c.us" }, isAdmin: true },
    { id: { _serialized: "owner@c.us" }, isSuperAdmin: true },
    { id: { _serialized: "member@c.us" } },
  ];

  class FakeClient {
    on(event: string, cb: (...a: unknown[]) => unknown) {
      listeners.set(event, cb);
    }
    async initialize() {}
    async destroy() {}
    async getChatById() {
      return { isGroup: true, participants };
    }
    async sendMessage(to: string, text: string) {
      sent.push({ to, text });
    }
  }
  if (opts.withLookup !== false) {
    (FakeClient.prototype as unknown as Record<string, unknown>).getMessageById = async (id: string) => store.get(id) ?? null;
  }
  const loader: WwebjsLoader = async () => ({
    Client: FakeClient as never,
    LocalAuth: class {} as never,
  });

  const addMessage = (id: string): FakeMsg => {
    const m: FakeMsg = {
      id: { _serialized: id },
      from: "g1@g.us",
      author: "member@c.us",
      body: "hi",
      timestamp: 1_700_000_000,
      type: "chat",
      delete: async () => {
        if (opts.deleteThrows) throw new Error("not allowed");
        if (opts.revokeOnDelete) m.type = "revoked";
      },
    };
    store.set(id, m);
    return m;
  };
  return { loader, listeners, sent, addMessage };
}

describe("WwebjsAdapter (fake library)", () => {
  it("fails with an explicit error when the library cannot be loaded", async () => {
    const loader: WwebjsLoader = async () => {
      throw new Error("whatsapp-web.js could not be loaded (is it installed?)");
    };
    await expect(WwebjsAdapter.create({ loader })).rejects.toThrow(/could not be loaded/);
  });

  it("maps group messages and ignores private chats and own messages", async () => {
    const f = makeFake();
    const adapter = await WwebjsAdapter.create({ loader: f.loader });
    const got: GroupMessage[] = [];
    adapter.onGroupMessage((m) => {
      got.push(m);
    });
    const listener = f.listeners.get("message")!;
    const base = f.addMessage("m1");
    await listener({ ...base, getChat: async () => ({ name: "Class A" }) });
    await listener({ ...base, from: "123@c.us" });
    await listener({ ...base, fromMe: true });
    await listener({ ...base, author: undefined });
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({ groupId: "g1@g.us", senderId: "member@c.us", messageId: "m1", groupName: "Class A", body: "hi" });
  });

  it("identifies admins/super admins and lists them", async () => {
    const f = makeFake();
    const adapter = await WwebjsAdapter.create({ loader: f.loader });
    expect(await adapter.isSenderAdmin("g1@g.us", "admin@c.us")).toBe(true);
    expect(await adapter.isSenderAdmin("g1@g.us", "owner@c.us")).toBe(true);
    expect(await adapter.isSenderAdmin("g1@g.us", "member@c.us")).toBe(false);
    expect(await adapter.isSenderAdmin("g1@g.us", "stranger@c.us")).toBe(false);
    expect(await adapter.listGroupAdmins("g1@g.us")).toEqual(["admin@c.us", "owner@c.us"]);
  });

  it("confirms deletion only when the message reads back as revoked", async () => {
    const f = makeFake({ revokeOnDelete: true });
    const adapter = await WwebjsAdapter.create({ loader: f.loader });
    f.addMessage("m1");
    expect(await adapter.deleteMessageForEveryone({ groupId: "g1@g.us", messageId: "m1" })).toEqual({ status: "confirmed" });
  });

  it("does NOT confirm when the delete call resolves but the message is still present", async () => {
    const f = makeFake({ revokeOnDelete: false });
    const adapter = await WwebjsAdapter.create({ loader: f.loader });
    adapter.verifyDelayMs = 0;
    f.addMessage("m1");
    const r = await adapter.deleteMessageForEveryone({ groupId: "g1@g.us", messageId: "m1" });
    expect(r.status).toBe("failed");
  });

  it("reports failure when the delete call throws, the message is missing, or lookup is unavailable", async () => {
    const throwing = makeFake({ deleteThrows: true });
    const a1 = await WwebjsAdapter.create({ loader: throwing.loader });
    throwing.addMessage("m1");
    expect((await a1.deleteMessageForEveryone({ groupId: "g1@g.us", messageId: "m1" })).status).toBe("failed");
    expect((await a1.deleteMessageForEveryone({ groupId: "g1@g.us", messageId: "nope" })).status).toBe("failed");

    const noLookup = makeFake({ withLookup: false });
    const a2 = await WwebjsAdapter.create({ loader: noLookup.loader });
    expect((await a2.deleteMessageForEveryone({ groupId: "g1@g.us", messageId: "m1" })).status).toBe("failed");
  });

  it("sends group and direct messages through the client", async () => {
    const f = makeFake();
    const adapter = await WwebjsAdapter.create({ loader: f.loader });
    await adapter.sendGroupMessage("g1@g.us", "a");
    await adapter.sendDirectMessage("admin@c.us", "b");
    expect(f.sent).toEqual([
      { to: "g1@g.us", text: "a" },
      { to: "admin@c.us", text: "b" },
    ]);
  });

  describe("commands typed by the linked account itself (message_create)", () => {
    const own = (body: string, to = "g1@g.us") => ({
      id: { _serialized: "true_g1@g.us_ABC" },
      from: "me@c.us",
      to,
      body,
      timestamp: 1_700_000_000,
      fromMe: true,
    });

    it("delivers only group messages that start with '/' and treats the account as administrator", async () => {
      const f = makeFake();
      const adapter = await WwebjsAdapter.create({ loader: f.loader });
      const got: GroupMessage[] = [];
      adapter.onGroupMessage((m) => {
        got.push(m);
      });
      const created = f.listeners.get("message_create")!;
      await created(own("/status"));
      await created(own("hello everyone"));
      await created(own("/status", "someone@c.us"));
      await created({ ...own("/status"), fromMe: false });
      expect(got.map((m) => [m.groupId, m.senderId, m.body])).toEqual([["g1@g.us", "me@c.us", "/status"]]);
      expect(await adapter.isSenderAdmin("g1@g.us", "me@c.us")).toBe(true);
    });

    it("does not treat other members as administrators", async () => {
      const f = makeFake();
      const adapter = await WwebjsAdapter.create({ loader: f.loader });
      expect(await adapter.isSenderAdmin("g1@g.us", "member@c.us")).toBe(false);
    });
  });

  it("recovers senderId when WhatsApp Web omits msg.author or serializes Wid as {user, server}", async () => {
    expect(jidText({ user: "149283749", server: "lid" })).toBe("149283749@lid");
    expect(extractSenderId({ author: undefined, id: { participant: { user: "149283749", server: "lid" } } })).toBe(
      "149283749@lid",
    );
    expect(
      extractSenderId({ author: undefined, id: {}, _data: { author: { user: "15550100", server: "c.us" } } }),
    ).toBe("15550100@c.us");
    expect(
      extractSenderId({ author: undefined, id: { _serialized: "false_g1@g.us_3EB0123_998877@lid" } }),
    ).toBe("998877@lid");

    const f = makeFake();
    const adapter = await WwebjsAdapter.create({ loader: f.loader });
    const got: GroupMessage[] = [];
    adapter.onGroupMessage((m) => {
      got.push(m);
    });
    const listener = f.listeners.get("message")!;
    const base = f.addMessage("m2");
    await listener({
      ...base,
      author: undefined,
      id: { fromMe: false, remote: "g1@g.us", id: "ABC123", participant: { user: "777888", server: "lid" } },
    });
    expect(got).toHaveLength(1);
    expect(got[0]?.senderId).toBe("777888@lid");
    expect(got[0]?.messageId).toBe("false_g1@g.us_ABC123_777888@lid");
  });
});
