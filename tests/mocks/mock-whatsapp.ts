// In-memory WhatsApp adapter for tests. No network, no real session.
import type {
  DeletionResult,
  GroupMessage,
  GroupMessageHandler,
  MessageRef,
  WhatsAppAdapter,
} from "../../src/whatsapp/whatsapp-adapter.interface.js";

export class MockWhatsApp implements WhatsAppAdapter {
  handler: GroupMessageHandler | undefined;
  admins = new Set<string>(["admin1@c.us"]);
  adminListOverride: string[] | undefined;

  deleteResult: DeletionResult = { status: "confirmed" };
  deleteThrows: Error | undefined;
  adminCheckThrows: Error | undefined;
  listAdminsThrows: Error | undefined;
  groupSendThrows: Error | undefined;
  /** Admin ids whose DM fails. */
  failDmFor = new Set<string>();

  readonly deletions: MessageRef[] = [];
  readonly groupMessages: Array<{ groupId: string; text: string }> = [];
  readonly directMessages: Array<{ userId: string; text: string }> = [];

  onGroupMessage(handler: GroupMessageHandler): void {
    this.handler = handler;
  }

  async emit(message: GroupMessage): Promise<void> {
    if (!this.handler) throw new Error("no handler registered");
    await this.handler(message);
  }

  async isSenderAdmin(_groupId: string, senderId: string): Promise<boolean> {
    if (this.adminCheckThrows) throw this.adminCheckThrows;
    return this.admins.has(senderId);
  }

  async listGroupAdmins(_groupId: string): Promise<string[]> {
    if (this.listAdminsThrows) throw this.listAdminsThrows;
    return this.adminListOverride ?? [...this.admins];
  }

  async deleteMessageForEveryone(ref: MessageRef): Promise<DeletionResult> {
    this.deletions.push(ref);
    if (this.deleteThrows) throw this.deleteThrows;
    return this.deleteResult;
  }

  async sendGroupMessage(groupId: string, text: string): Promise<void> {
    if (this.groupSendThrows) throw this.groupSendThrows;
    this.groupMessages.push({ groupId, text });
  }

  async sendDirectMessage(userId: string, text: string): Promise<void> {
    if (this.failDmFor.has(userId)) throw new Error("dm failed");
    this.directMessages.push({ userId, text });
  }
}

export function makeMessage(overrides: Partial<GroupMessage> = {}): GroupMessage {
  return {
    groupId: "group1@g.us",
    groupName: "Test Group",
    senderId: "member1@c.us",
    messageId: "msg-1",
    body: "hello everyone",
    timestamp: new Date("2026-11-05T10:00:00Z"),
    ...overrides,
  };
}
