// Isolated WhatsApp adapter contract. The moderation engine depends ONLY on this interface;
// no WhatsApp library type leaks past src/whatsapp/. All real-world behavior behind it is
// ASSUMPTION / LIVE TEST REQUIRED (see docs/FEASIBILITY.md): whatsapp-web.js is unofficial.

export interface GroupMessage {
  /** WhatsApp group id (opaque string). */
  groupId: string;
  groupName?: string;
  /** Sender's WhatsApp user id inside the group (opaque string). */
  senderId: string;
  /** Sender's display name (WhatsApp profile name), resolved before any deletion. Best effort; may be absent. */
  senderName?: string;
  /** Sender's phone number as digits, resolved before any deletion. Best effort; may be absent. */
  senderPhone?: string;
  messageId: string;
  /** Message text. */
  body: string;
  /** Media caption, when the adapter exposes it separately from `body`. */
  caption?: string;
  timestamp: Date;
}

export interface MessageRef {
  groupId: string;
  messageId: string;
}

/**
 * Result of "delete for everyone". Only `confirmed` may ever be reported to users as "deleted".
 *  - confirmed:   the adapter verified the message is gone/revoked (not merely that the call resolved).
 *  - failed:      the call failed, or its effect could not be verified.
 *  - unsupported: the capability is not available (e.g. bot is not a group admin).
 */
export type DeletionResult =
  | { status: "confirmed" }
  | { status: "failed"; reason: string }
  | { status: "unsupported"; reason: string };

export type GroupMessageHandler = (message: GroupMessage) => Promise<void> | void;

export interface WhatsAppAdapter {
  /** Registers the single group-message handler. Messages sent by the bot itself must not be delivered. */
  onGroupMessage(handler: GroupMessageHandler): void;
  /** Rejects when admin status cannot be determined (the engine then treats the sender as a member). */
  isSenderAdmin(groupId: string, senderId: string): Promise<boolean>;
  /** Current group administrator user ids (notification recipients). */
  listGroupAdmins(groupId: string): Promise<string[]>;
  deleteMessageForEveryone(ref: MessageRef): Promise<DeletionResult>;
  sendGroupMessage(groupId: string, text: string): Promise<void>;
  sendDirectMessage(userId: string, text: string): Promise<void>;
}
