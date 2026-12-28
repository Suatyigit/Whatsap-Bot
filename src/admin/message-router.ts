// Message router: sends "/..." messages to the admin command handler BEFORE moderation, but the
// command path never replaces moderation. EVERY message still goes through ModerationEngine, so
//  - a member cannot hide a URL inside a command ("/allow-domain https://...") and
//  - an administrator's command text is scanned like any other administrator message
//    (e.g. "/allow-domain school.edu" is itself analyzed as a bare-domain URL; the command has already
//    run by then, and the message may be removed under strict mode as an unverified link).
// The command handler is isolated: if it throws, moderation still runs.
import type { ModerationOutcome } from "../core/moderation-engine.js";
import { extractUrls } from "../security/url-extractor.js";
import type { Logger } from "../utils/logger.js";
import type { GroupMessage, WhatsAppAdapter } from "../whatsapp/whatsapp-adapter.interface.js";
import type { AdminCommandInput, AdminCommandResult } from "./admin-commands.js";

export interface MessageRouterOptions {
  adapter: Pick<WhatsAppAdapter, "onGroupMessage">;
  commands: { handle(input: AdminCommandInput): Promise<AdminCommandResult> };
  moderation: { handleMessage(message: GroupMessage): Promise<ModerationOutcome> };
  logger?: Logger;
}

export interface RouteOutcome {
  /** Undefined when the message was not a command candidate or the handler crashed. */
  command: AdminCommandResult | undefined;
  moderation: ModerationOutcome;
}

const isCommandCandidate = (text: string): boolean => text.trimStart().startsWith("/");

/**
 * True when `route()` would do anything with this text (a command, or at least one URL to moderate). Lets the
 * adapter skip the expensive group/sender lookups for ordinary chat.
 */
export function needsMessageDetails(text: string): boolean {
  return isCommandCandidate(text) || extractUrls(text).length > 0;
}

export class MessageRouter {
  constructor(private readonly o: MessageRouterOptions) {}

  /** Registers the router as the adapter's single group-message handler. Never lets an error escape. */
  start(): void {
    this.o.adapter.onGroupMessage(async (message) => {
      try {
        await this.route(message);
      } catch (err) {
        this.o.logger?.error("message router crashed", { error: err });
      }
    });
  }

  async route(message: GroupMessage): Promise<RouteOutcome> {
    let command: AdminCommandResult | undefined;
    if (isCommandCandidate(message.body)) {
      try {
        command = await this.o.commands.handle({
          groupId: message.groupId,
          ...(message.groupName !== undefined ? { groupName: message.groupName } : {}),
          senderId: message.senderId,
          text: message.body,
        });
      } catch (err) {
        this.o.logger?.error("admin command handler crashed", { error: err });
      }
    }
    // Always moderate: the command path is not a bypass.
    const moderation = await this.o.moderation.handleMessage(message);
    return { command, moderation };
  }
}
