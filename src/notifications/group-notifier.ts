import type { Logger } from "../utils/logger.js";
import type { WhatsAppAdapter } from "../whatsapp/whatsapp-adapter.interface.js";
import { formatGroupAlert, type AlertInfo } from "./formatters.js";

export type NotifyStatus = "sent" | "failed";

/** Sends the group alert. Never throws: a failure is logged and reported to the caller. */
export class GroupNotifier {
  constructor(
    private readonly adapter: WhatsAppAdapter,
    private readonly logger?: Logger,
  ) {}

  async notify(groupId: string, info: AlertInfo): Promise<NotifyStatus> {
    try {
      await this.adapter.sendGroupMessage(groupId, formatGroupAlert(info));
      return "sent";
    } catch (err) {
      this.logger?.error("group notification failed", { error: err });
      return "failed";
    }
  }
}
