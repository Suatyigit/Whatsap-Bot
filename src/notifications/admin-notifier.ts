import type { Logger } from "../utils/logger.js";
import type { WhatsAppAdapter } from "../whatsapp/whatsapp-adapter.interface.js";
import { formatAdminAlert, formatAdminDeletionFailure, type AlertInfo } from "./formatters.js";

export interface AdminNotifyResult {
  /** Administrators found (0 also when the list could not be read; see `listFailed`). */
  total: number;
  sent: number;
  failed: number;
  listFailed: boolean;
}

/** DMs every group administrator. One failing recipient never stops the others; never throws. */
export class AdminNotifier {
  constructor(
    private readonly adapter: WhatsAppAdapter,
    private readonly logger?: Logger,
  ) {}

  /** `kind: "deletion_failure"` uses the separate urgent template. */
  async notify(groupId: string, info: AlertInfo, kind: "alert" | "deletion_failure"): Promise<AdminNotifyResult> {
    let admins: string[];
    try {
      admins = [...new Set(await this.adapter.listGroupAdmins(groupId))];
    } catch (err) {
      this.logger?.error("admin list unavailable; administrators not notified", { error: err });
      return { total: 0, sent: 0, failed: 0, listFailed: true };
    }

    const text = kind === "deletion_failure" ? formatAdminDeletionFailure(info) : formatAdminAlert(info);
    let sent = 0;
    let failed = 0;
    for (const adminId of admins) {
      try {
        await this.adapter.sendDirectMessage(adminId, text);
        sent++;
      } catch (err) {
        failed++;
        this.logger?.error("admin notification failed", { error: err });
      }
    }
    // An empty admin list means nobody was told: report it as a failure to the caller.
    return { total: admins.length, sent, failed, listFailed: false };
  }
}
