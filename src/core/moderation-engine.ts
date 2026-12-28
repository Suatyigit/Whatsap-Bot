// Moderation engine (see ARCHITECTURE.md). Orchestrates, in order:
//  receive -> group/sender -> admin check -> URL extraction -> analyze EVERY URL -> policy ->
//  delete -> verify deletion -> notify group + admins -> record event.
// When the block is certain before the analysis ends (member link in strict mode), deletion starts right away and
// runs alongside the analysis, which then only decides who is notified and what is recorded.
//
// Design rules (strict, fail closed):
//  - A message without URLs is not touched, not logged, not stored (no message history is kept).
//  - Admin verification failure => sender is treated as a member.
//  - Security engine failure => the message is treated as UNKNOWN (blocked), never allowed.
//  - "Deleted/blocked" is only ever claimed after the adapter CONFIRMED deletion.
//  - Deletion failure/unsupported => administrators are notified immediately; nobody is told "blocked".
//  - DB/notification failures are logged (and audited when possible) but never crash the flow.
// Note: admin status is looked up only for messages that contain URLs (saves a lookup per chat message).
import type { DeletionStatus, SecurityMode, ThreatLevel } from "../config/security-policy.js";
import type {
  AuditLogRepository,
  GroupRow,
  GroupsRepository,
  MemberAllowedDomainsRepository,
  SecurityEventsRepository,
} from "../database/repositories/index.js";
import { AdminNotifier, type AdminNotifyResult } from "../notifications/admin-notifier.js";
import type { AlertInfo, DeletionOutcome } from "../notifications/formatters.js";
import { GroupNotifier, type NotifyStatus } from "../notifications/group-notifier.js";
import { extractUrls } from "../security/url-extractor.js";
import { normalizeUrl } from "../security/url-normalizer.js";
import type { UrlVerdict } from "../security/threat-classifier.js";
import type { Logger } from "../utils/logger.js";
import type { DeletionResult, GroupMessage, WhatsAppAdapter } from "../whatsapp/whatsapp-adapter.interface.js";
import { decideModeration, isBlockCertain, type PolicyDecision, type SenderRole } from "./policy-engine.js";

export interface ModerationOptions {
  adapter: WhatsAppAdapter;
  security: { analyzeMany(urls: readonly string[]): Promise<UrlVerdict[]> };
  groups: Pick<GroupsRepository, "upsert">;
  events: Pick<SecurityEventsRepository, "insert" | "updateDeletionStatus">;
  audit?: Pick<AuditLogRepository, "record">;
  /** Administrator-managed list of domains members may link to (optional; absent/empty = strict as before). */
  memberAllowedDomains?: Pick<MemberAllowedDomainsRepository, "matches">;
  logger?: Logger;
}

export type ModerationOutcome =
  | { handled: false; skipped: "no_urls" | "group_disabled" }
  | {
      handled: true;
      senderRole: SenderRole;
      decision: PolicyDecision;
      /** "not_needed" when the message was allowed. */
      deletion: DeletionOutcome | "not_needed";
      groupNotification: NotifyStatus | "not_required";
      adminNotification: AdminNotifyResult | "not_required";
      urlCount: number;
      eventsRecorded: number;
      analysisFailed: boolean;
    };

/** Synthetic verdict used when the security engine itself failed: unknown => blocked under strict mode. */
const ANALYSIS_FAILED_VERDICT: UrlVerdict = {
  level: "unknown",
  category: "provider_unavailable",
  confidence: "low",
  reasons: ["analysis_error"],
  providers: [],
  trustedDomain: false,
  urlHash: null,
  hostname: null,
};

export class ModerationEngine {
  private readonly groupNotifier: GroupNotifier;
  private readonly adminNotifier: AdminNotifier;

  constructor(private readonly o: ModerationOptions) {
    this.groupNotifier = new GroupNotifier(o.adapter, o.logger);
    this.adminNotifier = new AdminNotifier(o.adapter, o.logger);
  }

  /** Registers the engine as the adapter's group-message handler. Never lets an error escape. */
  start(): void {
    this.o.adapter.onGroupMessage(async (message) => {
      try {
        await this.handleMessage(message);
      } catch (err) {
        this.o.logger?.error("moderation handler crashed", { error: err });
      }
    });
  }

  async handleMessage(message: GroupMessage): Promise<ModerationOutcome> {
    const log = this.o.logger;

    // Step 5 (first, to avoid touching plain chat): extract URLs from body and caption together.
    const text = [message.body, message.caption].filter((s): s is string => typeof s === "string" && s !== "").join("\n");
    const urls = [...new Set(extractUrls(text).map((u) => u.raw))];
    if (urls.length === 0) return { handled: false, skipped: "no_urls" };

    log?.info("message received", { messageId: message.messageId, urlCount: urls.length });

    // Steps 2-3: group row (mode). DB failure => strict mode, no event recording.
    let group: GroupRow | undefined;
    try {
      group = this.o.groups.upsert(message.groupId, message.groupName ?? "");
    } catch (err) {
      log?.error("group lookup failed; using strict mode", { error: err });
    }
    if (group && group.enabled === 0) {
      log?.info("group disabled; message ignored", { messageId: message.messageId });
      return { handled: false, skipped: "group_disabled" };
    }
    const mode: SecurityMode = group?.security_mode === "off" ? "off" : "strict";

    // Step 7 (started early, runs alongside the admin lookup): analyze every URL.
    const analysis = this.analyzeUrls(urls);

    // Step 4: admin verification; failure => member (fail closed).
    let senderRole: SenderRole = "member";
    try {
      senderRole = (await this.o.adapter.isSenderAdmin(message.groupId, message.senderId)) ? "admin" : "member";
    } catch (err) {
      log?.warn("admin verification failed; treating sender as member", { error: err });
    }

    // Steps 9-10 early: do not leave a link that is certain to be removed visible while it is being analyzed.
    const earlyDeletion = isBlockCertain(mode, senderRole, this.everyUrlMayBeAllowed(urls))
      ? this.deleteMessage(message)
      : undefined;

    const { verdicts, analysisFailed } = await analysis;

    // Step 8: policy. After an early deletion the allow-list is not consulted again, so a list change made
    // meanwhile cannot produce an "allow" decision for a message that is already being removed.
    const decision = decideModeration({
      mode,
      senderRole,
      verdicts,
      ...(earlyDeletion ? {} : { memberAllowed: this.memberAllowedPredicate() }),
    });
    log?.info("message classified", {
      messageId: message.messageId,
      senderRole,
      level: decision.messageLevel,
      action: decision.action,
      reason: decision.reason,
    });

    const blocked = decision.action !== "allow";
    const eventIds = this.recordEvents(group, message.senderId, verdicts, decision, blocked ? "deletion_requested" : "classified");

    if (!blocked) {
      return {
        handled: true,
        senderRole,
        decision,
        deletion: "not_needed",
        groupNotification: "not_required",
        adminNotification: "not_required",
        urlCount: urls.length,
        eventsRecorded: eventIds.length,
        analysisFailed,
      };
    }

    // Steps 9-10: delete and verify.
    const deletion = await (earlyDeletion ?? this.deleteMessage(message));
    this.updateEvents(eventIds, deletion === "confirmed" ? "deletion_confirmed" : "deletion_failed");

    // Step 11: notifications.
    const info: AlertInfo = {
      senderRole,
      level: decision.messageLevel,
      reason: decision.reason,
      deletion,
      // Personal data: goes to the administrator notifications only, never to the group text or the logs.
      ...(message.senderName !== undefined ? { senderName: message.senderName } : {}),
      ...(message.senderPhone !== undefined ? { senderPhone: message.senderPhone } : {}),
    };
    let groupNotification: NotifyStatus | "not_required" = "not_required";
    let adminNotification: AdminNotifyResult | "not_required" = "not_required";

    if (decision.notify) {
      groupNotification = await this.groupNotifier.notify(message.groupId, info);
      adminNotification = await this.adminNotifier.notify(
        message.groupId,
        info,
        deletion === "confirmed" ? "alert" : "deletion_failure",
      );
    } else if (deletion !== "confirmed") {
      // Plain "block" (no alert) but removal failed: administrators must know immediately.
      adminNotification = await this.adminNotifier.notify(message.groupId, info, "deletion_failure");
    }

    this.auditNotificationProblems(groupNotification, adminNotification);

    return {
      handled: true,
      senderRole,
      decision,
      deletion,
      groupNotification,
      adminNotification,
      urlCount: urls.length,
      eventsRecorded: eventIds.length,
      analysisFailed,
    };
  }

  /** Never rejects. Engine failure => one unknown verdict (blocked). */
  private async analyzeUrls(urls: readonly string[]): Promise<{ verdicts: UrlVerdict[]; analysisFailed: boolean }> {
    try {
      const verdicts = await this.o.security.analyzeMany(urls);
      if (verdicts.length === 0) throw new Error("security engine returned no verdicts");
      return { verdicts, analysisFailed: false };
    } catch (err) {
      this.o.logger?.error("security analysis failed; treating message as unknown", { error: err });
      return { verdicts: [ANALYSIS_FAILED_VERDICT], analysisFailed: true };
    }
  }

  /**
   * False when some URL can never pass the member-allowed list (malformed, or host not listed). A lookup error
   * answers true: undecided, so the normal order (analysis, decision, deletion) applies.
   */
  private everyUrlMayBeAllowed(urls: readonly string[]): boolean {
    const list = this.o.memberAllowedDomains;
    if (!list) return false;
    try {
      return urls.every((raw) => {
        const url = normalizeUrl(raw);
        return url.ok && list.matches(url.hostname);
      });
    } catch {
      return true;
    }
  }

  /**
   * A verdict counts as "allowed for members" only when its host AND the final host AND every redirect hop are
   * on the list (so an allowed name cannot launder a redirect to somewhere else). Any lookup error => not allowed.
   */
  private memberAllowedPredicate(): ((v: UrlVerdict) => boolean) | undefined {
    const list = this.o.memberAllowedDomains;
    if (!list) return undefined;
    return (v) => {
      try {
        const hosts = [v.hostname, v.redirect?.finalHostname, ...(v.redirect?.chainHostnames ?? [])].filter(
          (h): h is string => typeof h === "string" && h !== "",
        );
        if (!v.hostname) return false;
        return hosts.every((h) => list.matches(h));
      } catch (err) {
        this.o.logger?.error("member allow-list lookup failed; treating as not allowed", { error: err });
        return false;
      }
    };
  }

  private async deleteMessage(message: GroupMessage): Promise<DeletionOutcome> {
    this.o.logger?.info("deletion requested", { messageId: message.messageId });
    let result: DeletionResult;
    try {
      result = await this.o.adapter.deleteMessageForEveryone({ groupId: message.groupId, messageId: message.messageId });
    } catch (err) {
      this.o.logger?.error("deletion failed", { messageId: message.messageId, error: err });
      return "failed";
    }
    if (result.status === "confirmed") {
      this.o.logger?.info("deletion confirmed", { messageId: message.messageId });
      return "confirmed";
    }
    this.o.logger?.error(result.status === "unsupported" ? "deletion unsupported" : "deletion failed", {
      messageId: message.messageId,
      reason: result.reason,
    });
    return result.status;
  }

  /** One event per URL: hash + hostname only (never the URL or message text). Returns inserted ids. */
  private recordEvents(
    group: GroupRow | undefined,
    senderId: string,
    verdicts: readonly UrlVerdict[],
    decision: PolicyDecision,
    status: DeletionStatus,
  ): number[] {
    if (!group) return [];
    const ids: number[] = [];
    for (const v of verdicts) {
      try {
        ids.push(
          this.o.events.insert({
            groupId: group.id,
            senderId,
            urlHash: v.urlHash ?? "unavailable",
            normalizedDomain: v.hostname ?? "",
            threatLevel: v.level satisfies ThreatLevel,
            threatCategory: v.category,
            moderationAction: decision.action,
            deletionStatus: status,
          }),
        );
      } catch (err) {
        this.o.logger?.error("security event could not be recorded", { error: err });
      }
    }
    return ids;
  }

  private updateEvents(ids: readonly number[], status: DeletionStatus): void {
    for (const id of ids) {
      try {
        this.o.events.updateDeletionStatus(id, status);
      } catch (err) {
        this.o.logger?.error("security event status update failed", { error: err });
      }
    }
  }

  private auditNotificationProblems(
    group: NotifyStatus | "not_required",
    admins: AdminNotifyResult | "not_required",
  ): void {
    const problems: string[] = [];
    if (group === "failed") problems.push("group_notification_failed");
    if (admins !== "not_required") {
      if (admins.listFailed) problems.push("admin_list_unavailable");
      else if (admins.total === 0) problems.push("no_admins_to_notify");
      else if (admins.failed > 0) problems.push(`admin_notification_failed:${admins.failed}/${admins.total}`);
    }
    for (const p of problems) {
      this.o.logger?.error("notification problem", { problem: p });
      try {
        this.o.audit?.record("notification_problem", p, "system");
      } catch (err) {
        this.o.logger?.error("audit write failed", { error: err });
      }
    }
  }
}
