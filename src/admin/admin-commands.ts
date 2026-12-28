// Admin command handler (see SECURITY_POLICY.md).
//
// Rules (fail closed):
//  - The sender is verified with adapter.isSenderAdmin. A verification ERROR or a non-admin => the command
//    is NOT executed, nothing changes, an `unauthorized_command` audit record is written.
//  - Replies are sent as a direct message to the sender, never to the group (no group noise, no leakage).
//  - Output never contains full URLs; domains are shown defanged ("example[.]edu") so nothing is clickable.
//  - Provider API keys are never printed; only "configured / not configured".
//  - Trusted domains are per-domain trust, never a "safe URL" verdict, and never override MALICIOUS.
import { z } from "zod";
import type { SecurityMode } from "../config/security-policy.js";
import type {
  AuditLogRepository,
  GroupRow,
  GroupsRepository,
  MemberAllowedDomainsRepository,
  SecurityEventRow,
  SecurityEventsRepository,
  TrustedDomainsRepository,
} from "../database/repositories/index.js";
import type { Logger } from "../utils/logger.js";
import type { WhatsAppAdapter } from "../whatsapp/whatsapp-adapter.interface.js";
import { parseAdminCommand, USAGE, COMMAND_NAMES, type AdminCommand, type CommandName } from "./command-parser.js";

export interface ProviderStatus {
  googleSafeBrowsing: boolean;
  virusTotal: boolean;
}

/** Derives provider status from config WITHOUT exposing any key. */
export function providerStatusFromConfig(config: {
  GOOGLE_SAFE_BROWSING_API_KEY?: string | undefined;
  VIRUSTOTAL_ENABLED: boolean;
  VIRUSTOTAL_API_KEY?: string | undefined;
}): ProviderStatus {
  return {
    googleSafeBrowsing: config.GOOGLE_SAFE_BROWSING_API_KEY !== undefined,
    virusTotal: config.VIRUSTOTAL_ENABLED && config.VIRUSTOTAL_API_KEY !== undefined,
  };
}

export interface AdminCommandOptions {
  adapter: Pick<WhatsAppAdapter, "isSenderAdmin" | "listGroupAdmins" | "sendDirectMessage">;
  groups: Pick<GroupsRepository, "getByWhatsappId" | "upsert" | "setSecurityMode">;
  trustedDomains: Pick<TrustedDomainsRepository, "add" | "remove" | "list">;
  /** Optional so existing wiring keeps working; without it the member-domain commands say they are unavailable. */
  memberAllowedDomains?: Pick<MemberAllowedDomainsRepository, "add" | "remove" | "list">;
  events: Pick<SecurityEventsRepository, "listRecent" | "countByLevel" | "deleteByGroup">;
  audit: Pick<AuditLogRepository, "record">;
  providers: ProviderStatus;
  /**
   * Reloads the local malicious-domain blocklist and returns the number of entries now loaded.
   * Omit when no reloadable blocklist source is configured; /reload then says so honestly.
   */
  reloadBlocklist?: () => number | Promise<number>;
  retentionDays?: number;
  startedAt?: Date;
  now?: () => Date;
  logger?: Logger;
}

export interface AdminCommandInput {
  groupId: string;
  groupName?: string;
  senderId: string;
  text: string;
}

export type AdminCommandResult =
  | { status: "ignored" }
  | {
      status: "unauthorized";
      command: CommandName;
      reason: "not_admin" | "verification_failed";
      reply: string;
      /** Whether the DM reply could be delivered. */
      delivered: boolean;
    }
  | {
      status: "executed" | "invalid" | "help" | "failed";
      command?: CommandName;
      reply: string;
      delivered: boolean;
    };

const InputSchema = z.object({
  groupId: z.string().min(1).max(200),
  senderId: z.string().min(1).max(200),
  text: z.string(),
});

export const defangDomain = (d: string): string => d.replace(/\./g, "[.]");

const MODE_WARNING_OFF =
  "WARNING: security mode is now OFF. Only confirmed MALICIOUS links are blocked; members and administrators may share other links. Use /security strict to restore protection.";

const TRUST_REMINDER =
  "Trust is per domain only: it does not make any URL safe, never overrides a MALICIOUS verdict, applies to every group served by this bot, and member links are still blocked.";

const MEMBER_DOMAIN_REMINDER =
  "Members can share it only while the link is verified SAFE (and any redirect stays on listed domains); unknown, suspicious or malicious links are still removed. It applies to every group served by this bot. Add the domain's other names too (e.g. youtu.be for YouTube). Subdomains are included, so do not list a site where strangers can create their own subdomains.";

function formatUptime(ms: number): string {
  const totalMinutes = Math.max(0, Math.floor(ms / 60_000));
  const days = Math.floor(totalMinutes / 1440);
  const hours = Math.floor((totalMinutes % 1440) / 60);
  const minutes = totalMinutes % 60;
  return days > 0 ? `${days}d ${hours}h ${minutes}m` : `${hours}h ${minutes}m`;
}

function formatEvent(e: SecurityEventRow): string {
  // Hash prefix + defanged hostname only. No sender id, no URL, no message text.
  const when = e.created_at.slice(0, 16).replace("T", " ") + "Z";
  const category = e.threat_category && e.threat_category !== "none" ? `/${e.threat_category}` : "";
  const domain = e.normalized_domain === "" ? "(none)" : defangDomain(e.normalized_domain);
  return `#${e.id} ${when} ${e.threat_level.toUpperCase()}${category} action=${e.moderation_action} deletion=${e.deletion_status} domain=${domain} hash=${e.url_hash.slice(0, 8)}`;
}

export class AdminCommandHandler {
  private readonly now: () => Date;
  private readonly startedAt: Date;

  constructor(private readonly o: AdminCommandOptions) {
    this.now = o.now ?? (() => new Date());
    this.startedAt = o.startedAt ?? this.now();
  }

  async handle(rawInput: AdminCommandInput): Promise<AdminCommandResult> {
    const inputCheck = InputSchema.safeParse(rawInput);
    if (!inputCheck.success) return { status: "ignored" };
    const input = inputCheck.data;
    const log = this.o.logger;

    const parsed = parseAdminCommand(input.text);
    if (parsed.kind === "not_command") return { status: "ignored" };

    // ---- authorization (fail closed) ----
    let isAdmin = false;
    let verificationFailed = false;
    try {
      isAdmin = (await this.o.adapter.isSenderAdmin(input.groupId, input.senderId)) === true;
    } catch (err) {
      verificationFailed = true;
      log?.warn("admin verification failed for command; not executing", { error: err });
    }

    if (!isAdmin) {
      // Chat that merely starts with "/" (not one of our commands) is not our business: stay silent.
      if (parsed.kind === "unknown") return { status: "ignored" };
      const command = parsed.name;
      const reason = verificationFailed ? "verification_failed" : "not_admin";
      this.audit("unauthorized_command", verificationFailed ? `${command}:admin_check_failed` : command, input.senderId);
      log?.warn("unauthorized admin command", { command, reason });
      const reply = verificationFailed
        ? "Your administrator status could not be verified, so the command was not executed."
        : "You are not authorized to use this command.";
      const delivered = await this.dm(input.senderId, reply);
      return { status: "unauthorized", command, reason, reply, delivered };
    }

    // ---- authorized ----
    if (parsed.kind === "unknown") {
      const reply = this.helpText(`Unknown command /${parsed.name.slice(0, 30)}.`);
      return { status: "help", reply, delivered: await this.dm(input.senderId, reply) };
    }
    if (parsed.kind === "invalid") {
      const reply = `Invalid argument: ${parsed.reason}.\nUsage: ${parsed.usage}`;
      return { status: "invalid", command: parsed.name, reply, delivered: await this.dm(input.senderId, reply) };
    }

    let reply: string;
    let status: "executed" | "failed" = "executed";
    try {
      reply = await this.execute(parsed.command, input);
    } catch (err) {
      log?.error("admin command failed", { command: parsed.name, error: err });
      reply = "The command failed and no change is confirmed. Check the bot logs.";
      status = "failed";
    }
    return { status, command: parsed.name, reply, delivered: await this.dm(input.senderId, reply) };
  }

  // ---------------------------------------------------------------- commands

  private async execute(cmd: AdminCommand, input: AdminCommandInput): Promise<string> {
    const group = this.group(input);
    switch (cmd.name) {
      case "status":
        return this.status(group);
      case "security":
        return this.setMode(group, cmd.mode, input.senderId);
      case "allow-domain":
        return this.allowDomain(cmd.domain, cmd.warnings, input.senderId);
      case "remove-domain":
        return this.removeDomain(cmd.domain, input.senderId);
      case "allow-member-domain":
        return this.allowMemberDomain(cmd.domain, cmd.warnings, input.senderId);
      case "remove-member-domain":
        return this.removeMemberDomain(cmd.domain, input.senderId);
      case "member-domains":
        return this.listMemberDomains();
      case "events":
        return this.listEvents(group, cmd.limit);
      case "events-clear":
        return this.clearEvents(group, cmd.confirmed, input.senderId);
      case "group-info":
        return this.groupInfo(group, input.groupId);
      case "reload":
        return this.reload(input.senderId);
    }
  }

  private group(input: AdminCommandInput): GroupRow {
    return this.o.groups.getByWhatsappId(input.groupId) ?? this.o.groups.upsert(input.groupId, input.groupName ?? "");
  }

  private status(group: GroupRow): string {
    const counts = this.o.events.countByLevel(group.id);
    const { googleSafeBrowsing, virusTotal } = this.o.providers;
    const lines = [
      "STATUS",
      "Bot: running",
      `Uptime: ${formatUptime(this.now().getTime() - this.startedAt.getTime())}`,
      `Security mode: ${group.security_mode}`,
      `Recorded events: malicious ${counts.malicious}, suspicious ${counts.suspicious}, unknown ${counts.unknown}, safe ${counts.safe}`,
      `Providers: Google Safe Browsing ${googleSafeBrowsing ? "configured" : "NOT configured"}; VirusTotal ${virusTotal ? "enabled" : "disabled"}; local intelligence active`,
    ];
    if (!googleSafeBrowsing && !virusTotal) {
      lines.push("Note: no external reputation provider is configured, so administrator links cannot be verified as safe and are blocked as UNKNOWN.");
    }
    if (group.security_mode === "off") lines.push("Note: mode is OFF; only confirmed MALICIOUS links are blocked.");
    return lines.join("\n");
  }

  private setMode(group: GroupRow, mode: SecurityMode, actor: string): string {
    this.o.groups.setSecurityMode(group.id, mode);
    let auditNote = "";
    try {
      this.o.audit.record("security_mode_changed", `group:${group.id}:${mode}`, actor);
    } catch (err) {
      this.o.logger?.error("audit write failed", { error: err });
      auditNote = "\nNote: the change was applied but the audit record could not be written.";
    }
    return (mode === "off" ? MODE_WARNING_OFF : "Security mode set to STRICT (members cannot share links; administrator links are allowed only if verified SAFE).") + auditNote;
  }

  private allowDomain(domain: string, warnings: readonly string[], actor: string): string {
    this.o.trustedDomains.add(domain, actor); // repository writes the audit_log record
    const lines = [`Trusted domain added: ${defangDomain(domain)}`, ...warnings.map((w) => `Warning: ${w}.`), TRUST_REMINDER];
    return lines.join("\n");
  }

  private removeDomain(domain: string, actor: string): string {
    const removed = this.o.trustedDomains.remove(domain, actor);
    return removed
      ? `Trusted domain removed: ${defangDomain(domain)}`
      : `${defangDomain(domain)} is not in the trusted domain list; nothing changed.`;
  }

  private allowMemberDomain(domain: string, warnings: readonly string[], actor: string): string {
    const repo = this.o.memberAllowedDomains;
    if (!repo) return "Member link domains are not available in this bot configuration; nothing changed.";
    repo.add(domain, actor); // repository writes the audit_log record
    return [
      `Members may now share links to: ${defangDomain(domain)} (and its subdomains)`,
      ...warnings.map((w) => `Warning: ${w}.`),
      MEMBER_DOMAIN_REMINDER,
    ].join("\n");
  }

  private removeMemberDomain(domain: string, actor: string): string {
    const repo = this.o.memberAllowedDomains;
    if (!repo) return "Member link domains are not available in this bot configuration; nothing changed.";
    return repo.remove(domain, actor)
      ? `Removed: members can no longer share links to ${defangDomain(domain)}.`
      : `${defangDomain(domain)} is not in the member-allowed list; nothing changed.`;
  }

  private listMemberDomains(): string {
    const repo = this.o.memberAllowedDomains;
    if (!repo) return "Member link domains are not available in this bot configuration.";
    const rows = repo.list();
    if (rows.length === 0) return "No domains are allowed for members: every member link is removed (strict).";
    return [
      `MEMBER-ALLOWED DOMAINS (${rows.length}; all groups)`,
      ...rows.map((r) => `  ${defangDomain(r.domain)}   (added ${r.created_at.slice(0, 10)})`),
      "Remove one with /remove-member-domain <domain>.",
    ].join("\n");
  }

  private listEvents(group: GroupRow, limit: number): string {
    const rows = this.o.events.listRecent(group.id, limit);
    if (rows.length === 0) return "No security events recorded for this group.";
    return [`EVENTS (latest ${rows.length}; hash prefixes and defanged domains only)`, ...rows.map(formatEvent)].join("\n");
  }

  private clearEvents(group: GroupRow, confirmed: boolean, actor: string): string {
    if (!confirmed) {
      return "This permanently deletes ALL stored security events of this group. Repeat as: /events clear confirm";
    }
    const removed = this.o.events.deleteByGroup(group.id);
    let auditNote = "";
    try {
      this.o.audit.record("security_events_cleared", `group:${group.id}:${removed}`, actor);
    } catch (err) {
      this.o.logger?.error("audit write failed", { error: err });
      auditNote = "\nNote: the audit record could not be written.";
    }
    return `Deleted ${removed} security event(s) of this group.${auditNote}`;
  }

  private async groupInfo(group: GroupRow, groupId: string): Promise<string> {
    let admins: string;
    try {
      admins = String((await this.o.adapter.listGroupAdmins(groupId)).length);
    } catch (err) {
      this.o.logger?.warn("group admin list unavailable", { error: err });
      admins = "unavailable";
    }
    const total = Object.values(this.o.events.countByLevel(group.id)).reduce((a, b) => a + b, 0);
    const trusted = this.o.trustedDomains.list().map((t) => defangDomain(t.domain));
    const shown = trusted.slice(0, 20).join(", ") + (trusted.length > 20 ? `, +${trusted.length - 20} more` : "");
    const memberAllowed = (this.o.memberAllowedDomains?.list() ?? []).map((m) => defangDomain(m.domain));
    return [
      "GROUP INFO",
      `Name: ${group.group_name === "" ? "(unknown)" : group.group_name}`,
      `Monitoring: ${group.enabled === 1 ? "enabled" : "disabled"}`,
      `Security mode: ${group.security_mode}`,
      `First seen: ${group.created_at.slice(0, 10)}`,
      `Administrators (live from WhatsApp): ${admins}`,
      `Stored security events: ${total}${this.o.retentionDays ? ` (retention ${this.o.retentionDays} days)` : ""}`,
      `Trusted domains (all groups): ${trusted.length === 0 ? "none" : shown}`,
      `Member-allowed domains (all groups): ${memberAllowed.length === 0 ? "none" : memberAllowed.slice(0, 20).join(", ")}`,
    ].join("\n");
  }

  private async reload(actor: string): Promise<string> {
    const lines = ["RELOAD", "Trusted domains: read live from the database on every check, nothing is cached, so there was nothing to reload."];
    if (this.o.reloadBlocklist) {
      const entries = await this.o.reloadBlocklist();
      lines.push(`Local blocklist: reloaded, ${entries} entr${entries === 1 ? "y" : "ies"} now active.`);
    } else {
      lines.push("Local blocklist: no reloadable source is configured; nothing was reloaded.");
    }
    lines.push("Provider API keys and other configuration are NOT reloaded; restart the bot to apply them.");
    this.audit("reload", "manual", actor);
    return lines.join("\n");
  }

  // ---------------------------------------------------------------- helpers

  private helpText(prefix: string): string {
    return [prefix, "Available commands:", ...COMMAND_NAMES.map((n) => `  ${USAGE[n]}`)].join("\n");
  }

  private audit(action: string, target: string, actor: string): void {
    try {
      this.o.audit.record(action, target, actor);
    } catch (err) {
      this.o.logger?.error("audit write failed", { action, error: err });
    }
  }

  private async dm(userId: string, text: string): Promise<boolean> {
    try {
      await this.o.adapter.sendDirectMessage(userId, text);
      return true;
    } catch (err) {
      this.o.logger?.warn("command reply DM failed", { error: err });
      return false;
    }
  }
}
