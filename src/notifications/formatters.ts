// Notification texts (see SECURITY_POLICY.md). They NEVER contain a URL or domain: only labels and reason text.
// Risk levels stay distinct (UNKNOWN / SUSPICIOUS / MALICIOUS). "blocked" is only ever written when
// deletion was CONFIRMED; otherwise the text says the message was NOT removed.
import type { ThreatLevel } from "../config/security-policy.js";
import type { PolicyReason, SenderRole } from "../core/policy-engine.js";
import { extractUrls } from "../security/url-extractor.js";

export type DeletionOutcome = "confirmed" | "failed" | "unsupported";

export interface AlertInfo {
  senderRole: SenderRole;
  level: ThreatLevel;
  reason: PolicyReason;
  deletion: DeletionOutcome;
  /** Sender's display name / phone digits, resolved before deletion. Shown to ADMINISTRATORS only. */
  senderName?: string;
  senderPhone?: string;
}

/**
 * Display names are user-controlled text: strip control/zero-width characters, cap the length, and hide the
 * whole name if it contains anything link-like (notifications must never carry a URL or domain).
 */
export function safeDisplayName(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f​-‏‪-‮⁠﻿]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (cleaned.length === 0) return undefined;
  if (/https?:|www\.|[a-z0-9-]\.[a-z]{2,}/i.test(cleaned) || extractUrls(cleaned).length > 0) return "(hidden: contains a link)";
  return cleaned.length > 40 ? `${cleaned.slice(0, 40)}...` : cleaned;
}

/** Sender identity lines for administrator messages (empty when nothing was resolved). */
function senderIdentityLines(info: AlertInfo): string[] {
  const lines: string[] = [];
  const name = safeDisplayName(info.senderName);
  if (name) lines.push(`Sender name: ${name}`);
  if (info.senderPhone && /^\d{7,15}$/.test(info.senderPhone)) lines.push(`Sender number: +${info.senderPhone}`);
  return lines;
}

const LEVEL_LABEL: Record<ThreatLevel, string> = {
  safe: "SAFE",
  unknown: "UNKNOWN",
  suspicious: "SUSPICIOUS",
  malicious: "MALICIOUS",
};

const REASON_TEXT: Record<PolicyReason, string> = {
  no_urls: "No link present",
  member_url_not_allowed: "Members may not share links",
  member_url_allowed_domain: "Link is on the approved list for members and passed security checks",
  admin_url_safe: "Link passed security checks",
  admin_url_malicious: "Link matches a known threat",
  admin_url_suspicious: "Suspicious link characteristics or reputation",
  admin_url_unknown: "Link could not be verified",
  security_off: "Security mode is off",
  security_off_malicious: "Link matches a known threat",
};

const senderLabel = (role: SenderRole): string => (role === "admin" ? "Administrator" : "Group member");

function actionText(deletion: DeletionOutcome): string {
  switch (deletion) {
    case "confirmed":
      return "Message blocked (removal confirmed)";
    case "unsupported":
      return "Message NOT removed (removal not supported); administrators must act";
    default:
      return "Message NOT removed (removal failed); administrators must act";
  }
}

/** Group-facing alert. */
export function formatGroupAlert(info: AlertInfo): string {
  return [
    "[SECURITY ALERT]",
    "",
    "A potentially dangerous link was detected.",
    "",
    `Sender: ${senderLabel(info.senderRole)}`,
    `Risk level: ${LEVEL_LABEL[info.level]}`,
    `Action: ${actionText(info.deletion)}`,
    `Reason: ${REASON_TEXT[info.reason]}`,
    "",
    "Do not open links from this message.",
  ].join("\n");
}

/** Administrator alert (direct message). Same content plus an operator hint; still no URL. */
export function formatAdminAlert(info: AlertInfo): string {
  return [
    "[SECURITY ALERT - ADMIN]",
    "",
    `Sender: ${senderLabel(info.senderRole)}`,
    ...senderIdentityLines(info),
    `Risk level: ${LEVEL_LABEL[info.level]}`,
    `Action: ${actionText(info.deletion)}`,
    `Reason: ${REASON_TEXT[info.reason]}`,
    "",
    "Details are in the security event log (hash and domain only).",
  ].join("\n");
}

/** Separate, urgent administrator template when removal did not succeed. */
export function formatAdminDeletionFailure(info: AlertInfo): string {
  return [
    "[SECURITY ALERT - ACTION REQUIRED]",
    "",
    "A message with a link could NOT be removed. It may still be visible in the group.",
    "",
    `Sender: ${senderLabel(info.senderRole)}`,
    ...senderIdentityLines(info),
    `Risk level: ${LEVEL_LABEL[info.level]}`,
    `Removal: ${info.deletion === "unsupported" ? "not supported" : "failed"}`,
    `Reason: ${REASON_TEXT[info.reason]}`,
    "",
    "Please remove the message manually. Check that the bot is a group administrator.",
  ].join("\n");
}
