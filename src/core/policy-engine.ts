// Strict moderation policy (see SECURITY_POLICY.md). Pure function over already-computed verdicts.
//
// strict:
//  - member sends any URL                -> block (regardless of reputation), EXCEPT the optional
//                                           administrator-managed member-allowed list (all URLs on it AND SAFE)
//  - admin: every URL SAFE               -> allow
//  - admin: any suspicious/malicious     -> block + notify
//  - admin: any unknown (incl. provider unavailable, malformed) -> block
//  - the message is judged by its WORST URL; one bad URL blocks the whole message
// off:
//  - nothing is restricted EXCEPT confirmed malicious URLs, which are still blocked + notified.
// Trusted domains are already folded into the verdicts by the classifier and cannot change
// a malicious verdict here; admin status never makes a URL safe.
import {
  STRICT_POLICY,
  type ModerationAction,
  type SecurityMode,
  type ThreatLevel,
} from "../config/security-policy.js";
import type { UrlVerdict } from "../security/threat-classifier.js";

export type SenderRole = "admin" | "member";

export const POLICY_REASONS = [
  "no_urls",
  "member_url_not_allowed",
  "member_url_allowed_domain",
  "admin_url_safe",
  "admin_url_malicious",
  "admin_url_suspicious",
  "admin_url_unknown",
  "security_off",
  "security_off_malicious",
] as const;
export type PolicyReason = (typeof POLICY_REASONS)[number];

export interface PolicyInput {
  mode: SecurityMode;
  senderRole: SenderRole;
  verdicts: readonly UrlVerdict[];
  /**
   * Optional exception: true when a verdict's host (and every redirect hop) is on the administrator-managed
   * member-allowed list. Only consulted for members in strict mode, and ONLY together with a SAFE verdict.
   */
  memberAllowed?: (verdict: UrlVerdict) => boolean;
}

export interface PolicyDecision {
  action: ModerationAction;
  /** Worst level among the message's URLs ("safe" when there are none). Kept distinct per level. */
  messageLevel: ThreatLevel;
  reason: PolicyReason;
  /** True when the group and administrators must be notified. */
  notify: boolean;
}

const SEVERITY: Record<ThreatLevel, number> = { safe: 0, unknown: 1, suspicious: 2, malicious: 3 };

export function worstLevel(verdicts: readonly UrlVerdict[]): ThreatLevel {
  let worst: ThreatLevel = "safe";
  for (const v of verdicts) if (SEVERITY[v.level] > SEVERITY[worst]) worst = v.level;
  return worst;
}

const decision = (action: ModerationAction, messageLevel: ThreatLevel, reason: PolicyReason): PolicyDecision => ({
  action,
  messageLevel,
  reason,
  notify: action === "block_and_notify",
});

/**
 * True when a message is blocked whatever the analysis says: strict mode, member sender, and at least one URL
 * that cannot be excused by the member-allowed list. Must stay in step with the member branch below.
 */
export function isBlockCertain(mode: SecurityMode, senderRole: SenderRole, everyUrlMayBeAllowed: boolean): boolean {
  return mode !== "off" && STRICT_POLICY.memberUrlAlwaysBlocked && senderRole !== "admin" && !everyUrlMayBeAllowed;
}

export function decideModeration(input: PolicyInput): PolicyDecision {
  const { mode, senderRole, verdicts } = input;
  if (verdicts.length === 0) return decision("allow", "safe", "no_urls");

  const level = worstLevel(verdicts);

  // Any value other than an explicit "off" is treated as strict (fail closed).
  if (mode === "off") {
    return level === "malicious"
      ? decision("block_and_notify", level, "security_off_malicious")
      : decision("allow", level, "security_off");
  }

  if (STRICT_POLICY.memberUrlAlwaysBlocked && senderRole !== "admin") {
    // Optional exception (administrator-managed list, empty by default): EVERY URL of the message must be
    // on the list AND have a SAFE verdict. Unknown/suspicious/malicious are never excused by the list.
    const allowed = input.memberAllowed;
    if (allowed && verdicts.every((v) => v.level === "safe" && allowed(v))) {
      return decision("allow", level, "member_url_allowed_domain");
    }
    // Members cannot share URLs at all; alert only when the URL itself is dangerous.
    return decision(level === "suspicious" || level === "malicious" ? "block_and_notify" : "block", level, "member_url_not_allowed");
  }

  switch (level) {
    case "safe":
      return decision("allow", level, "admin_url_safe");
    case "malicious":
      return decision("block_and_notify", level, "admin_url_malicious");
    case "suspicious":
      return decision("block_and_notify", level, "admin_url_suspicious");
    default:
      return decision("block", level, "admin_url_unknown");
  }
}
