// Fixed strict security policy constants (see SECURITY_POLICY.md). Decision logic lives in src/core/policy-engine.ts.

export const THREAT_LEVELS = ["safe", "suspicious", "malicious", "unknown"] as const;
export type ThreatLevel = (typeof THREAT_LEVELS)[number];

export const MODERATION_ACTIONS = ["allow", "block", "block_and_notify"] as const;
export type ModerationAction = (typeof MODERATION_ACTIONS)[number];

export const DELETION_STATUSES = [
  "received",
  "classified",
  "deletion_requested",
  "deletion_confirmed",
  "deletion_failed",
] as const;
export type DeletionStatus = (typeof DELETION_STATUSES)[number];

export const SECURITY_MODES = ["strict", "off"] as const;
export type SecurityMode = (typeof SECURITY_MODES)[number];

export const STRICT_POLICY = Object.freeze({
  memberUrlAlwaysBlocked: true,
  adminUrlAutoSafe: false,
  assumeSafeWhenProviderUnavailable: false,
  unknownIsBlocked: true,
  whitelistOverridesMalicious: false,
} as const);

/** Tiny helper to render a SQL CHECK list from an enum tuple. */
export function sqlEnumList(values: readonly string[]): string {
  return values.map((v) => `'${v}'`).join(", ");
}
