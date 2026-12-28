// Provider-independent threat analysis contract (see ARCHITECTURE.md).
import { THREAT_LEVELS, type ThreatLevel } from "../config/security-policy.js";

export const THREAT_CATEGORIES = [
  "none",
  "phishing",
  "malware",
  "social_engineering",
  "unwanted_software",
  "blocklisted",
  "known_threat",
  "suspicious_structure",
  "provider_disagreement",
  "provider_unavailable",
  "no_evidence",
  "malformed",
  "other",
] as const;
export type ThreatCategory = (typeof THREAT_CATEGORIES)[number];

export const CONFIDENCE_LEVELS = ["low", "medium", "high"] as const;
export type Confidence = (typeof CONFIDENCE_LEVELS)[number];

export const PROVIDER_ERROR_CODES = ["timeout", "unavailable", "rate_limited", "invalid_response", "unknown"] as const;
export type ProviderErrorCode = (typeof PROVIDER_ERROR_CODES)[number];

export interface ProviderError {
  code: ProviderErrorCode;
  /** Short diagnostic text. Must not contain the checked URL. */
  message: string;
}

export interface SecurityResult {
  provider: string;
  classification: ThreatLevel;
  category: ThreatCategory;
  confidence: Confidence;
  timestamp: Date;
  /** Present when the provider could not produce a verdict. An errored result is never evidence of safety. */
  error?: ProviderError;
}

export interface SecurityProvider {
  readonly name: string;
  /** When false, the engine does not store this provider's results in provider_cache. Default: true. */
  readonly cacheable?: boolean;
  /** True when checking never sends the URL off this machine. Only such providers see internal addresses. */
  readonly local?: boolean;
  /** `url` is the normalized URL (see url-normalizer). Must not throw; report failures through `error`. */
  checkUrl(url: string): Promise<SecurityResult>;
}

export function errorResult(
  provider: string,
  code: ProviderErrorCode,
  message: string,
  timestamp: Date = new Date(),
): SecurityResult {
  return {
    provider,
    classification: "unknown",
    category: "provider_unavailable",
    confidence: "low",
    timestamp,
    error: { code, message },
  };
}

/** Structural check for results coming from provider code (a buggy provider must not crash the engine). */
export function isValidSecurityResult(value: unknown): value is SecurityResult {
  if (typeof value !== "object" || value === null) return false;
  const r = value as Partial<SecurityResult>;
  return (
    typeof r.provider === "string" &&
    (THREAT_LEVELS as readonly string[]).includes(r.classification as string) &&
    (THREAT_CATEGORIES as readonly string[]).includes(r.category as string) &&
    (CONFIDENCE_LEVELS as readonly string[]).includes(r.confidence as string) &&
    r.timestamp instanceof Date &&
    !Number.isNaN(r.timestamp.getTime())
  );
}
