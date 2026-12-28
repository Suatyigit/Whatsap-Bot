// Threat classifier (see SECURITY_POLICY.md). Pure function: no I/O, no clock access.
//
// Rules (strict):
//  - One non-low-confidence "malicious" provider result is sufficient for MALICIOUS. No majority vote.
//  - A "safe" result never overrides a malicious/suspicious result from another source.
//  - SAFE requires at least one fresh, non-low-confidence "safe" result, NO provider error/timeout,
//    and no risky structural flags. Missing evidence is UNKNOWN, never SAFE.
//  - A trusted domain is NOT a safe URL: it only waives "soft" structural heuristics, and only
//    when a provider has positively reported the URL as safe.
import type { ThreatLevel } from "../config/security-policy.js";
import type {
  Confidence,
  SecurityResult,
  ThreatCategory,
} from "../providers/security-provider.interface.js";
import type { RedirectSummary } from "./redirect-analyzer.js";
import type { AnyUrlFlag, NormalizeResult } from "./url-normalizer.js";

/** Structural signals that make a URL SUSPICIOUS by themselves; a trusted domain does not waive them. */
export const HARD_FLAGS: ReadonlySet<AnyUrlFlag> = new Set<AnyUrlFlag>([
  "private_ip",
  "internal_hostname",
  "invalid_punycode",
  "homograph_confusable",
  "mixed_script",
  "has_userinfo",
  "percent_encoded_host",
  "encoded_control_char",
  "double_encoded",
  "embedded_url_in_query",
  "ip_address",
  "url_shortener",
  "misleading_subdomain",
  "unusual_port",
  "invalid_length",
]);

/** Heuristic signals: SUSPICIOUS unless the domain is administrator-trusted (and a provider says safe). */
export const SOFT_FLAGS: ReadonlySet<AnyUrlFlag> = new Set<AnyUrlFlag>(["suspicious_tld", "many_subdomains"]);
// All other flags (no_scheme, idn, punycode, very_long_url, trailing_dot_host) are informational only.

/** Safe results older than this are ignored as positive evidence (evidence freshness). */
export const DEFAULT_MAX_EVIDENCE_AGE_MS = 24 * 60 * 60 * 1000;

export interface ClassifierInput {
  url: NormalizeResult;
  results: readonly SecurityResult[];
  /** Hostname (or a parent up to its registrable domain) is on the administrator trusted list. */
  trustedDomain: boolean;
  now: Date;
  maxEvidenceAgeMs?: number;
}

export interface ProviderSummary {
  provider: string;
  classification: ThreatLevel;
  confidence: Confidence;
  errorCode?: string;
}

export interface UrlVerdict {
  level: ThreatLevel;
  category: ThreatCategory;
  confidence: Confidence;
  /** Machine-readable reason codes (no URLs). */
  reasons: string[];
  providers: ProviderSummary[];
  trustedDomain: boolean;
  /** Only the hash and ASCII hostname are carried; never the full URL. */
  urlHash: string | null;
  hostname: string | null;
  /** Set by the security engine when the redirect chain was analyzed (hashes/hostnames only). */
  redirect?: RedirectSummary;
}

const CONF_RANK: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };
const maxConfidence = (a: Confidence, b: Confidence): Confidence => (CONF_RANK[a] >= CONF_RANK[b] ? a : b);

export function classifyThreat(input: ClassifierInput): UrlVerdict {
  const { url, results, trustedDomain, now } = input;
  const maxAge = input.maxEvidenceAgeMs ?? DEFAULT_MAX_EVIDENCE_AGE_MS;

  const providers: ProviderSummary[] = results.map((r) => ({
    provider: r.provider,
    classification: r.classification,
    confidence: r.confidence,
    ...(r.error ? { errorCode: r.error.code } : {}),
  }));

  if (!url.ok) {
    return {
      level: "unknown",
      category: "malformed",
      confidence: "high",
      reasons: [`malformed:${url.reason}`],
      providers,
      trustedDomain: false,
      urlHash: null,
      hostname: null,
    };
  }

  const base = { providers, trustedDomain, urlHash: url.urlHash, hostname: url.hostname };

  const answered = results.filter((r) => r.error === undefined);
  const errored = results.filter((r) => r.error !== undefined);

  // 1. Confirmed malicious: a single result is enough.
  const strongMalicious = answered.filter((r) => r.classification === "malicious" && r.confidence !== "low");
  if (strongMalicious.length > 0) {
    const first = strongMalicious[0]!;
    return {
      ...base,
      level: "malicious",
      category: first.category,
      confidence: strongMalicious.reduce<Confidence>((acc, r) => maxConfidence(acc, r.confidence), "low"),
      reasons: strongMalicious.map((r) => `provider_malicious:${r.provider}`),
    };
  }

  const reasons: string[] = [];

  // 2. Suspicious signals.
  const suspiciousResults = answered.filter(
    (r) => r.classification === "suspicious" || (r.classification === "malicious" && r.confidence === "low"),
  );
  for (const r of suspiciousResults) reasons.push(`provider_suspicious:${r.provider}`);

  const flags = url.flags;
  const hardFlags = flags.filter((f) => HARD_FLAGS.has(f));
  const softFlags = flags.filter((f) => SOFT_FLAGS.has(f));

  const freshSafe = answered.filter(
    (r) =>
      r.classification === "safe" &&
      r.confidence !== "low" &&
      now.getTime() - r.timestamp.getTime() <= maxAge,
  );
  const trustedWaivesSoft = trustedDomain && freshSafe.length > 0;

  for (const f of hardFlags) reasons.push(`flag:${f}`);
  if (!trustedWaivesSoft) for (const f of softFlags) reasons.push(`flag:${f}`);

  if (reasons.length > 0) {
    const hasProviderSignal = suspiciousResults.length > 0;
    const disagreement = hasProviderSignal && freshSafe.length > 0;
    if (disagreement) reasons.push("provider_disagreement");
    let category: ThreatCategory = "suspicious_structure";
    if (hasProviderSignal) category = disagreement ? "provider_disagreement" : suspiciousResults[0]!.category;
    return {
      ...base,
      level: "suspicious",
      category,
      confidence: hasProviderSignal ? "medium" : "low",
      reasons,
    };
  }

  // 3. Missing provider responses: never assume safe.
  if (errored.length > 0) {
    return {
      ...base,
      level: "unknown",
      category: "provider_unavailable",
      confidence: "low",
      reasons: errored.map((r) => `provider_error:${r.provider}:${r.error!.code}`),
    };
  }

  // 4. Positive evidence required for SAFE.
  if (freshSafe.length > 0) {
    if (trustedDomain) reasons.push("trusted_domain");
    for (const r of freshSafe) reasons.push(`provider_safe:${r.provider}`);
    return {
      ...base,
      level: "safe",
      category: "none",
      confidence: freshSafe.reduce<Confidence>((acc, r) => maxConfidence(acc, r.confidence), "low"),
      reasons,
    };
  }

  const staleSafe = answered.some((r) => r.classification === "safe");
  return {
    ...base,
    level: "unknown",
    category: "no_evidence",
    confidence: "low",
    reasons: [results.length === 0 ? "no_providers" : staleSafe ? "evidence_stale_or_weak" : "no_positive_evidence"],
  };
}
