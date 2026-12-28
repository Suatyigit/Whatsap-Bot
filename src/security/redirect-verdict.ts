// Combines the verdict of the submitted URL with the verdicts of every redirect hop and the outcome
// of the redirect analysis itself. Pure function. The merged level is the WORST of all inputs:
// a safe landing page never rescues a bad intermediate hop, and a safe original URL never rescues
// a bad destination (no majority vote, same principle as the classifier).
import type { ThreatLevel } from "../config/security-policy.js";
import type { RedirectAnalysis, RedirectStatus } from "./redirect-analyzer.js";
import { summarizeRedirect } from "./redirect-analyzer.js";
import type { UrlVerdict } from "./threat-classifier.js";

export const LEVEL_SEVERITY: Record<ThreatLevel, number> = { safe: 0, unknown: 1, suspicious: 2, malicious: 3 };

/**
 * Level implied by an unfinished redirect analysis alone.
 *  - Behavior that is itself risky (private targets, protocol downgrade tricks, loops, chains that are
 *    too long, broken redirects) -> suspicious.
 *  - Failures that only mean "could not verify" (DNS, timeout, network) -> unknown.
 * Both are blocked under strict mode; they stay distinct in logs and notifications.
 */
export function levelForRedirectStatus(status: RedirectStatus): ThreatLevel | null {
  switch (status) {
    case "final":
      return null;
    case "dns_error":
    case "timeout":
    case "network_error":
      return "unknown";
    default:
      return "suspicious";
  }
}

export function mergeRedirectVerdict(
  original: UrlVerdict,
  hopVerdicts: readonly UrlVerdict[],
  analysis: RedirectAnalysis,
): UrlVerdict {
  let best: UrlVerdict = original;
  let fromHop = false;
  for (const hop of hopVerdicts) {
    if (LEVEL_SEVERITY[hop.level] > LEVEL_SEVERITY[best.level]) {
      best = hop;
      fromHop = true;
    }
  }

  const reasons = fromHop
    ? [...best.reasons.map((r) => `redirect_hop:${r}`), `redirect_destination:${best.level}`]
    : [...best.reasons];
  let level: ThreatLevel = best.level;
  let category = best.category;
  let confidence = best.confidence;

  const statusLevel = levelForRedirectStatus(analysis.status);
  if (analysis.status !== "final") reasons.push(`redirect:${analysis.status}:${analysis.reason}`);
  if (statusLevel !== null && LEVEL_SEVERITY[statusLevel] > LEVEL_SEVERITY[level]) {
    level = statusLevel;
    category = statusLevel === "suspicious" ? "suspicious_structure" : "no_evidence";
    confidence = statusLevel === "suspicious" ? "medium" : "low";
  }
  if (analysis.crossDomain) reasons.push("redirect_cross_domain");

  return {
    level,
    category,
    confidence,
    reasons,
    providers: [original.providers, ...hopVerdicts.map((h) => h.providers)].flat(),
    trustedDomain: original.trustedDomain,
    urlHash: original.urlHash,
    hostname: original.hostname,
    redirect: summarizeRedirect(analysis),
  };
}
