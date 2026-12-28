// Local intelligence: operator-managed malicious domain blocklist + previously identified threats.
// It only ever produces "malicious" (a hit) or "unknown" (no data). It never says "safe":
// absence from a local list is not positive evidence.
import { hashUrl } from "../security/url-normalizer.js";
import { errorResult, type SecurityProvider, type SecurityResult } from "./security-provider.interface.js";

export interface LocalIntelligenceOptions {
  /** Domains known to be malicious. A listed domain also covers all of its subdomains. */
  blocklist?: Iterable<string>;
  /** Returns true if this URL hash was previously classified malicious (e.g. SecurityEventsRepository). */
  hasKnownThreat?: (urlHash: string) => boolean;
  now?: () => Date;
}

export const LOCAL_INTEL_PROVIDER_NAME = "local-intel";

function normalizeDomain(d: string): string {
  return d.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
}

export class LocalIntelligenceProvider implements SecurityProvider {
  readonly name = LOCAL_INTEL_PROVIDER_NAME;
  /** Local lookups are cheap and must always reflect the current list, so they are not cached. */
  readonly cacheable = false;
  readonly local = true;

  private blocklist = new Set<string>();
  private readonly hasKnownThreat: ((urlHash: string) => boolean) | undefined;
  private readonly now: () => Date;

  constructor(options: LocalIntelligenceOptions = {}) {
    this.replaceBlocklist(options.blocklist ?? []);
    this.hasKnownThreat = options.hasKnownThreat;
    this.now = options.now ?? (() => new Date());
  }

  /** Atomically replaces the list (used by /reload in a later phase). */
  replaceBlocklist(domains: Iterable<string>): void {
    const next = new Set<string>();
    for (const d of domains) {
      const n = normalizeDomain(d);
      if (n !== "") next.add(n);
    }
    this.blocklist = next;
  }

  addToBlocklist(domain: string): void {
    const n = normalizeDomain(domain);
    if (n !== "") this.blocklist.add(n);
  }

  isBlocklisted(hostname: string): boolean {
    const labels = normalizeDomain(hostname).split(".");
    for (let i = 0; i < labels.length; i++) {
      if (this.blocklist.has(labels.slice(i).join("."))) return true;
    }
    return false;
  }

  async checkUrl(url: string): Promise<SecurityResult> {
    const timestamp = this.now();
    let hostname: string;
    try {
      hostname = new URL(url).hostname;
    } catch {
      return errorResult(this.name, "invalid_response", "unparseable url", timestamp);
    }

    if (this.isBlocklisted(hostname)) {
      return { provider: this.name, classification: "malicious", category: "blocklisted", confidence: "high", timestamp };
    }
    try {
      if (this.hasKnownThreat?.(hashUrl(url))) {
        return { provider: this.name, classification: "malicious", category: "known_threat", confidence: "high", timestamp };
      }
    } catch {
      return errorResult(this.name, "unavailable", "threat record lookup failed", timestamp);
    }
    return { provider: this.name, classification: "unknown", category: "none", confidence: "low", timestamp };
  }
}
