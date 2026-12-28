// Security engine: normalize -> query providers (timeout, cache, error isolation) -> classify.
// It never fetches the URL itself (redirect analysis is a separate, SSRF-guarded module).
import type { ProviderCacheRepository } from "../database/repositories/index.js";
import {
  errorResult,
  isValidSecurityResult,
  type SecurityProvider,
  type SecurityResult,
} from "../providers/security-provider.interface.js";
import type { RedirectAnalysis } from "../security/redirect-analyzer.js";
import { mergeRedirectVerdict } from "../security/redirect-verdict.js";
import { classifyThreat, type UrlVerdict } from "../security/threat-classifier.js";
import { normalizeUrl, type NormalizedUrl } from "../security/url-normalizer.js";
import type { Logger } from "../utils/logger.js";

export interface TrustedDomainLookup {
  isTrusted(domain: string): boolean;
}

export interface SecurityEngineOptions {
  providers: readonly SecurityProvider[];
  trustedDomains: TrustedDomainLookup;
  timeoutMs: number;
  cache?: ProviderCacheRepository;
  /** Cache lifetimes. Non-safe verdicts live longer; "safe" is re-checked sooner. */
  cacheTtlMs?: { safe: number; other: number };
  maxEvidenceAgeMs?: number;
  /** Optional SSRF-guarded redirect analysis. Without it, redirects are not followed. */
  redirectAnalyzer?: { analyze(rawUrl: string): Promise<RedirectAnalysis> };
  /** "all" (default): analyze redirects for every URL; "shorteners": only URLs flagged url_shortener. */
  redirectMode?: "all" | "shorteners";
  now?: () => Date;
  logger?: Logger;
}

/** Upper bound on URLs analyzed at once, so one message full of links cannot open hundreds of connections. */
const MAX_CONCURRENT_ANALYSES = 16;

const DEFAULT_TTL = { safe: 60 * 60 * 1000, other: 6 * 60 * 60 * 1000 };

export function withTimeout<T>(promise: Promise<T>, ms: number): Promise<Awaited<T> | "timeout"> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<"timeout">((resolve) => {
    timer = setTimeout(() => resolve("timeout"), ms);
  });
  return Promise.race([promise, timeout]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

export class SecurityEngine {
  private readonly now: () => Date;
  private readonly ttl: { safe: number; other: number };
  /** Analyses currently running, so the same link posted to several groups at once is checked only once. */
  private readonly inFlight = new Map<string, Promise<UrlVerdict>>();

  constructor(private readonly options: SecurityEngineOptions) {
    this.now = options.now ?? (() => new Date());
    this.ttl = options.cacheTtlMs ?? DEFAULT_TTL;
  }

  async analyze(rawUrl: string): Promise<UrlVerdict> {
    const url = normalizeUrl(rawUrl);
    const now = this.now();
    if (!url.ok) {
      return classifyThreat({ url, results: [], trustedDomain: false, now });
    }

    // The flags are part of the key: "user@host" and "host" normalize to the same URL but are judged differently.
    const key = `${url.normalizedUrl}\n${url.flags.join(",")}`;
    const running = this.inFlight.get(key);
    if (running) return running;
    const task = this.analyzeNormalized(url).finally(() => this.inFlight.delete(key));
    this.inFlight.set(key, task);
    return task;
  }

  private async analyzeNormalized(url: NormalizedUrl): Promise<UrlVerdict> {
    const verdict = await this.withRedirects(url, await this.classifyNormalized(url));
    this.options.logger?.info("url analyzed", {
      urlHash: verdict.urlHash,
      hostname: verdict.hostname,
      level: verdict.level,
      category: verdict.category,
      reasons: verdict.reasons,
      ...(verdict.redirect
        ? {
            redirectStatus: verdict.redirect.status,
            redirectCount: verdict.redirect.redirectCount,
            finalHostname: verdict.redirect.finalHostname,
          }
        : {}),
    });
    return verdict;
  }

  /** Providers + classification for one already-normalized URL (no redirect handling). */
  private async classifyNormalized(url: NormalizedUrl): Promise<UrlVerdict> {
    // Internal addresses are never sent to third parties; their structural flags alone make them suspicious.
    const internal = url.flags.includes("private_ip") || url.flags.includes("internal_hostname");
    const providers = internal ? this.options.providers.filter((p) => p.local === true) : this.options.providers;
    const results = await Promise.all(providers.map((p) => this.queryProvider(p, url)));
    return classifyThreat({
      url,
      results,
      trustedDomain: this.isTrusted(url),
      now: this.now(),
      ...(this.options.maxEvidenceAgeMs !== undefined ? { maxEvidenceAgeMs: this.options.maxEvidenceAgeMs } : {}),
    });
  }

  /**
   * Follows the redirect chain (SSRF-guarded analyzer) and classifies every hop and the destination.
   * A confirmed-malicious URL is never contacted. If the chain cannot be resolved safely, the merged
   * verdict is at least unknown/suspicious (never safe).
   */
  private async withRedirects(url: NormalizedUrl, base: UrlVerdict): Promise<UrlVerdict> {
    const analyzer = this.options.redirectAnalyzer;
    if (!analyzer || base.level === "malicious") return base;
    if ((this.options.redirectMode ?? "all") === "shorteners" && !url.flags.includes("url_shortener")) return base;

    let analysis: RedirectAnalysis;
    try {
      analysis = await analyzer.analyze(url.normalizedUrl);
    } catch (err) {
      this.options.logger?.warn("redirect analysis failed", { error: err });
      analysis = {
        status: "network_error",
        reason: "analyzer_threw",
        redirectCount: 0,
        chainUrls: [url.normalizedUrl],
        chainHostnames: [url.hostname],
        finalUrl: null,
        finalHostname: null,
        finalUrlHash: null,
        finalStatusCode: null,
        crossDomain: false,
      };
    }

    const hops = analysis.chainUrls
      .slice(1)
      .map((hopUrl) => normalizeUrl(hopUrl))
      .filter((hop): hop is NormalizedUrl => hop.ok);
    const hopVerdicts = await Promise.all(hops.map((hop) => this.classifyNormalized(hop)));
    return mergeRedirectVerdict(base, hopVerdicts, analysis);
  }

  /** Every URL is analyzed; the caller (policy engine) judges the message by its worst verdict. */
  async analyzeMany(rawUrls: readonly string[]): Promise<UrlVerdict[]> {
    const verdicts = new Array<UrlVerdict>(rawUrls.length);
    let next = 0;
    const worker = async (): Promise<void> => {
      while (next < rawUrls.length) {
        const i = next++;
        verdicts[i] = await this.analyze(rawUrls[i]!);
      }
    };
    await Promise.all(Array.from({ length: Math.min(MAX_CONCURRENT_ANALYSES, rawUrls.length) }, worker));
    return verdicts;
  }

  /** Trust applies to the hostname or a parent label chain up to (and including) the registrable domain only. */
  private isTrusted(url: NormalizedUrl): boolean {
    if (url.domain.isIp) return false;
    try {
      const labels = url.hostname.split(".");
      const registrableLabelCount = url.registrableDomain.split(".").length;
      for (let i = 0; labels.length - i >= registrableLabelCount; i++) {
        if (this.options.trustedDomains.isTrusted(labels.slice(i).join("."))) return true;
      }
    } catch (err) {
      this.options.logger?.warn("trusted domain lookup failed", { error: err });
    }
    return false;
  }

  private async queryProvider(provider: SecurityProvider, url: NormalizedUrl): Promise<SecurityResult> {
    const cacheable = provider.cacheable !== false && this.options.cache !== undefined;

    if (cacheable) {
      try {
        const hit = this.options.cache!.get(url.urlHash, provider.name);
        if (hit) {
          // Only the classification is cached: confidence is restored conservatively as "medium".
          return {
            provider: provider.name,
            classification: hit.classification,
            category: hit.classification === "safe" ? "none" : "other",
            confidence: "medium",
            timestamp: new Date(hit.checked_at),
          };
        }
      } catch (err) {
        this.options.logger?.warn("provider cache read failed", { provider: provider.name, error: err });
      }
    }

    const result = await this.callProvider(provider, url.normalizedUrl);

    if (cacheable && result.error === undefined && result.classification !== "unknown") {
      try {
        const ttl = result.classification === "safe" ? this.ttl.safe : this.ttl.other;
        this.options.cache!.put(url.urlHash, provider.name, result.classification, ttl);
      } catch (err) {
        this.options.logger?.warn("provider cache write failed", { provider: provider.name, error: err });
      }
    }
    return result;
  }

  private async callProvider(provider: SecurityProvider, normalizedUrl: string): Promise<SecurityResult> {
    const now = this.now();
    try {
      const outcome = await withTimeout(provider.checkUrl(normalizedUrl), this.options.timeoutMs);
      if (outcome === "timeout") {
        this.options.logger?.warn("provider timeout", { provider: provider.name });
        return errorResult(provider.name, "timeout", "provider timed out", now);
      }
      if (!isValidSecurityResult(outcome)) {
        this.options.logger?.warn("provider returned invalid result", { provider: provider.name });
        return errorResult(provider.name, "invalid_response", "invalid provider result", now);
      }
      return outcome;
    } catch (err) {
      this.options.logger?.warn("provider failed", { provider: provider.name, error: err });
      return errorResult(provider.name, "unavailable", "provider threw", now);
    }
  }
}
