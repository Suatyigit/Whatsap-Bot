// VirusTotal provider (API v3, URL report LOOKUP only). Disabled by default (VIRUSTOTAL_ENABLED).
//
// ASSUMPTION: endpoint, `x-apikey` header, URL identifier = unpadded base64url of the URL, and the
// `last_analysis_stats` / `last_analysis_date` fields follow the public VirusTotal API v3 specification.
// Free-tier quotas (commonly ~4 requests/minute, 500/day, non-commercial) and terms of service must be
// verified before enabling in production.
//
// Privacy (see PRIVACY.md): this provider only LOOKS UP an existing report. It never submits a
// URL for scanning (POST /urls), so an unknown URL is not newly published to VirusTotal's community.
// The lookup identifier is a reversible encoding of the URL, so enabling this provider still
// discloses the checked URL to VirusTotal; that is why it is opt-in.
//
// Semantics: the report's analysis date becomes the result timestamp, so a stale report is not
// treated as fresh positive evidence by the classifier.
import { z } from "zod";
import { RateLimiter } from "../utils/rate-limiter.js";
import { readJson, statusFailure, timedFetch, type FetchLike } from "./http-provider-utils.js";
import { errorResult, type SecurityProvider, type SecurityResult } from "./security-provider.interface.js";

export const VT_PROVIDER_NAME = "virustotal";
export const VT_ENDPOINT = "https://www.virustotal.com/api/v3/urls";

const ResponseSchema = z.object({
  data: z.object({
    attributes: z
      .object({
        last_analysis_stats: z
          .object({
            malicious: z.number().int().min(0).default(0),
            suspicious: z.number().int().min(0).default(0),
            harmless: z.number().int().min(0).default(0),
            undetected: z.number().int().min(0).default(0),
          })
          .optional(),
        last_analysis_date: z.number().int().positive().optional(),
      })
      .passthrough(),
  }),
});

export interface VirusTotalThresholds {
  /** Engines flagging "malicious" at or above this count -> malicious (high confidence). Default 3. */
  maliciousMin: number;
}

export interface VirusTotalOptions {
  apiKey: string;
  fetch?: FetchLike;
  endpoint?: string;
  timeoutMs?: number;
  /** Client-side budget; default 4 requests per minute (assumed free-tier limit). */
  rateLimiter?: RateLimiter;
  thresholds?: Partial<VirusTotalThresholds>;
  now?: () => Date;
}

export function virusTotalUrlId(url: string): string {
  return Buffer.from(url, "utf8").toString("base64url");
}

export class VirusTotalProvider implements SecurityProvider {
  readonly name = VT_PROVIDER_NAME;
  private readonly fetchImpl: FetchLike;
  private readonly endpoint: string;
  private readonly timeoutMs: number;
  private readonly limiter: RateLimiter;
  private readonly maliciousMin: number;
  private readonly now: () => Date;

  constructor(private readonly options: VirusTotalOptions) {
    if (options.apiKey.trim() === "") throw new Error("VirusTotal API key is required");
    this.fetchImpl = options.fetch ?? ((input, init) => fetch(input, init));
    this.endpoint = options.endpoint ?? VT_ENDPOINT;
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.limiter = options.rateLimiter ?? new RateLimiter(4, 60_000);
    this.maliciousMin = options.thresholds?.maliciousMin ?? 3;
    this.now = options.now ?? (() => new Date());
  }

  async checkUrl(url: string): Promise<SecurityResult> {
    const at = this.now();
    if (!this.limiter.tryAcquire()) return errorResult(this.name, "rate_limited", "client rate limit reached", at);

    const outcome = await timedFetch(
      this.name,
      this.fetchImpl,
      `${this.endpoint}/${virusTotalUrlId(url)}`,
      { method: "GET", headers: { "x-apikey": this.options.apiKey, accept: "application/json" } },
      this.timeoutMs,
      this.now,
    );
    if (outcome.failure) return outcome.failure;
    const response = outcome.response!;

    if (response.status === 404) {
      // No existing report. Inconclusive, NOT an error and NOT safe; we deliberately do not submit the URL.
      return { provider: this.name, classification: "unknown", category: "no_evidence", confidence: "low", timestamp: at };
    }
    const failed = statusFailure(this.name, response.status, at);
    if (failed) return failed;

    let parsed: z.infer<typeof ResponseSchema>;
    try {
      parsed = ResponseSchema.parse(await readJson(response));
    } catch {
      return errorResult(this.name, "invalid_response", "unexpected response shape", at);
    }

    const attrs = parsed.data.attributes;
    const stats = attrs.last_analysis_stats;
    if (!stats || attrs.last_analysis_date === undefined) {
      return { provider: this.name, classification: "unknown", category: "no_evidence", confidence: "low", timestamp: at };
    }
    const analyzedAt = new Date(attrs.last_analysis_date * 1000);

    if (stats.malicious >= this.maliciousMin) {
      return { provider: this.name, classification: "malicious", category: "phishing", confidence: "high", timestamp: analyzedAt };
    }
    if (stats.malicious > 0 || stats.suspicious > 0) {
      // Few detections: inconclusive-but-risky, never safe.
      return {
        provider: this.name,
        classification: "suspicious",
        category: "other",
        confidence: stats.malicious > 0 ? "medium" : "low",
        timestamp: analyzedAt,
      };
    }
    if (stats.harmless > 0) {
      return { provider: this.name, classification: "safe", category: "none", confidence: "medium", timestamp: analyzedAt };
    }
    return { provider: this.name, classification: "unknown", category: "no_evidence", confidence: "low", timestamp: analyzedAt };
  }
}
