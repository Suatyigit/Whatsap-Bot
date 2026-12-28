// Google Safe Browsing provider (Lookup API, v4 threatMatches:find).
//
// ASSUMPTION: the v4 endpoint, request and response shapes below follow the public Lookup API v4
// specification. Google has also published a newer v5 API; verify the current API version, quota and
// terms of service (including any non-commercial-use restrictions) before production deployment.
// See API_INTEGRATION.md.
//
// Semantics:
//  - a match      -> "malicious", high confidence (trusted provider identified phishing/malware)
//  - an empty {}  -> "safe", MEDIUM confidence: "not on Google's lists" is absence of a known threat,
//                    not proof of safety. The classifier still applies structural checks on top.
//  - any failure  -> errored result (never "safe")
// Privacy: the URL is sent to Google. The API key is only placed in the request URL and is never
// logged or included in error messages.
import { z } from "zod";
import { RateLimiter } from "../utils/rate-limiter.js";
import { readJson, statusFailure, timedFetch, type FetchLike } from "./http-provider-utils.js";
import {
  errorResult,
  type SecurityProvider,
  type SecurityResult,
  type ThreatCategory,
} from "./security-provider.interface.js";

export const GSB_PROVIDER_NAME = "google-safe-browsing";
export const GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find";

const THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"] as const;

const ResponseSchema = z
  .object({
    matches: z.array(z.object({ threatType: z.string() }).passthrough()).optional(),
  })
  .passthrough();

const CATEGORY_BY_THREAT: Record<string, ThreatCategory> = {
  SOCIAL_ENGINEERING: "phishing",
  MALWARE: "malware",
  POTENTIALLY_HARMFUL_APPLICATION: "malware",
  UNWANTED_SOFTWARE: "unwanted_software",
};
// Most severe first, so a multi-match response reports the worst category.
const CATEGORY_PRIORITY = ["SOCIAL_ENGINEERING", "MALWARE", "POTENTIALLY_HARMFUL_APPLICATION", "UNWANTED_SOFTWARE"];

export interface GoogleSafeBrowsingOptions {
  apiKey: string;
  fetch?: FetchLike;
  endpoint?: string;
  timeoutMs?: number;
  /** Client-side request budget; default 60 requests per minute. */
  rateLimiter?: RateLimiter;
  clientId?: string;
  clientVersion?: string;
  now?: () => Date;
}

export class GoogleSafeBrowsingProvider implements SecurityProvider {
  readonly name = GSB_PROVIDER_NAME;
  private readonly fetchImpl: FetchLike;
  private readonly endpoint: string;
  private readonly timeoutMs: number;
  private readonly limiter: RateLimiter;
  private readonly now: () => Date;

  constructor(private readonly options: GoogleSafeBrowsingOptions) {
    if (options.apiKey.trim() === "") throw new Error("Google Safe Browsing API key is required");
    this.fetchImpl = options.fetch ?? ((input, init) => fetch(input, init));
    this.endpoint = options.endpoint ?? GSB_ENDPOINT;
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.limiter = options.rateLimiter ?? new RateLimiter(60, 60_000);
    this.now = options.now ?? (() => new Date());
  }

  async checkUrl(url: string): Promise<SecurityResult> {
    const at = this.now();
    if (!this.limiter.tryAcquire()) return errorResult(this.name, "rate_limited", "client rate limit reached", at);

    const body = {
      client: {
        clientId: this.options.clientId ?? "school-security-bot",
        clientVersion: this.options.clientVersion ?? "0.1.0",
      },
      threatInfo: {
        threatTypes: THREAT_TYPES,
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }],
      },
    };

    const requestUrl = `${this.endpoint}?key=${encodeURIComponent(this.options.apiKey)}`;
    const outcome = await timedFetch(
      this.name,
      this.fetchImpl,
      requestUrl,
      { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) },
      this.timeoutMs,
      this.now,
    );
    if (outcome.failure) return outcome.failure;
    const response = outcome.response!;

    const failed = statusFailure(this.name, response.status, at);
    if (failed) return failed;

    let parsed: z.infer<typeof ResponseSchema>;
    try {
      parsed = ResponseSchema.parse(await readJson(response));
    } catch {
      return errorResult(this.name, "invalid_response", "unexpected response shape", at);
    }

    const matches = parsed.matches ?? [];
    if (matches.length === 0) {
      return { provider: this.name, classification: "safe", category: "none", confidence: "medium", timestamp: at };
    }
    const types = matches.map((m) => m.threatType);
    const top = CATEGORY_PRIORITY.find((t) => types.includes(t)) ?? types[0]!;
    return {
      provider: this.name,
      classification: "malicious",
      category: CATEGORY_BY_THREAT[top] ?? "other",
      confidence: "high",
      timestamp: at,
    };
  }
}
