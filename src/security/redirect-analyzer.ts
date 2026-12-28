// SSRF-guarded redirect analysis (see SECURITY_POLICY.md and THREAT_MODEL.md).
//
// Follows a redirect chain hop by hop WITHOUT ever downloading a body or executing content:
//  - every hop URL is re-normalized; only http/https; credentials are dropped; only standard ports
//  - the hostname is resolved by an injected resolver; if ANY resolved address is private/reserved
//    the hop is refused (blocks mixed public/private answers used for rebinding tricks)
//  - the connection is then pinned to the validated address (no second DNS lookup can happen),
//    so a rebinding DNS server cannot swap in an internal address between check and connect
//  - hop limit, per-hop timeout and a total deadline
// DNS and the HTTP transport are injected so tests never touch the network.
import { isPrivateOrReservedIp } from "./domain-validator.js";
import { normalizeUrl, type NormalizedUrl } from "./url-normalizer.js";
import type { Logger } from "../utils/logger.js";

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}
export type DnsResolver = (hostname: string) => Promise<ResolvedAddress[]>;

export interface HopRequest {
  /** Normalized URL of this hop. */
  url: string;
  hostname: string;
  /** Pre-validated public address the transport MUST connect to (no further DNS resolution). */
  address: string;
  family: 4 | 6;
  /** HEAD first; GET only when a server rejects HEAD. Transports must never read the body. */
  method: "HEAD" | "GET";
  timeoutMs: number;
  signal: AbortSignal;
}
export interface HopResponse {
  status: number;
  /** Raw Location header (may be relative), null if absent. */
  location: string | null;
}
export type HopTransport = (request: HopRequest) => Promise<HopResponse>;

export const REDIRECT_STATUSES = [
  "final",
  "malformed_url",
  "unsafe_protocol",
  "unsafe_destination",
  "dns_error",
  "timeout",
  "network_error",
  "too_many_hops",
  "redirect_loop",
  "malformed_redirect",
] as const;
export type RedirectStatus = (typeof REDIRECT_STATUSES)[number];

export interface RedirectAnalysis {
  status: RedirectStatus;
  /** Machine-readable detail, never a URL. */
  reason: string;
  /** Number of redirects that were followed (0 = the URL did not redirect). */
  redirectCount: number;
  /** Normalized URLs: the start URL, every followed hop and (if reached) the final URL. In-memory only; never log. */
  chainUrls: string[];
  chainHostnames: string[];
  finalUrl: string | null;
  finalHostname: string | null;
  finalUrlHash: string | null;
  finalStatusCode: number | null;
  /** True when the registrable domain changed anywhere along the chain. */
  crossDomain: boolean;
}

/** Summary attached to a verdict; contains no URL, only hashes and hostnames. */
export interface RedirectSummary {
  status: RedirectStatus;
  reason: string;
  redirectCount: number;
  chainHostnames: string[];
  finalHostname: string | null;
  finalUrlHash: string | null;
  crossDomain: boolean;
}

export function summarizeRedirect(a: RedirectAnalysis): RedirectSummary {
  return {
    status: a.status,
    reason: a.reason,
    redirectCount: a.redirectCount,
    chainHostnames: a.chainHostnames,
    finalHostname: a.finalHostname,
    finalUrlHash: a.finalUrlHash,
    crossDomain: a.crossDomain,
  };
}

export interface RedirectAnalyzerOptions {
  resolveDns: DnsResolver;
  transport: HopTransport;
  /** Maximum redirects to follow (REDIRECT_MAX_HOPS). */
  maxHops: number;
  hopTimeoutMs?: number;
  /** Deadline for the whole chain. */
  totalTimeoutMs?: number;
  logger?: Logger;
}

const DEFAULT_HOP_TIMEOUT_MS = 3000;
const DEFAULT_TOTAL_TIMEOUT_MS = 10000;
const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

class StepError extends Error {
  constructor(readonly status: RedirectStatus, readonly detail: string) {
    super(detail);
  }
}

function stripBrackets(h: string): string {
  return h.startsWith("[") && h.endsWith("]") ? h.slice(1, -1) : h;
}

/** Races a promise against a deadline; aborts the controller when it fires. */
async function guarded<T>(work: Promise<T>, ms: number, controller: AbortController, onTimeout: StepError): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(onTimeout);
    }, ms);
  });
  try {
    return await Promise.race([work, deadline]);
  } finally {
    if (timer) clearTimeout(timer);
    // Swallow a late rejection of the losing promise (e.g. an aborted request).
    work.catch(() => undefined);
  }
}

export class RedirectAnalyzer {
  private readonly hopTimeoutMs: number;
  private readonly totalTimeoutMs: number;

  constructor(private readonly options: RedirectAnalyzerOptions) {
    this.hopTimeoutMs = options.hopTimeoutMs ?? DEFAULT_HOP_TIMEOUT_MS;
    this.totalTimeoutMs = options.totalTimeoutMs ?? DEFAULT_TOTAL_TIMEOUT_MS;
  }

  async analyze(rawUrl: string): Promise<RedirectAnalysis> {
    const startedAt = Date.now();
    const chainUrls: string[] = [];
    const chainHostnames: string[] = [];
    const seen = new Set<string>();
    let redirectCount = 0;
    let crossDomain = false;
    let registrable: string | null = null;

    const done = (
      status: RedirectStatus,
      reason: string,
      final: NormalizedUrl | null = null,
      finalStatusCode: number | null = null,
    ): RedirectAnalysis => ({
      status,
      reason,
      redirectCount,
      chainUrls,
      chainHostnames,
      finalUrl: final ? final.normalizedUrl : null,
      finalHostname: final ? final.hostname : null,
      finalUrlHash: final ? final.urlHash : null,
      finalStatusCode,
      crossDomain,
    });

    let current = normalizeUrl(rawUrl);
    for (;;) {
      if (!current.ok) {
        return done(redirectCount === 0 ? "malformed_url" : "malformed_redirect", `normalize:${current.reason}`);
      }
      if (seen.has(current.urlHash)) return done("redirect_loop", "url_repeated");
      seen.add(current.urlHash);
      chainUrls.push(current.normalizedUrl);
      chainHostnames.push(current.hostname);
      if (registrable !== null && registrable !== current.registrableDomain) crossDomain = true;
      registrable = current.registrableDomain;

      const remaining = this.totalTimeoutMs - (Date.now() - startedAt);
      if (remaining <= 0) return done("timeout", "total_deadline");

      let response: HopResponse;
      try {
        response = await this.fetchHop(current, Math.min(this.hopTimeoutMs, remaining));
      } catch (err) {
        if (err instanceof StepError) {
          this.options.logger?.warn("redirect hop refused", { status: err.status, detail: err.detail, host: current.hostname });
          return done(err.status, err.detail);
        }
        this.options.logger?.warn("redirect hop failed", { host: current.hostname });
        return done("network_error", "transport_failed");
      }

      if (!REDIRECT_CODES.has(response.status)) {
        return done("final", "resolved", current, response.status);
      }
      if (response.location === null || response.location.trim() === "") {
        return done("malformed_redirect", "missing_location", null, response.status);
      }
      if (redirectCount >= this.options.maxHops) return done("too_many_hops", "hop_limit", null, response.status);

      // Resolve the (possibly relative) Location against the current hop; check the scheme BEFORE normalizing.
      let next: URL;
      try {
        next = new URL(response.location.trim(), current.normalizedUrl);
      } catch {
        return done("malformed_redirect", "unparseable_location", null, response.status);
      }
      if (next.protocol !== "http:" && next.protocol !== "https:") {
        return done("unsafe_protocol", "non_http_scheme", null, response.status);
      }
      redirectCount += 1;
      current = normalizeUrl(next.href);
    }
  }

  /** Validates the destination (SSRF checks), then performs one request pinned to the validated address. */
  private async fetchHop(url: NormalizedUrl, timeoutMs: number): Promise<HopResponse> {
    const address = await this.validateDestination(url, timeoutMs);
    const controller = new AbortController();
    const request = (method: "HEAD" | "GET"): Promise<HopResponse> =>
      guarded(
        this.options.transport({
          url: url.normalizedUrl,
          hostname: url.hostname,
          address: address.address,
          family: address.family,
          method,
          timeoutMs,
          signal: controller.signal,
        }),
        timeoutMs,
        controller,
        new StepError("timeout", "hop_timeout"),
      );

    const head = await request("HEAD");
    if (head.status === 405 || head.status === 501) {
      // Some servers reject HEAD. A GET is allowed, but the transport only reads headers.
      return request("GET");
    }
    return head;
  }

  private async validateDestination(url: NormalizedUrl, timeoutMs: number): Promise<ResolvedAddress> {
    if (url.flags.includes("internal_hostname") || url.flags.includes("private_ip")) {
      throw new StepError("unsafe_destination", "internal_or_private_host");
    }
    if (url.port !== null && url.port !== "80" && url.port !== "443") {
      throw new StepError("unsafe_destination", "unusual_port");
    }
    if (url.hasUserinfo) {
      // Credentials are dropped by the normalizer, but a userinfo hop is itself a phishing pattern.
      throw new StepError("unsafe_destination", "userinfo_in_url");
    }

    if (url.domain.isIp) {
      const ip = stripBrackets(url.hostname);
      if (isPrivateOrReservedIp(ip)) throw new StepError("unsafe_destination", "private_or_reserved_ip");
      return { address: ip, family: ip.includes(":") ? 6 : 4 };
    }

    const controller = new AbortController();
    let addresses: ResolvedAddress[];
    try {
      addresses = await guarded(
        this.options.resolveDns(url.hostname),
        timeoutMs,
        controller,
        new StepError("timeout", "dns_timeout"),
      );
    } catch (err) {
      if (err instanceof StepError) throw err;
      throw new StepError("dns_error", "resolution_failed");
    }
    if (!Array.isArray(addresses) || addresses.length === 0) throw new StepError("dns_error", "no_addresses");
    for (const a of addresses) {
      if (typeof a?.address !== "string" || isPrivateOrReservedIp(a.address)) {
        throw new StepError("unsafe_destination", "resolved_to_private_or_reserved_ip");
      }
    }
    return addresses[0]!;
  }
}
