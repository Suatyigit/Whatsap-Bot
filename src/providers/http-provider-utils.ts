// Shared helpers for HTTP-based reputation providers. No provider error message may contain the
// checked URL or an API key, so only fixed strings are ever placed in a ProviderError.
import { errorResult, type ProviderErrorCode, type SecurityResult } from "./security-provider.interface.js";

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface HttpOutcome {
  response?: Response;
  failure?: SecurityResult;
}

/** Performs a request with a hard timeout; converts every failure into an errored SecurityResult. */
export async function timedFetch(
  provider: string,
  fetchImpl: FetchLike,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  now: () => Date,
): Promise<HttpOutcome> {
  try {
    const response = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs), redirect: "error" });
    return { response };
  } catch (err) {
    const name = err instanceof Error ? err.name : "";
    const code: ProviderErrorCode = name === "TimeoutError" || name === "AbortError" ? "timeout" : "unavailable";
    return { failure: errorResult(provider, code, code === "timeout" ? "request timed out" : "request failed", now()) };
  }
}

/** Maps a non-2xx status to an errored result, or returns undefined for success. */
export function statusFailure(provider: string, status: number, now: Date): SecurityResult | undefined {
  if (status >= 200 && status < 300) return undefined;
  if (status === 429) return errorResult(provider, "rate_limited", "provider rate limit reached", now);
  return errorResult(provider, "unavailable", `provider http status ${status}`, now);
}

export async function readJson(response: Response): Promise<unknown> {
  // Cap the size we are willing to parse (providers return small JSON documents).
  const text = await response.text();
  if (text.length > 1_000_000) throw new Error("response too large");
  return text === "" ? {} : JSON.parse(text);
}
