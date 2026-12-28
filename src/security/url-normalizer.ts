// URL normalization. Uses the WHATWG URL parser (punycode conversion, IPv4 forms, dot segments,
// default ports) and reports structural risk flags. Never fetches anything.
import { createHash } from "node:crypto";
import { analyzeHostname, type DomainAnalysis, type DomainFlag } from "./domain-validator.js";

export const URL_FLAGS = [
  "no_scheme",
  "has_userinfo",
  "unusual_port",
  "percent_encoded_host",
  "double_encoded",
  "encoded_control_char",
  "embedded_url_in_query",
  "trailing_dot_host",
  "very_long_url",
] as const;
export type UrlFlag = (typeof URL_FLAGS)[number];
export type AnyUrlFlag = UrlFlag | DomainFlag;

export const MALFORMED_REASONS = ["empty", "too_long", "malformed", "unsupported_scheme", "no_host"] as const;
export type MalformedReason = (typeof MALFORMED_REASONS)[number];

export const MAX_URL_LENGTH = 2048;
const LONG_URL_THRESHOLD = 512;

export interface NormalizedUrl {
  ok: true;
  /** Normalized href: scheme+host+port+path+query; fragment and credentials removed. */
  normalizedUrl: string;
  scheme: "http" | "https";
  /** ASCII hostname (punycode). Decisions must use this, not the Unicode display form. */
  hostname: string;
  registrableDomain: string;
  port: string | null;
  path: string;
  hasUserinfo: boolean;
  /** sha256 hex of normalizedUrl; the only URL-derived value that may be stored. */
  urlHash: string;
  domain: DomainAnalysis;
  flags: AnyUrlFlag[];
}

export interface MalformedUrl {
  ok: false;
  reason: MalformedReason;
}

export type NormalizeResult = NormalizedUrl | MalformedUrl;

export function hashUrl(normalizedUrl: string): string {
  return createHash("sha256").update(normalizedUrl).digest("hex");
}

// eslint-disable-next-line no-control-regex
const INVISIBLE = /[\u0000-\u001f\u007f­​-‏‪-‮⁠-⁤﻿]/g;

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function normalizeUrl(input: string): NormalizeResult {
  const trimmed = input.trim();
  if (trimmed === "") return { ok: false, reason: "empty" };
  if (trimmed.length > MAX_URL_LENGTH) return { ok: false, reason: "too_long" };

  const flags = new Set<AnyUrlFlag>();
  // Invisible/control characters inside a candidate are removed (they are an obfuscation vector).
  const cleaned = trimmed.replace(INVISIBLE, "");

  let candidate = cleaned;
  const schemeMatch = /^([a-z][a-z0-9+.-]*):\/\//i.exec(cleaned);
  if (schemeMatch) {
    const scheme = schemeMatch[1]!.toLowerCase();
    if (scheme !== "http" && scheme !== "https") return { ok: false, reason: "unsupported_scheme" };
  } else if (/^[a-z][a-z0-9+.-]*:/i.test(cleaned) && !/^[^/?#]*:\d+(?:[/?#]|$)/.test(cleaned)) {
    // "javascript:", "data:", "mailto:" etc. — not host:port.
    return { ok: false, reason: "unsupported_scheme" };
  } else {
    candidate = "http://" + cleaned.replace(/^\/\//, "");
    flags.add("no_scheme");
  }

  // Raw host part (before the URL parser decodes/rewrites it) for encoding checks.
  const authority = /^[a-z]+:\/\/([^/?#]*)/i.exec(candidate)?.[1] ?? "";
  const rawHost = authority.slice(authority.lastIndexOf("@") + 1);
  if (rawHost.includes("%")) flags.add("percent_encoded_host");

  let u: URL;
  try {
    u = new URL(candidate);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return { ok: false, reason: "unsupported_scheme" };
  if (u.hostname === "") return { ok: false, reason: "no_host" };

  if (u.username !== "" || u.password !== "" || authority.includes("@")) flags.add("has_userinfo");
  if (u.port !== "" && u.port !== "80" && u.port !== "443") flags.add("unusual_port");
  if (/\.$/.test(u.hostname)) flags.add("trailing_dot_host");

  const pathAndQuery = u.pathname + u.search;
  if (/%25[0-9a-f]{2}/i.test(pathAndQuery)) flags.add("double_encoded");
  if (/%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(pathAndQuery)) flags.add("encoded_control_char");
  if (/[a-z][a-z0-9+.-]*:\/\//i.test(safeDecode(safeDecode(u.search)))) flags.add("embedded_url_in_query");

  const domain = analyzeHostname(u.hostname);
  for (const f of domain.flags) flags.add(f);

  // Credentials and fragment are dropped from the normalized form (not needed for reputation lookups).
  u.username = "";
  u.password = "";
  u.hash = "";
  const normalizedUrl = u.href;
  if (normalizedUrl.length > LONG_URL_THRESHOLD) flags.add("very_long_url");

  return {
    ok: true,
    normalizedUrl,
    scheme: u.protocol === "https:" ? "https" : "http",
    hostname: domain.hostname,
    registrableDomain: domain.registrableDomain,
    port: u.port === "" ? null : u.port,
    path: u.pathname,
    hasUserinfo: flags.has("has_userinfo"),
    urlHash: hashUrl(normalizedUrl),
    domain,
    flags: [...flags],
  };
}
