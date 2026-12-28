// URL extraction from free text / captions. Detects scheme URLs, www. hosts, scheme-less domains
// (known TLDs only, to avoid flagging "file.txt"), bare IPv4 and common obfuscations.
// Extraction only finds candidates; normalization and risk flags come from url-normalizer.
// Limitation: URLs split across several messages are not reassembled here (needs per-sender state).

export interface ExtractedUrl {
  /** Candidate exactly as found (after de-obfuscation if `obfuscated`). */
  raw: string;
  kind: "scheme" | "www" | "bare_domain" | "ip";
  /** True when the candidate only appears after removing obfuscation (hxxp, [.], zero-width chars...). */
  obfuscated: boolean;
}

// Real TLDs that are common in ordinary text/file names are deliberately excluded: md, js, py, sh, rs, ts.
const COMMON_TLDS = [
  "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "io", "co", "me", "tv", "app", "dev",
  "online", "site", "store", "shop", "tech", "xyz", "top", "club", "live", "link", "click", "work",
  "support", "cloud", "page", "website", "space", "fun", "icu", "cam", "buzz", "vip", "pro", "name",
  "ly", "gl", "gd", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "ru", "cn", "de", "uk", "fr", "it",
  "es", "nl", "pl", "br", "in", "jp", "kr", "au", "ca", "us", "eu", "tr", "az", "ir", "ua", "by", "kz",
  "ws", "cc", "to", "ai", "gg", "so", "ac",
];

const LABEL = "[\\p{L}\\p{N}](?:[\\p{L}\\p{N}\\p{M}-]*[\\p{L}\\p{N}\\p{M}])?";
const PATH = "(?:[/?#][^\\s<>\"]*)?";
const PORT = "(?::\\d{1,5})?";
const BOUNDARY_BEFORE = "(?<![\\p{L}\\p{N}@._%/-])";
const BOUNDARY_AFTER = "(?![\\p{L}\\p{N}_-])";

const SCHEME_RE = /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s<>"]+/giu;
const WWW_RE = new RegExp(`${BOUNDARY_BEFORE}www\\.(?:${LABEL}\\.)*${LABEL}${PORT}${PATH}`, "giu");
const BARE_RE = new RegExp(
  `${BOUNDARY_BEFORE}(?:${LABEL}\\.)+(?:${COMMON_TLDS.join("|")}|xn--[a-z0-9-]{2,59})${BOUNDARY_AFTER}${PORT}${PATH}`,
  "giu",
);
const IP_RE = new RegExp(`${BOUNDARY_BEFORE}\\d{1,3}(?:\\.\\d{1,3}){3}${PORT}${PATH}`, "gu");
const IP6_RE = /\bhttps?:\/\/\[[0-9a-f:.]+\][^\s<>"]*/giu;

// eslint-disable-next-line no-control-regex
const INVISIBLE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f­​-‏‪-‮⁠-⁤﻿]/g;

/** Removes common obfuscation: invisible chars, fullwidth/ideographic dots, hxxp, [.] (.) {.} [dot], [:]. */
export function deobfuscate(text: string): string {
  return text
    .replace(INVISIBLE, "")
    .replace(/[。．｡]/g, ".")
    .replace(/\bhxxp(s?)(?=\s*(?::|\[:\]))/gi, "http$1")
    .replace(/\[\s*:\s*\]/g, ":")
    .replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}/gi, ".")
    .replace(/\[\s*\/\s*\]/g, "/");
}

const CLOSERS: Record<string, string> = { ")": "(", "]": "[", "}": "{" };

/**
 * Drops trailing punctuation and unbalanced closing brackets. Bracket counts are taken once and updated while
 * trimming, so the cost stays linear: recounting per step let one long "http://x))))..." message block the bot.
 */
function trimTrailing(candidate: string): string {
  let end = candidate.length;
  let counts: Record<string, number> | undefined;
  while (end > 0) {
    const last = candidate[end - 1]!;
    if (/[.,;:!?'"*_~>]/.test(last)) {
      end--;
      continue;
    }
    const opener = CLOSERS[last];
    if (opener === undefined) break;
    counts ??= countBrackets(candidate);
    if (counts[last]! <= counts[opener]!) break;
    counts[last]!--;
    end--;
  }
  return candidate.slice(0, end);
}

function countBrackets(s: string): Record<string, number> {
  const counts: Record<string, number> = { "(": 0, ")": 0, "[": 0, "]": 0, "{": 0, "}": 0 };
  for (const c of s) if (c in counts) counts[c]!++;
  return counts;
}

function isValidIpv4Candidate(raw: string): boolean {
  const host = raw.split(/[/?#:]/)[0] ?? "";
  return host.split(".").every((p) => Number(p) <= 255);
}

function scan(text: string, obfuscated: boolean): ExtractedUrl[] {
  const found: Array<{ index: number; item: ExtractedUrl; end: number }> = [];
  const add = (re: RegExp, kind: ExtractedUrl["kind"]) => {
    for (const m of text.matchAll(re)) {
      const raw = trimTrailing(m[0]);
      if (raw.length === 0) continue;
      if (kind === "ip" && !isValidIpv4Candidate(raw)) continue;
      found.push({ index: m.index ?? 0, end: (m.index ?? 0) + raw.length, item: { raw, kind, obfuscated } });
    }
  };
  add(SCHEME_RE, "scheme");
  add(IP6_RE, "scheme");
  add(WWW_RE, "www");
  add(BARE_RE, "bare_domain");
  add(IP_RE, "ip");

  // Drop candidates fully contained in an earlier/longer one (e.g. host inside a scheme URL).
  found.sort((a, b) => a.index - b.index || b.end - a.end);
  const result: ExtractedUrl[] = [];
  let coveredUntil = -1;
  for (const f of found) {
    if (f.index < coveredUntil) continue;
    coveredUntil = f.end;
    result.push(f.item);
  }
  return result;
}

/** Extracts every URL-like candidate from `text`. Order follows appearance; duplicates are removed. */
export function extractUrls(text: string): ExtractedUrl[] {
  if (text.trim() === "") return [];
  const direct = scan(text, false);
  const cleaned = deobfuscate(text);
  const extra = cleaned === text ? [] : scan(cleaned, true);

  const seen = new Set<string>();
  const out: ExtractedUrl[] = [];
  for (const item of [...direct, ...extra]) {
    const key = item.raw.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}
