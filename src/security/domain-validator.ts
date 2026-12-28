// Hostname analysis: punycode/IDN, homograph, IP, internal names, shorteners, misleading subdomains.
// Pure functions, no network access. Flags are heuristics that feed the threat classifier;
// they never mark a URL as safe.
import { domainToUnicode } from "node:url";

export const DOMAIN_FLAGS = [
  "idn",
  "punycode",
  "invalid_punycode",
  "mixed_script",
  "homograph_confusable",
  "ip_address",
  "private_ip",
  "internal_hostname",
  "suspicious_tld",
  "url_shortener",
  "misleading_subdomain",
  "many_subdomains",
  "invalid_length",
] as const;
export type DomainFlag = (typeof DOMAIN_FLAGS)[number];

export interface DomainAnalysis {
  /** ASCII (punycode) hostname as given, lowercase, no brackets for IPv6 kept as-is. */
  hostname: string;
  /** Unicode form for display/diagnostics only; never use it for decisions on destination. */
  unicodeHostname: string;
  isIp: boolean;
  ipVersion: 4 | 6 | null;
  registrableDomain: string;
  flags: DomainFlag[];
}

// Heuristic multi-label public suffixes (no full Public Suffix List dependency).
const MULTI_LABEL_SUFFIXES = new Set([
  "com.tr", "edu.tr", "gov.tr", "org.tr", "net.tr", "k12.tr", "bel.tr", "av.tr", "dr.tr",
  "gen.tr", "web.tr", "name.tr", "tsk.tr", "pol.tr", "kep.tr", "biz.tr", "info.tr", "tv.tr",
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "edu.au", "co.jp", "com.br", "co.in", "co.za",
]);

const SUSPICIOUS_TLDS = new Set([
  "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "work", "rest",
  "support", "buzz", "icu", "cam", "men", "loan", "monster", "gdn", "link", "cfd", "sbs",
]);

const SHORTENER_DOMAINS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "cutt.ly", "rebrand.ly",
  "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "v.gd", "lnkd.in", "s.id", "bl.ink", "soo.gd",
  "short.io", "qr.ae", "shorte.st", "adf.ly", "bitly.com", "tr.ee", "urlz.fr", "clck.ru",
]);

const INTERNAL_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp"];

// Labels that look like a TLD/second-level of a well-known domain when used as a subdomain,
// e.g. "login.example.edu.tr.evil.test".
const DECEPTIVE_SUBDOMAIN_LABELS = new Set(["com", "edu", "gov", "org", "net", "co", "ac", "k12"]);

// Latin lookalikes from Cyrillic/Greek/other scripts (small, deliberately conservative table).
const CONFUSABLES: Readonly<Record<string, string>> = {
  "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "i", "ј": "j", "к": "k",
  "ӏ": "l", "м": "m", "н": "h", "о": "o", "р": "p", "ԛ": "q", "г": "r", "ѕ": "s", "т": "t",
  "ս": "u", "ѵ": "v", "ԝ": "w", "х": "x", "у": "y", "ᴢ": "z",
  "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
  "υ": "u", "χ": "x", "γ": "y", "ɡ": "g", "ⅼ": "l", "ⅰ": "i", "ℓ": "l",
};

const SCRIPT_TESTS: ReadonlyArray<[string, RegExp]> = [
  ["Latin", /\p{Script=Latin}/u],
  ["Cyrillic", /\p{Script=Cyrillic}/u],
  ["Greek", /\p{Script=Greek}/u],
  ["Armenian", /\p{Script=Armenian}/u],
  ["Hebrew", /\p{Script=Hebrew}/u],
  ["Arabic", /\p{Script=Arabic}/u],
  ["Han", /\p{Script=Han}/u],
  ["Hiragana", /\p{Script=Hiragana}/u],
  ["Katakana", /\p{Script=Katakana}/u],
  ["Hangul", /\p{Script=Hangul}/u],
  ["Thai", /\p{Script=Thai}/u],
  ["Devanagari", /\p{Script=Devanagari}/u],
];

function scriptsOf(label: string): Set<string> {
  const scripts = new Set<string>();
  for (const ch of label) {
    for (const [name, re] of SCRIPT_TESTS) {
      if (re.test(ch)) {
        scripts.add(name);
        break;
      }
    }
  }
  return scripts;
}

/** Maps confusable non-Latin characters to their Latin lookalike. ASCII passes through. */
export function toSkeleton(label: string): string {
  let out = "";
  for (const ch of label.normalize("NFKC").toLowerCase()) {
    out += CONFUSABLES[ch] ?? ch;
  }
  return out;
}

function stripBrackets(host: string): string {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

export function isIpv4(host: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  return m !== null && m.slice(1).every((p) => Number(p) <= 255);
}

export function isIpv6(host: string): boolean {
  const h = stripBrackets(host);
  return h.includes(":") && /^[0-9a-f:.]+$/i.test(h) && parseIpv6(h) !== null;
}

function parseIpv6(addr: string): number[] | null {
  let a = addr.toLowerCase();
  // Embedded IPv4 tail (a.b.c.d) -> two hextets.
  const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (tail) {
    const v4 = tail[1]!;
    if (!isIpv4(v4)) return null;
    const p = v4.split(".").map(Number);
    a = a.slice(0, -v4.length) + ((p[0]! << 8) | p[1]!).toString(16) + ":" + ((p[2]! << 8) | p[3]!).toString(16);
  }
  const halves = a.split("::");
  if (halves.length > 2) return null;
  const parse = (s: string): number[] | null => {
    if (s === "") return [];
    const out: number[] = [];
    for (const part of s.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      out.push(parseInt(part, 16));
    }
    return out;
  };
  const head = parse(halves[0]!);
  if (head === null) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const rest = parse(halves[1]!);
  if (rest === null) return null;
  const fill = 8 - head.length - rest.length;
  if (fill < 1) return null;
  return [...head, ...new Array<number>(fill).fill(0), ...rest];
}

function isPrivateIpv4(host: string): boolean {
  const [a, b, c] = host.split(".").map(Number) as [number, number, number];
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

/** True for loopback, private, link-local, CGNAT, documentation, multicast and reserved addresses. Reused by SSRF checks. */
export function isPrivateOrReservedIp(host: string): boolean {
  const h = stripBrackets(host);
  if (isIpv4(h)) return isPrivateIpv4(h);
  const g = parseIpv6(h);
  if (g === null) return true; // unparseable: treat as unsafe
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g as [number, number, number, number, number, number, number, number];
  if (g.every((x) => x === 0)) return true; // ::
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1) return true; // ::1
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isPrivateIpv4(`${g6 >> 8}.${g6 & 255}.${g7 >> 8}.${g7 & 255}`); // IPv4-mapped
  }
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return true; // deprecated IPv4-compatible
  }
  if (g0 === 0x64 && g1 === 0xff9b) return true; // NAT64
  if ((g0 & 0xfe00) === 0xfc00) return true; // fc00::/7
  if ((g0 & 0xffc0) === 0xfe80) return true; // fe80::/10
  if ((g0 & 0xff00) === 0xff00) return true; // multicast
  if (g0 === 0x2001 && g1 === 0x0db8) return true; // documentation
  if (g0 === 0x2002) return true; // 6to4 (embeds arbitrary IPv4)
  return false;
}

export function getRegistrableDomain(hostname: string): string {
  const host = stripBrackets(hostname);
  if (isIpv4(host) || isIpv6(host)) return host;
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const lastTwo = labels.slice(-2).join(".");
  if (MULTI_LABEL_SUFFIXES.has(lastTwo)) return labels.slice(-3).join(".");
  return lastTwo;
}

/** Analyzes an ASCII hostname as produced by the WHATWG URL parser. */
export function analyzeHostname(rawHostname: string): DomainAnalysis {
  const hostname = stripBrackets(rawHostname.toLowerCase().replace(/\.$/, ""));
  const flags = new Set<DomainFlag>();

  const v4 = isIpv4(hostname);
  const v6 = !v4 && isIpv6(hostname);
  if (v4 || v6) {
    flags.add("ip_address");
    if (isPrivateOrReservedIp(hostname)) flags.add("private_ip");
    return {
      hostname,
      unicodeHostname: hostname,
      isIp: true,
      ipVersion: v4 ? 4 : 6,
      registrableDomain: hostname,
      flags: [...flags],
    };
  }

  const labels = hostname.split(".");
  if (hostname.length > 253 || labels.some((l) => l.length === 0 || l.length > 63)) flags.add("invalid_length");

  const unicodeHostname = domainToUnicode(hostname) || hostname;
  const unicodeLabels = unicodeHostname.split(".");

  for (const label of labels) {
    if (label.startsWith("xn--")) {
      flags.add("punycode");
      const decoded = domainToUnicode(label);
      if (decoded === "" || decoded === label) flags.add("invalid_punycode");
    }
  }
  if (unicodeLabels.some((l) => /[^\x00-\x7f]/.test(l))) flags.add("idn");

  for (const label of unicodeLabels) {
    if (!/[^\x00-\x7f]/.test(label)) continue;
    const scripts = scriptsOf(label);
    const cjk = new Set(["Han", "Hiragana", "Katakana"]);
    // Mixed scripts in one label (e.g. Latin + Cyrillic) is the classic homograph signal; CJK combinations are normal.
    if (scripts.size > 1 && ![...scripts].every((x) => cjk.has(x))) flags.add("mixed_script");
    // Whole-label lookalike: non-ASCII characters that map entirely to ASCII letters/digits.
    if (/^[a-z0-9-]+$/.test(toSkeleton(label))) flags.add("homograph_confusable");
  }

  const tld = labels[labels.length - 1]!;
  if (SUSPICIOUS_TLDS.has(tld)) flags.add("suspicious_tld");

  if (labels.length === 1 || hostname === "localhost" || INTERNAL_SUFFIXES.some((s) => hostname.endsWith(s))) {
    flags.add("internal_hostname");
  }

  const registrableDomain = getRegistrableDomain(hostname);
  if (SHORTENER_DOMAINS.has(registrableDomain) || SHORTENER_DOMAINS.has(hostname)) flags.add("url_shortener");

  const subLabels = labels.slice(0, Math.max(0, labels.length - registrableDomain.split(".").length));
  if (subLabels.length >= 4) flags.add("many_subdomains");
  // A subdomain chain containing e.g. "edu"/"com" labels imitates a different registrable domain.
  if (subLabels.length >= 2 && subLabels.some((l, i) => i > 0 && DECEPTIVE_SUBDOMAIN_LABELS.has(l))) {
    flags.add("misleading_subdomain");
  }

  return { hostname, unicodeHostname, isIp: false, ipVersion: null, registrableDomain, flags: [...flags] };
}
