import { describe, expect, it } from "vitest";
import { normalizeUrl, type NormalizedUrl } from "../../src/security/url-normalizer.js";

function ok(input: string): NormalizedUrl {
  const r = normalizeUrl(input);
  if (!r.ok) throw new Error(`expected ok for ${input}, got ${r.reason}`);
  return r;
}

describe("url-normalizer", () => {
  it("normalizes case, default port, dot segments and drops fragment", () => {
    const r = ok("HTTPS://Example.COM:443/a/./b/../c?x=1#frag");
    expect(r.normalizedUrl).toBe("https://example.com/a/c?x=1");
    expect(r.port).toBeNull();
    expect(r.hostname).toBe("example.com");
  });

  it("adds http scheme to scheme-less input and flags it", () => {
    const r = ok("www.example.com/login");
    expect(r.scheme).toBe("http");
    expect(r.flags).toContain("no_scheme");
  });

  it("produces a stable sha256 hash, equal for equivalent URLs", () => {
    expect(ok("http://EXAMPLE.com/a#x").urlHash).toBe(ok("http://example.com/a").urlHash);
    expect(ok("http://example.com/a").urlHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("rejects empty, malformed, too long and unsupported schemes", () => {
    expect(normalizeUrl("   ")).toEqual({ ok: false, reason: "empty" });
    expect(normalizeUrl("http://")).toMatchObject({ ok: false });
    expect(normalizeUrl("http://exa mple.com")).toMatchObject({ ok: false });
    expect(normalizeUrl("http://" + "a".repeat(3000) + ".com")).toEqual({ ok: false, reason: "too_long" });
    expect(normalizeUrl("ftp://example.com/file")).toEqual({ ok: false, reason: "unsupported_scheme" });
    expect(normalizeUrl("file:///etc/passwd")).toEqual({ ok: false, reason: "unsupported_scheme" });
    expect(normalizeUrl("javascript:alert(1)")).toEqual({ ok: false, reason: "unsupported_scheme" });
    expect(normalizeUrl("hxxp://example.com")).toEqual({ ok: false, reason: "unsupported_scheme" });
  });

  it("flags and strips userinfo; real host is what follows the @", () => {
    const r = ok("https://university.edu.tr@evil.example.com/login");
    expect(r.hostname).toBe("evil.example.com");
    expect(r.hasUserinfo).toBe(true);
    expect(r.flags).toContain("has_userinfo");
    expect(r.normalizedUrl).not.toContain("university.edu.tr");
  });

  it("flags unusual ports but not 80/443", () => {
    expect(ok("http://example.com:8080/").flags).toContain("unusual_port");
    expect(ok("http://example.com:80/").flags).not.toContain("unusual_port");
    expect(ok("https://example.com:443/").flags).not.toContain("unusual_port");
  });

  it("converts IDN to punycode and flags it", () => {
    const r = ok("https://bücher.example.com/");
    expect(r.hostname).toBe("xn--bcher-kva.example.com");
    expect(r.flags).toEqual(expect.arrayContaining(["idn", "punycode"]));
  });

  it("canonicalizes obfuscated IPv4 forms and flags IP / private ranges", () => {
    const dec = ok("http://2130706433/");
    expect(dec.hostname).toBe("127.0.0.1");
    expect(dec.flags).toEqual(expect.arrayContaining(["ip_address", "private_ip"]));
    expect(ok("http://0x7f.1/").hostname).toBe("127.0.0.1");
    expect(ok("http://[::1]/").flags).toEqual(expect.arrayContaining(["ip_address", "private_ip"]));
    expect(ok("http://203.0.113.5/").flags).toContain("private_ip"); // documentation range
  });

  it("flags percent-encoded host, double encoding, control characters and embedded URLs", () => {
    expect(ok("http://exa%6dple.com/").flags).toContain("percent_encoded_host");
    expect(ok("http://example.com/a%252e%252e/b").flags).toContain("double_encoded");
    expect(ok("http://example.com/a%00b").flags).toContain("encoded_control_char");
    expect(ok("http://example.com/r?u=http%3A%2F%2Fother.example.org").flags).toContain("embedded_url_in_query");
  });

  it("removes invisible characters inside the candidate", () => {
    expect(ok("http://exam​ple.com/").hostname).toBe("example.com");
  });

  it("handles trailing dot hosts and very long URLs", () => {
    const r = ok("http://example.com./x");
    expect(r.flags).toContain("trailing_dot_host");
    expect(r.hostname).toBe("example.com");
    expect(ok("http://example.com/" + "a".repeat(600)).flags).toContain("very_long_url");
  });

  it("does not mark any URL as safe: result has no safety field", () => {
    expect(Object.keys(ok("https://example.com/"))).not.toContain("safe");
  });
});
