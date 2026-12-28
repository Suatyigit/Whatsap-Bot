import { describe, expect, it } from "vitest";
import { extractUrls } from "../../src/security/url-extractor.js";

const raws = (text: string) => extractUrls(text).map((u) => u.raw);

describe("url-extractor", () => {
  it("returns nothing for normal text and ordinary punctuation", () => {
    expect(raws("Yarin sinav var, hazir misiniz? e.g. saat 10.30'da. Not: file.txt ve notes.md")).toEqual([]);
    expect(raws("")).toEqual([]);
  });

  it("extracts http and https URLs", () => {
    expect(raws("bak https://example.com/a?b=1 ve http://example.org")).toEqual([
      "https://example.com/a?b=1",
      "http://example.org",
    ]);
  });

  it("extracts www and scheme-less domains, including multi-label TLDs", () => {
    const out = extractUrls("www.example.com ve example.com/login ve ogrenci.example.edu.tr");
    expect(out.map((u) => u.kind)).toEqual(["www", "bare_domain", "bare_domain"]);
    expect(out[2]?.raw).toBe("ogrenci.example.edu.tr");
  });

  it("finds URLs inside sentences and strips trailing punctuation", () => {
    expect(raws("Linke gir (https://example.com/x). Sonra www.example.org!")).toEqual([
      "https://example.com/x",
      "www.example.org",
    ]);
  });

  it("keeps balanced parentheses inside a URL", () => {
    expect(raws("https://example.com/a_(b)")).toEqual(["https://example.com/a_(b)"]);
  });

  it("extracts multiple URLs from one message (caption style)", () => {
    expect(raws("Burs basvuru:\nexample.com/burs\nhttp://example.org/form\nwww.example.net")).toHaveLength(3);
  });

  it("extracts IDN and punycode hosts", () => {
    expect(raws("https://xn--bcher-kva.example.com ve bücher.example.com")).toEqual([
      "https://xn--bcher-kva.example.com",
      "bücher.example.com",
    ]);
  });

  it("extracts IPv4 and IPv6 URLs, ignores invalid octets", () => {
    expect(raws("http://192.168.1.10:8080/x ve 10.0.0.1/a ve http://[::1]/z")).toEqual([
      "http://192.168.1.10:8080/x",
      "10.0.0.1/a",
      "http://[::1]/z",
    ]);
    expect(raws("versiyon 999.1.1.1 yayinda")).toEqual([]);
  });

  it("does not treat emails as URLs", () => {
    expect(raws("yaz: ali@example.com")).toEqual([]);
  });

  it("detects obfuscated URLs and marks them", () => {
    const out = extractUrls("hxxps://example[.]com/login ve example(dot)org");
    const deob = out.filter((u) => u.obfuscated).map((u) => u.raw);
    expect(deob).toContain("https://example.com/login");
    expect(deob).toContain("example.org");
  });

  it("sees through zero-width characters and ideographic dots", () => {
    const out = extractUrls("exam​ple。com/giris");
    expect(out.map((u) => u.raw)).toContain("example.com/giris");
    expect(out.every((u) => u.obfuscated)).toBe(true);
  });

  it("removes duplicates", () => {
    expect(raws("example.com example.com EXAMPLE.com")).toHaveLength(1);
  });

  it("extracts shorteners", () => {
    expect(raws("bit.ly/abc123 https://t.co/xyz")).toEqual(["bit.ly/abc123", "https://t.co/xyz"]);
  });
});
