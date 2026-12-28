import { describe, expect, it } from "vitest";
import {
  analyzeHostname,
  getRegistrableDomain,
  isPrivateOrReservedIp,
} from "../../src/security/domain-validator.js";

describe("domain-validator", () => {
  it("plain domain has no flags", () => {
    const a = analyzeHostname("www.example.com");
    expect(a.flags).toEqual([]);
    expect(a.registrableDomain).toBe("example.com");
  });

  it("registrable domain handles multi-label suffixes", () => {
    expect(getRegistrableDomain("ogrenci.example.edu.tr")).toBe("example.edu.tr");
    expect(getRegistrableDomain("a.b.example.co.uk")).toBe("example.co.uk");
    expect(getRegistrableDomain("example.com")).toBe("example.com");
  });

  it("flags punycode and IDN", () => {
    const a = analyzeHostname("xn--bcher-kva.example.com");
    expect(a.flags).toEqual(expect.arrayContaining(["punycode", "idn"]));
    expect(a.unicodeHostname).toBe("bücher.example.com");
  });

  it("flags invalid punycode", () => {
    expect(analyzeHostname("xn--a.example.com").flags).toContain("invalid_punycode");
  });

  it("flags Cyrillic homograph of a Latin word (whole-label lookalike)", () => {
    const host = new URL("http://арре.com/").hostname; // Cyrillic а р р е, looks like "appe"
    const b = analyzeHostname(host);
    expect(b.flags).toEqual(expect.arrayContaining(["punycode", "idn", "homograph_confusable"]));
  });

  it("flags mixed Latin + Cyrillic in one label", () => {
    const host = new URL("http://gоogle.com/").hostname; // Cyrillic о inside "google"
    const a = analyzeHostname(host);
    expect(a.flags).toEqual(expect.arrayContaining(["mixed_script", "homograph_confusable"]));
  });

  it("does not flag legitimate Turkish IDN as homograph", () => {
    const host = new URL("http://üniversite.example.com/").hostname;
    const a = analyzeHostname(host);
    expect(a.flags).toContain("idn");
    expect(a.flags).not.toContain("homograph_confusable");
    expect(a.flags).not.toContain("mixed_script");
  });

  it("flags IP addresses and private/reserved ranges", () => {
    expect(analyzeHostname("8.8.8.8").flags).toEqual(["ip_address"]);
    for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1"]) {
      expect(analyzeHostname(ip).flags).toContain("private_ip");
    }
    expect(analyzeHostname("172.32.0.1").flags).not.toContain("private_ip");
  });

  it("classifies IPv6 ranges", () => {
    for (const ip of ["::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "::ffff:7f00:1", "::ffff:10.0.0.1", "2001:db8::1", "ff02::1"]) {
      expect(isPrivateOrReservedIp(ip)).toBe(true);
    }
    expect(isPrivateOrReservedIp("[2606:4700:4700::1111]")).toBe(false);
    expect(isPrivateOrReservedIp("::ffff:8.8.8.8")).toBe(false);
    expect(isPrivateOrReservedIp("not-an-ip:::")).toBe(true);
  });

  it("flags internal hostnames", () => {
    for (const h of ["localhost", "intranet", "printer.local", "db.internal", "a.localhost"]) {
      expect(analyzeHostname(h).flags).toContain("internal_hostname");
    }
  });

  it("flags known shorteners, also with subdomains of registrable form", () => {
    expect(analyzeHostname("bit.ly").flags).toContain("url_shortener");
    expect(analyzeHostname("tinyurl.com").flags).toContain("url_shortener");
    expect(analyzeHostname("t.co").flags).toContain("url_shortener");
    expect(analyzeHostname("example.com").flags).not.toContain("url_shortener");
  });

  it("flags suspicious TLDs", () => {
    expect(analyzeHostname("example.zip").flags).toContain("suspicious_tld");
    expect(analyzeHostname("example.edu.tr").flags).not.toContain("suspicious_tld");
  });

  it("flags misleading subdomains that imitate another domain", () => {
    expect(analyzeHostname("login.example.edu.tr.evil.example.com").flags).toContain("misleading_subdomain");
    expect(analyzeHostname("mail.example.edu.tr").flags).not.toContain("misleading_subdomain");
  });

  it("flags many subdomains", () => {
    expect(analyzeHostname("a.b.c.d.example.com").flags).toContain("many_subdomains");
  });

  it("flags over-long labels", () => {
    expect(analyzeHostname("a".repeat(64) + ".example.com").flags).toContain("invalid_length");
  });
});
