// Admin command parser tests. Pure functions; sample domains only (never real malicious ones).
import { describe, expect, it } from "vitest";
import {
  MAX_COMMAND_LENGTH,
  checkDomainArgument,
  parseAdminCommand,
} from "../../src/admin/command-parser.js";

describe("parseAdminCommand", () => {
  it("ignores ordinary chat and lone slashes", () => {
    for (const t of ["hello", "see you at 5/6", "", "/", "/ status", "//status", "/5 minutes late", "  status"]) {
      expect(parseAdminCommand(t).kind).toBe("not_command");
    }
  });

  it("parses simple commands case-insensitively with surrounding whitespace", () => {
    expect(parseAdminCommand("/status")).toMatchObject({ kind: "command", command: { name: "status" } });
    expect(parseAdminCommand("  /STATUS  ")).toMatchObject({ kind: "command", command: { name: "status" } });
    expect(parseAdminCommand("/group-info")).toMatchObject({ kind: "command", command: { name: "group-info" } });
    expect(parseAdminCommand("/reload")).toMatchObject({ kind: "command", command: { name: "reload" } });
  });

  it("rejects extra arguments on argument-less commands", () => {
    for (const t of ["/status now", "/group-info x", "/reload please"]) {
      expect(parseAdminCommand(t).kind).toBe("invalid");
    }
  });

  it("/security accepts exactly strict or off", () => {
    expect(parseAdminCommand("/security strict")).toMatchObject({ command: { name: "security", mode: "strict" } });
    expect(parseAdminCommand("/security OFF")).toMatchObject({ command: { name: "security", mode: "off" } });
    for (const t of ["/security", "/security loose", "/security strict off", "/security on"]) {
      expect(parseAdminCommand(t).kind).toBe("invalid");
    }
  });

  it("/events takes an optional bounded number and a confirmed clear", () => {
    expect(parseAdminCommand("/events")).toMatchObject({ command: { name: "events", limit: 10 } });
    expect(parseAdminCommand("/events 25")).toMatchObject({ command: { name: "events", limit: 25 } });
    expect(parseAdminCommand("/events clear")).toMatchObject({ command: { name: "events-clear", confirmed: false } });
    expect(parseAdminCommand("/events clear confirm")).toMatchObject({ command: { name: "events-clear", confirmed: true } });
    for (const t of ["/events 0", "/events 51", "/events -1", "/events 1.5", "/events abc", "/events 1 2", "/events clear now", "/events 99999"]) {
      expect(parseAdminCommand(t).kind, t).toBe("invalid");
    }
  });

  it("unknown commands are reported as unknown", () => {
    expect(parseAdminCommand("/ban someone")).toEqual({ kind: "unknown", name: "ban" });
  });

  it("over-long input is not treated as a command", () => {
    expect(parseAdminCommand("/status " + "a".repeat(MAX_COMMAND_LENGTH)).kind).toBe("not_command");
  });

  it("/allow-domain normalizes a valid domain and requires exactly one argument", () => {
    expect(parseAdminCommand("/allow-domain School.Example.EDU.")).toMatchObject({
      command: { name: "allow-domain", domain: "school.example.edu" },
    });
    expect(parseAdminCommand("/allow-domain").kind).toBe("invalid");
    expect(parseAdminCommand("/allow-domain a.example b.example").kind).toBe("invalid");
    expect(parseAdminCommand("/remove-domain school.example")).toMatchObject({
      command: { name: "remove-domain", domain: "school.example" },
    });
  });
});

describe("checkDomainArgument (add)", () => {
  const rejected: Array<[string, string]> = [
    ["URL with scheme", "https://school.example"],
    ["URL with path", "school.example/login"],
    ["port", "school.example:8080"],
    ["userinfo", "user@school.example"],
    ["userinfo trick", "school.example@evil.example"],
    ["query", "school.example?x=1"],
    ["IPv4", "203.0.113.5"],
    ["private IPv4", "192.168.1.10"],
    ["IPv6", "[2001:db8::1]"],
    ["single-label internal host", "intranet"],
    ["localhost", "localhost"],
    [".local host", "printer.local"],
    ["punycode", "xn--pple-43d.example"],
    ["Cyrillic homograph", "аpple.example"],
    ["wildcard", "*.school.example"],
    ["underscore", "my_school.example"],
    ["leading hyphen label", "-bad.example"],
    ["shortener", "bit.ly"],
    ["empty label", "a..example"],
    ["space", "a b.example"],
  ];
  for (const [label, value] of rejected) {
    it(`rejects ${label}`, () => {
      expect(checkDomainArgument(value, "add").ok, value).toBe(false);
    });
  }

  it("accepts a plain domain and warns on an abused TLD", () => {
    expect(checkDomainArgument("school.example.edu", "add")).toEqual({ ok: true, domain: "school.example.edu", warnings: [] });
    const r = checkDomainArgument("school.xyz", "add");
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.warnings.length).toBeGreaterThan(0);
  });
});

describe("checkDomainArgument (remove)", () => {
  it("checks syntax only, so odd stored entries can still be removed", () => {
    expect(checkDomainArgument("xn--pple-43d.example", "remove")).toMatchObject({ ok: true });
    expect(checkDomainArgument("bit.ly", "remove")).toMatchObject({ ok: true });
    expect(checkDomainArgument("https://x.example", "remove").ok).toBe(false);
    expect(checkDomainArgument("a b", "remove").ok).toBe(false);
  });
});
