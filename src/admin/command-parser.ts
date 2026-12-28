// Admin command parser. Pure and side-effect free: it only turns text into a
// typed command or a rejection. Authorization is NOT decided here (see admin-commands.ts).
//
// Input is validated with Zod (total length, per-command arguments). Anything that does not look like a
// command ("/" followed by a letter) is "not_command" so that ordinary chat is never touched.
import { z } from "zod";
import { SECURITY_MODES, type SecurityMode } from "../config/security-policy.js";
import { analyzeHostname, type DomainFlag } from "../security/domain-validator.js";

/** Commands longer than this are not treated as commands at all (bounds work done on untrusted text). */
export const MAX_COMMAND_LENGTH = 300;
export const DEFAULT_EVENTS_LIMIT = 10;
export const MAX_EVENTS_LIMIT = 50;

export const COMMAND_NAMES = [
  "status",
  "security",
  "allow-domain",
  "remove-domain",
  "allow-member-domain",
  "remove-member-domain",
  "member-domains",
  "events",
  "group-info",
  "reload",
] as const;
export type CommandName = (typeof COMMAND_NAMES)[number];

export const USAGE: Readonly<Record<CommandName, string>> = {
  status: "/status",
  security: "/security strict|off",
  "allow-domain": "/allow-domain <domain>   (bare domain, e.g. school.example)",
  "remove-domain": "/remove-domain <domain>",
  "allow-member-domain": "/allow-member-domain <domain>   (members may share links to it if verified safe, e.g. youtube.com)",
  "remove-member-domain": "/remove-member-domain <domain>",
  "member-domains": "/member-domains   (list the domains members may share)",
  events: "/events [1-50]   or   /events clear confirm",
  "group-info": "/group-info",
  reload: "/reload",
};

export type AdminCommand =
  | { name: "status" }
  | { name: "security"; mode: SecurityMode }
  | { name: "allow-domain"; domain: string; warnings: string[] }
  | { name: "remove-domain"; domain: string }
  | { name: "allow-member-domain"; domain: string; warnings: string[] }
  | { name: "remove-member-domain"; domain: string }
  | { name: "member-domains" }
  | { name: "events"; limit: number }
  | { name: "events-clear"; confirmed: boolean }
  | { name: "group-info" }
  | { name: "reload" };

export type ParsedCommand =
  | { kind: "not_command" }
  | { kind: "unknown"; name: string }
  | { kind: "invalid"; name: CommandName; usage: string; reason: string }
  | { kind: "command"; name: CommandName; command: AdminCommand };

export type DomainCheck = { ok: true; domain: string; warnings: string[] } | { ok: false; reason: string };

// Flags that make a hostname unacceptable as a trusted-domain entry. Policy decision: punycode/IDN and
// homograph-flagged names are REJECTED (not merely warned about): a trusted entry is the one place where
// a lookalike must never slip in. Admins who really need an IDN school domain must handle it out of band.
const REJECTED_FLAGS: ReadonlySet<DomainFlag> = new Set<DomainFlag>([
  "ip_address",
  "private_ip",
  "internal_hostname",
  "punycode",
  "invalid_punycode",
  "idn",
  "mixed_script",
  "homograph_confusable",
  "invalid_length",
  "url_shortener",
]);

const DOMAIN_SYNTAX = /^[a-z0-9-]+(\.[a-z0-9-]+)*$/;

/**
 * Validates the argument of /allow-domain (mode "add") or /remove-domain (mode "remove").
 * Accepts only a bare ASCII domain name: no scheme, path, query, port, user info, IP, internal host or wildcard.
 * "remove" checks syntax only, so a mistaken entry can always be removed.
 */
export function checkDomainArgument(raw: string, mode: "add" | "remove"): DomainCheck {
  let s = raw.trim().toLowerCase();
  if (s.endsWith(".")) s = s.slice(0, -1);
  if (s === "") return { ok: false, reason: "domain is empty" };
  if (/\s/.test(s)) return { ok: false, reason: "domain must not contain spaces" };
  if (/[/\\?#@:]/.test(s)) {
    return { ok: false, reason: "give a bare domain only (no http://, path, port or user info; no IP addresses)" };
  }
  if (/[^\x00-\x7f]/.test(s)) return { ok: false, reason: "non-ASCII (IDN) domains are not accepted" };
  if (!DOMAIN_SYNTAX.test(s)) return { ok: false, reason: "domain contains invalid characters (wildcards are not supported)" };
  const labels = s.split(".");
  if (s.length > 253 || labels.some((l) => l.length > 63 || l.startsWith("-") || l.endsWith("-"))) {
    return { ok: false, reason: "domain is malformed" };
  }
  if (mode === "remove") return { ok: true, domain: s, warnings: [] };

  const analysis = analyzeHostname(s);
  const rejected = analysis.flags.filter((f) => REJECTED_FLAGS.has(f));
  if (rejected.length > 0) return { ok: false, reason: `domain rejected (${rejected.join(", ")})` };

  const warnings: string[] = [];
  if (analysis.flags.includes("suspicious_tld")) warnings.push("this top-level domain is frequently abused");
  if (analysis.flags.includes("misleading_subdomain") || analysis.flags.includes("many_subdomains")) {
    warnings.push("this name looks like a deep or imitating subdomain; consider trusting the registrable domain instead");
  }
  return { ok: true, domain: s, warnings };
}

const InputSchema = z.string().max(MAX_COMMAND_LENGTH);
const SecurityArgs = z.tuple([z.enum(SECURITY_MODES)]);
const LimitArg = z
  .string()
  .regex(/^\d{1,3}$/)
  .transform(Number)
  .pipe(z.number().int().min(1).max(MAX_EVENTS_LIMIT));

function isCommandName(name: string): name is CommandName {
  return (COMMAND_NAMES as readonly string[]).includes(name);
}

export function parseAdminCommand(text: string): ParsedCommand {
  const lengthOk = InputSchema.safeParse(text);
  if (!lengthOk.success) return { kind: "not_command" };

  const match = /^\s*\/([a-z][a-z-]*)(?:\s+([\s\S]*))?$/i.exec(text);
  if (!match) return { kind: "not_command" };
  const name = match[1]!.toLowerCase();
  const args = (match[2] ?? "").split(/\s+/).filter((a) => a !== "");

  if (!isCommandName(name)) return { kind: "unknown", name };

  const invalid = (reason: string): ParsedCommand => ({ kind: "invalid", name, usage: USAGE[name], reason });
  const ok = (command: AdminCommand): ParsedCommand => ({ kind: "command", name, command });

  switch (name) {
    case "status":
    case "group-info":
    case "member-domains":
    case "reload":
      return args.length === 0 ? ok({ name }) : invalid("this command takes no arguments");

    case "security": {
      const parsed = SecurityArgs.safeParse(args.map((a) => a.toLowerCase()));
      return parsed.success ? ok({ name, mode: parsed.data[0] }) : invalid("expected exactly one of: strict, off");
    }

    case "allow-domain":
    case "remove-domain": {
      if (args.length !== 1) return invalid("expected exactly one domain");
      const check = checkDomainArgument(args[0]!, name === "allow-domain" ? "add" : "remove");
      if (!check.ok) return invalid(check.reason);
      return name === "allow-domain"
        ? ok({ name, domain: check.domain, warnings: check.warnings })
        : ok({ name, domain: check.domain });
    }

    case "allow-member-domain":
    case "remove-member-domain": {
      if (args.length !== 1) return invalid("expected exactly one domain");
      const check = checkDomainArgument(args[0]!, name === "allow-member-domain" ? "add" : "remove");
      if (!check.ok) return invalid(check.reason);
      return name === "allow-member-domain"
        ? ok({ name, domain: check.domain, warnings: check.warnings })
        : ok({ name, domain: check.domain });
    }

    case "events": {
      if (args.length === 0) return ok({ name, limit: DEFAULT_EVENTS_LIMIT });
      if (args[0]!.toLowerCase() === "clear") {
        if (args.length === 1) return ok({ name: "events-clear", confirmed: false });
        if (args.length === 2 && args[1]!.toLowerCase() === "confirm") return ok({ name: "events-clear", confirmed: true });
        return invalid("expected: /events clear confirm");
      }
      if (args.length > 1) return invalid("expected at most one number");
      const limit = LimitArg.safeParse(args[0]);
      return limit.success ? ok({ name, limit: limit.data }) : invalid(`number must be between 1 and ${MAX_EVENTS_LIMIT}`);
    }
  }
}
