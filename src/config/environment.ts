import { z } from "zod";
import { SECURITY_MODES } from "./security-policy.js";

const boolFromString = z
  .enum(["true", "false", "1", "0"])
  .transform((v) => v === "true" || v === "1");

const emptyToUndefined = (v: unknown) => (typeof v === "string" && v.trim() === "" ? undefined : v);

const EnvSchema = z.object({
  LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),
  DATABASE_PATH: z.string().min(1).default("./data/bot.db"),
  SECURITY_MODE: z.enum(SECURITY_MODES).default("strict"),
  LOG_RETENTION_DAYS: z.coerce.number().int().min(1).max(3650).default(30),
  GOOGLE_SAFE_BROWSING_API_KEY: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  VIRUSTOTAL_ENABLED: z.preprocess(emptyToUndefined, boolFromString.optional()).transform((v) => v ?? false),
  VIRUSTOTAL_API_KEY: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  WHATSAPP_SESSION_PATH: z.string().min(1).default("./.wwebjs_auth"),
  PROVIDER_TIMEOUT_MS: z.coerce.number().int().min(100).max(60000).default(5000),
  REDIRECT_MAX_HOPS: z.coerce.number().int().min(0).max(10).default(5),
  PANEL_ENABLED: z.preprocess(emptyToUndefined, boolFromString.optional()).transform((v) => v ?? true),
  PANEL_PORT: z.coerce.number().int().min(0).max(65535).default(3847),
  CHROME_EXECUTABLE_PATH: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  CHROME_NO_SANDBOX: z.preprocess(emptyToUndefined, boolFromString.optional()).transform((v) => v ?? false),
});

export type AppConfig = z.infer<typeof EnvSchema>;

const SECRET_KEYS = ["GOOGLE_SAFE_BROWSING_API_KEY", "VIRUSTOTAL_API_KEY"] as const;

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

/** Parses environment variables. Throws ConfigError listing invalid keys (never values). */
export function loadConfig(env: Record<string, string | undefined> = process.env): AppConfig {
  const parsed = EnvSchema.safeParse(env);
  if (!parsed.success) {
    const keys = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`);
    throw new ConfigError(`Invalid configuration: ${keys.join("; ")}`);
  }
  const config = parsed.data;
  if (config.VIRUSTOTAL_ENABLED && !config.VIRUSTOTAL_API_KEY) {
    throw new ConfigError("Invalid configuration: VIRUSTOTAL_API_KEY: required when VIRUSTOTAL_ENABLED is true");
  }
  return config;
}

/** Returns a copy safe to print/log: secrets replaced by a marker. */
export function maskConfig(config: AppConfig): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...config };
  for (const key of SECRET_KEYS) {
    if (copy[key] !== undefined) copy[key] = "***";
  }
  return copy;
}

export function describeConfig(config: AppConfig): string {
  return JSON.stringify(maskConfig(config));
}
