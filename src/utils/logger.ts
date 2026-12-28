export type LogLevel = "debug" | "info" | "warn" | "error";

const LEVEL_ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };
const SECRET_FIELD = /(api[-_]?key|token|secret|password|authorization)/i;

const URL_PATTERN = /\b(?:https?:\/\/|www\.)[^\s<>"']+/gi;

/** Replaces every URL in a string with `[url-redacted:<host>]` (host only, no path/query). */
export function redactUrls(text: string): string {
  return text.replace(URL_PATTERN, (match) => {
    const withScheme = /^https?:\/\//i.test(match) ? match : `http://${match}`;
    try {
      return `[url-redacted:${new URL(withScheme).hostname}]`;
    } catch {
      return "[url-redacted]";
    }
  });
}

export function sanitizeValue(value: unknown, depth = 0): unknown {
  if (typeof value === "string") return redactUrls(value);
  if (value instanceof Error) return redactUrls(value.message);
  if (depth > 4 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((v) => sanitizeValue(v, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[k] = SECRET_FIELD.test(k) ? "***" : sanitizeValue(v, depth + 1);
  }
  return out;
}

export type LogSink = (line: string) => void;

export interface Logger {
  debug(msg: string, fields?: Record<string, unknown>): void;
  info(msg: string, fields?: Record<string, unknown>): void;
  warn(msg: string, fields?: Record<string, unknown>): void;
  error(msg: string, fields?: Record<string, unknown>): void;
}

export interface LoggerOptions {
  level?: LogLevel;
  sink?: LogSink;
  now?: () => Date;
}

export function createLogger(options: LoggerOptions = {}): Logger {
  const min = LEVEL_ORDER[options.level ?? "info"];
  const sink: LogSink = options.sink ?? ((line) => process.stdout.write(line + "\n"));
  const now = options.now ?? (() => new Date());

  const emit = (level: LogLevel, msg: string, fields?: Record<string, unknown>): void => {
    if (LEVEL_ORDER[level] < min) return;
    const record = {
      time: now().toISOString(),
      level,
      msg: redactUrls(msg),
      ...((sanitizeValue(fields ?? {}) as Record<string, unknown>) ?? {}),
    };
    sink(JSON.stringify(record));
  };

  return {
    debug: (m, f) => emit("debug", m, f),
    info: (m, f) => emit("info", m, f),
    warn: (m, f) => emit("warn", m, f),
    error: (m, f) => emit("error", m, f),
  };
}
