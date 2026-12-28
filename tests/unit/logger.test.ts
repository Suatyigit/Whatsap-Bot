import { describe, expect, it } from "vitest";
import { createLogger, redactUrls } from "../../src/utils/logger.js";

describe("logger", () => {
  it("redactUrls keeps only the host", () => {
    const out = redactUrls("see http://x.example.test/a?b=1 and www.example.invalid/path");
    expect(out).toContain("[url-redacted:x.example.test]");
    expect(out).toContain("[url-redacted:www.example.invalid]");
    expect(out).not.toContain("/a?b=1");
  });

  it("masks full URLs and secret fields in emitted lines", () => {
    const lines: string[] = [];
    const log = createLogger({ level: "debug", sink: (l) => lines.push(l) });
    log.info("blocked http://example.test/login?id=9", { apiKey: "fake-secret", nested: { u: "https://example.test/x" } });
    const line = lines[0] ?? "";
    expect(line).not.toContain("/login?id=9");
    expect(line).not.toContain("fake-secret");
    expect(line).not.toContain("https://example.test/x");
    expect(JSON.parse(line).level).toBe("info");
  });

  it("respects level filtering", () => {
    const lines: string[] = [];
    const log = createLogger({ level: "warn", sink: (l) => lines.push(l) });
    log.info("hidden");
    log.error("shown");
    expect(lines).toHaveLength(1);
  });
});
