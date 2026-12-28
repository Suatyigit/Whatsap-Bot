import { describe, expect, it } from "vitest";
import { ConfigError, describeConfig, loadConfig } from "../../src/config/environment.js";

describe("loadConfig", () => {
  it("applies strict defaults and keeps VirusTotal off", () => {
    const c = loadConfig({});
    expect(c.SECURITY_MODE).toBe("strict");
    expect(c.VIRUSTOTAL_ENABLED).toBe(false);
    expect(c.LOG_RETENTION_DAYS).toBe(30);
    expect(c.PANEL_ENABLED).toBe(true);
    expect(c.PANEL_PORT).toBe(3847);
  });

  it("rejects invalid values with an explicit error", () => {
    expect(() => loadConfig({ SECURITY_MODE: "lax" })).toThrow(ConfigError);
    expect(() => loadConfig({ LOG_RETENTION_DAYS: "-1" })).toThrow(ConfigError);
  });

  it("requires a key when VirusTotal is enabled", () => {
    expect(() => loadConfig({ VIRUSTOTAL_ENABLED: "true" })).toThrow(ConfigError);
  });

  it("masks API keys in string output", () => {
    const c = loadConfig({ GOOGLE_SAFE_BROWSING_API_KEY: "fake-key-123", VIRUSTOTAL_ENABLED: "true", VIRUSTOTAL_API_KEY: "fake-vt-456" });
    const text = describeConfig(c);
    expect(text).not.toContain("fake-key-123");
    expect(text).not.toContain("fake-vt-456");
    expect(text).toContain("***");
  });
});
