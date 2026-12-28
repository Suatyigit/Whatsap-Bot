import { describe, expect, it } from "vitest";
import {
  formatAdminAlert,
  formatAdminDeletionFailure,
  formatGroupAlert,
  safeDisplayName,
  type AlertInfo,
} from "../../src/notifications/formatters.js";

const base: AlertInfo = {
  senderRole: "member",
  level: "unknown",
  reason: "member_url_not_allowed",
  deletion: "confirmed",
};

describe("sender identity in notifications", () => {
  const withWho: AlertInfo = { ...base, senderName: "Sample Member", senderPhone: "15550100123" };

  it("adds name and number to administrator messages", () => {
    for (const text of [formatAdminAlert(withWho), formatAdminDeletionFailure({ ...withWho, deletion: "failed" })]) {
      expect(text).toContain("Sender name: Sample Member");
      expect(text).toContain("Sender number: +15550100123");
    }
  });

  it("never puts name or number in the group message", () => {
    const text = formatGroupAlert(withWho);
    expect(text).not.toContain("Sample Member");
    expect(text).not.toContain("15550100123");
  });

  it("omits the lines when nothing was resolved", () => {
    const text = formatAdminAlert(base);
    expect(text).not.toContain("Sender name");
    expect(text).not.toContain("Sender number");
  });

  it("ignores a malformed phone value", () => {
    expect(formatAdminAlert({ ...base, senderPhone: "12ab" })).not.toContain("Sender number");
  });
});

describe("safeDisplayName", () => {
  it("hides names that contain a link or domain", () => {
    expect(safeDisplayName("visit http://x.example now")).toContain("hidden");
    expect(safeDisplayName("www.example.com")).toContain("hidden");
    expect(safeDisplayName("promo.example")).toContain("hidden");
  });

  it("strips control and zero-width characters and collapses whitespace", () => {
    expect(safeDisplayName("T\u200best\nUser\t Name")).toBe("T est User Name");
  });

  it("caps the length and handles empty input", () => {
    expect(safeDisplayName("x".repeat(100))!.length).toBeLessThanOrEqual(43);
    expect(safeDisplayName("   ")).toBeUndefined();
    expect(safeDisplayName(undefined)).toBeUndefined();
  });
});
