import { describe, expect, it } from "vitest";
import { APP_NAME } from "../src/index.js";

describe("smoke", () => {
  it("loads the entry module", () => {
    expect(APP_NAME).toBe("school-whatsapp-security-bot");
  });
});
