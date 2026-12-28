import { describe, expect, it } from "vitest";
import { MIGRATIONS, openDatabase, runMigrations } from "../../src/database/database.js";

describe("database", () => {
  it("migrations are idempotent", () => {
    const db = openDatabase(":memory:");
    expect(runMigrations(db)).toEqual([]);
    const rows = db.prepare("SELECT version FROM schema_migrations").all();
    expect(rows).toHaveLength(MIGRATIONS.length);
  });

  it("CHECK constraints reject invalid enums", () => {
    const db = openDatabase(":memory:");
    db.prepare("INSERT INTO groups (whatsapp_group_id, created_at) VALUES ('g1', 't')").run();
    const insert = (level: string) =>
      db
        .prepare(
          `INSERT INTO security_events (group_id, sender_id, url_hash, normalized_domain, threat_level,
           moderation_action, deletion_status, created_at) VALUES (1, 's', 'h', 'example.test', ?, 'block', 'received', 't')`,
        )
        .run(level);
    expect(() => insert("bogus")).toThrow();
    expect(() => insert("unknown")).not.toThrow();
  });

  it("security_events has no URL or message text column", () => {
    const db = openDatabase(":memory:");
    const cols = (db.prepare("PRAGMA table_info(security_events)").all() as Array<{ name: string }>).map((c) => c.name);
    expect(cols).toContain("url_hash");
    expect(cols.some((c) => c === "url" || c.includes("message") || c.includes("text"))).toBe(false);
  });
});
