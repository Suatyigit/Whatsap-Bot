import { createRequire } from "node:module";
import type { DatabaseSync as DatabaseSyncType } from "node:sqlite";
import { migration001, type Migration } from "./migrations/001_initial.js";
import { migration002 } from "./migrations/002_member_allowed_domains.js";
import { migration003 } from "./migrations/003_performance_indexes.js";

// Loaded via require: Vite/Vitest strip the `node:` prefix from static imports of
// node:sqlite (a prefix-only builtin), which breaks resolution under test.
const nodeRequire = createRequire(import.meta.url);
const { DatabaseSync } = nodeRequire("node:sqlite") as typeof import("node:sqlite");

export type Db = DatabaseSyncType;

export const MIGRATIONS: readonly Migration[] = [migration001, migration002, migration003];

export function runMigrations(db: Db, migrations: readonly Migration[] = MIGRATIONS): number[] {
  db.exec(
    "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)",
  );
  const rows = db.prepare("SELECT version FROM schema_migrations").all() as Array<{ version: number }>;
  const applied = new Set(rows.map((r) => r.version));
  const ran: number[] = [];
  const ordered = [...migrations].sort((a, b) => a.version - b.version);
  for (const m of ordered) {
    if (applied.has(m.version)) continue;
    db.exec("BEGIN");
    try {
      db.exec(m.sql);
      db.prepare("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)").run(
        m.version,
        m.name,
        new Date().toISOString(),
      );
      db.exec("COMMIT");
      ran.push(m.version);
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }
  }
  return ran;
}

/** Opens a SQLite database (":memory:" supported), enables foreign keys, applies migrations. */
export function openDatabase(path: string): Db {
  const db = new DatabaseSync(path);
  // secure_delete: overwrite deleted rows (sender ids, group names) instead of leaving them readable in the file.
  db.exec("PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON");
  try {
    // WAL + NORMAL: no fsync per statement (writes are synchronous and block the event loop). A power cut may
    // lose the last few records but cannot corrupt the file. ":memory:" databases ignore this.
    db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL");
  } catch {
    // Only an optimization: the file may be briefly locked; the default journal mode works too.
  }
  runMigrations(db);
  return db;
}
