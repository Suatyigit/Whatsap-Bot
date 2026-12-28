import { DELETION_STATUSES, MODERATION_ACTIONS, SECURITY_MODES, THREAT_LEVELS, sqlEnumList } from "../../config/security-policy.js";

export interface Migration {
  version: number;
  name: string;
  sql: string;
}

// NOTE: security_events intentionally has NO full-URL and NO message-text column (privacy).
export const migration001: Migration = {
  version: 1,
  name: "initial",
  sql: `
CREATE TABLE groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  whatsapp_group_id TEXT NOT NULL UNIQUE,
  group_name TEXT NOT NULL DEFAULT '',
  security_mode TEXT NOT NULL DEFAULT 'strict' CHECK (security_mode IN (${sqlEnumList(SECURITY_MODES)})),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created_at TEXT NOT NULL
);

CREATE TABLE administrators (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  whatsapp_user_id TEXT NOT NULL,
  verified_at TEXT NOT NULL,
  UNIQUE (group_id, whatsapp_user_id)
);

CREATE TABLE security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  sender_id TEXT NOT NULL,
  url_hash TEXT NOT NULL,
  normalized_domain TEXT NOT NULL,
  threat_level TEXT NOT NULL CHECK (threat_level IN (${sqlEnumList(THREAT_LEVELS)})),
  threat_category TEXT NOT NULL DEFAULT '',
  moderation_action TEXT NOT NULL CHECK (moderation_action IN (${sqlEnumList(MODERATION_ACTIONS)})),
  deletion_status TEXT NOT NULL CHECK (deletion_status IN (${sqlEnumList(DELETION_STATUSES)})),
  created_at TEXT NOT NULL
);
CREATE INDEX idx_security_events_created_at ON security_events(created_at);

CREATE TABLE trusted_domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL UNIQUE,
  approved_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT
);

CREATE TABLE provider_cache (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  url_hash TEXT NOT NULL,
  provider TEXT NOT NULL,
  classification TEXT NOT NULL CHECK (classification IN (${sqlEnumList(THREAT_LEVELS)})),
  checked_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  UNIQUE (url_hash, provider)
);

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  actor TEXT NOT NULL,
  created_at TEXT NOT NULL
);
`,
};
