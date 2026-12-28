import type { Migration } from "./001_initial.js";

// Lookups that previously scanned whole tables: the known-threat check (runs for every analyzed URL),
// per-group event queries / group cascade deletes, and the hourly cache purge.
export const migration003: Migration = {
  version: 3,
  name: "performance_indexes",
  sql: `
CREATE INDEX idx_security_events_malicious_hash ON security_events(url_hash) WHERE threat_level = 'malicious';
CREATE INDEX idx_security_events_group ON security_events(group_id);
CREATE INDEX idx_provider_cache_expires_at ON provider_cache(expires_at);
`,
};
