import type { Migration } from "./001_initial.js";

// Optional exception to "members may not share links" (see SECURITY_POLICY.md): domains that group
// MEMBERS may link to, but only while the URL is also verified SAFE. Managed by administrators with
// /allow-member-domain and /remove-member-domain. The table starts EMPTY, so strict behavior is unchanged
// until an administrator adds an entry. Global (no group column), like trusted_domains.
export const migration002: Migration = {
  version: 2,
  name: "member_allowed_domains",
  sql: `
CREATE TABLE member_allowed_domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL UNIQUE,
  approved_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);
`,
};
