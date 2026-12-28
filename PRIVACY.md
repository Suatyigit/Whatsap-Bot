# Privacy and Data Retention

## What Is Stored (SQLite, `DATABASE_PATH`)

| Data | Table | Purpose |
| --- | --- | --- |
| SHA-256 hash of the normalized URL, hostname, threat level/category, moderation action, deletion status, timestamp, **sender id** | `security_events` | Moderation event log and repeat-threat detection |
| Group id, group name, security mode, enabled flag | `groups` | Per-group moderation configuration |
| Trusted domains, approving admin id, timestamps | `trusted_domains` | Administrator-managed per-domain trust |
| Member-allowed domains, approving admin id, timestamp | `member_allowed_domains` | Administrator-managed member domain exceptions |
| URL hash, provider name, classification, timestamps | `provider_cache` | Short-lived cache to avoid redundant provider queries (`safe`: 1 h, other: 6 h) |
| Action, target, actor id, timestamp | `audit_log` | Accountability trail for policy/domain changes, unauthorized commands, notification errors, retention, and panel resets |

## Ephemeral Data (In-Memory Only, Never Stored in SQLite or Logs)

- **Sender display name and phone number in administrator DM alerts:** When a message containing a link triggers an administrator notification, the WhatsApp adapter performs a best-effort lookup (`resolveSender`, 3 s timeout) before deleting the message. If available:
  - The sanitized display name (`safeDisplayName`, stripped of control characters and hidden completely if it resembles a link/domain) and phone digits (`Sender name`, `Sender number`) are included **exclusively in direct-message alerts sent to group administrators** so moderators can identify repeat or impersonating senders.
  - Display names and phone numbers are **never** included in group-wide alerts, **never** written to structured logs, and **never** persisted in SQLite (`tests/unit/formatters.test.ts`).
- **Masked account status in the local control panel:** When connected, the local panel (`127.0.0.1`) displays only a masked representation of the linked WhatsApp number (such as `+15****23`), never the full phone number or session credentials.

## What Is NOT Stored

- **Full URLs (paths, query strings, fragments, tokens):** Neither SQLite nor structured logs store full URLs. The logger automatically redacts URLs to `[url-redacted:<host>]` (`tests/unit/logger.test.ts`, `tests/integration/app.test.ts`).
- **Chat message text or conversation history:** Messages without URLs are ignored immediately without logging or database writes.
- **API keys or QR login payloads:** Secrets are loaded from environment variables, masked in diagnostic output, and excluded from logs.

## Data Retention and User Data Deletion

- **Automatic retention:** `security_events` older than `LOG_RETENTION_DAYS` (default `30`, valid range `1`–`3650`) and expired `provider_cache` rows are purged automatically at startup and every hour thereafter.
- **Audit trail retention:** `audit_log` is not automatically purged by the hourly timer so administrative changes remain auditable. It can be cleared manually or via the local control panel wipe action.
- **Group-level event clearing:** Group administrators can run `/events clear confirm` to delete recorded `security_events` for their group.
- **Complete registered user & session wipe (Local Control Panel):** Clicking **"Kayıtlı Kişinin Verilerini Sil ve Yeni QR Oluştur"** on `http://127.0.0.1:<PANEL_PORT>`:
  1. Logs out and closes the active WhatsApp Web client.
  2. Permanently deletes local session and cache directories (`WHATSAPP_SESSION_PATH` and `.wwebjs_cache`).
  3. When database clearing is enabled (default), deletes all rows in `security_events`, `administrators`, `groups`, `audit_log`, and `provider_cache` in a single transaction, and either anonymizes `approved_by` (`'redacted'`) on domain lists or clears domain lists completely if selected.

## Third-Party Disclosures

- **Google Safe Browsing:** When `GOOGLE_SAFE_BROWSING_API_KEY` is configured, normalized URLs under inspection are sent to Google Safe Browsing Lookup API v4. Review Google's terms and privacy policy before enabling.
- **VirusTotal:** Disabled by default (`VIRUSTOTAL_ENABLED=false`). When enabled, the bot performs read-only report lookups (`GET /api/v3/urls/{id}`) and never submits new URLs (`POST /urls`); however, because the lookup identifier is base64url-encoded, querying still discloses the URL to VirusTotal.
- **Destination servers (redirect analysis):** Hop-by-hop redirect resolution sends `HEAD` (or fallback `GET` without reading the body) requests without cookies from the bot host's IP address to public `http`/`https` destinations. Private, loopback, link-local, and reserved IP ranges are blocked.
- **WhatsApp:** Group messages are received via an unofficial WhatsApp Web client. Inform group participants that shared links are automatically scanned for phishing and malware.
