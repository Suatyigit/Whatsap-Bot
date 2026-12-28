# API Integration

External API clients are covered by unit tests with mocked HTTP responses (`tests/unit/http-providers.test.ts`). Confirm current API versions, quotas, and terms of service against official vendor documentation before production deployment.

## Google Safe Browsing (Optional — Enabled via `GOOGLE_SAFE_BROWSING_API_KEY`)

- **Implementation:** Lookup API v4 `POST https://safebrowsing.googleapis.com/v4/threatMatches:find?key=...` (`src/providers/google-safe-browsing.provider.ts`). Checked threat types: `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, `POTENTIALLY_HARMFUL_APPLICATION`.
- **Pre-production checklist:** Confirm Lookup API v4 availability (or migration timeline to Safe Browsing API v5), API key restrictions, project quota, and acceptable-use terms for educational institutions.
- **Classification semantics:**
  - Threat match => `malicious` (`high` confidence).
  - Empty match response `{}` => `safe` (`medium` confidence; structural hard flags in `threat-classifier.ts` still override to `SUSPICIOUS`).
  - HTTP error, network failure, timeout, or invalid payload => errored provider result (never treated as `SAFE`).
  - Client-side sliding-window limit: 60 requests/minute by default.
- **Privacy:** Normalized URLs under inspection are transmitted to Google when a key is configured.

## VirusTotal (Optional — Disabled by Default: `VIRUSTOTAL_ENABLED=true` + `VIRUSTOTAL_API_KEY`)

- **Implementation:** API v3 URL report lookup `GET https://www.virustotal.com/api/v3/urls/{unpadded-base64url(url)}` authenticated via `x-apikey` (`src/providers/virustotal.provider.ts`).
- **Read-only lookup:** The client **only queries existing reports** and **never submits URLs for new scanning** (`POST /urls` is not used). Unseen URLs return HTTP `404` => `unknown` / `no_evidence` (not an error, and not `safe`).
- **Classification semantics:** `malicious >= 3` => `malicious`; `1`–`2` => `suspicious`; `last_analysis_date` is preserved as the evidence timestamp so stale reports (> 24 h) do not count as fresh `SAFE` evidence.
- **Pre-production checklist:** Confirm free-tier vs. commercial terms and rate limits (client limiter defaults to 4 requests/minute). Because the lookup identifier is base64url-encoded, querying still discloses the URL to VirusTotal; keep disabled until a privacy assessment is completed.

## Local Intelligence (Always Active)

Combines the in-process domain blocklist, previously recorded `malicious` URL hashes in `security_events`, and administrator-managed domain tables in SQLite. Local intelligence returns `malicious` or `unknown` — never `safe`.

## WhatsApp Web (`whatsapp-web.js` + `qrcode-terminal`, Unofficial)

- **Packages:** `whatsapp-web.js` (`^1.34.7`) and `qrcode-terminal` (`^0.12.0`), isolated inside `src/whatsapp/wwebjs-adapter.ts` and `src/index.ts`.
- **Capabilities & compatibility shims:**
  - Renders first-time login QR codes directly on `stderr` in the terminal.
  - Reconstructs missing `_serialized` message keys (`extractMessageId` / `ensureIdShim`), reads group participant/admin roles directly from in-memory group metadata with library fallback (`fetchParticipants`), retries message revocation with explicit `Admin`/`Sender` type when needed (`revokeWithExplicitType`), and polls post-delete read-back (`10 x 500 ms`) before reporting `confirmed`.
  - Supports live session logout, directory cleanup (`WHATSAPP_SESSION_PATH` and `.wwebjs_cache`), and immediate client re-initialization (`resetSession`) triggered from the local control panel (`127.0.0.1`).
- **Operational risk:** Because `whatsapp-web.js` automates WhatsApp Web unofficially, upstream WhatsApp Web updates can alter internal page structures and automated accounts carry restriction risk. Always run with a dedicated bot phone number and validate upgrades in a private test group ([THREAT_MODEL.md](THREAT_MODEL.md)).

## Required Credentials Summary

| Credential | Requirement | Configuration |
| --- | --- | --- |
| Dedicated WhatsApp account (QR scan) | Required for live operation | Session persisted in `WHATSAPP_SESSION_PATH` |
| Google Safe Browsing API key | Recommended (required for positive `SAFE` verdicts unless another provider is added) | `.env` -> `GOOGLE_SAFE_BROWSING_API_KEY` |
| VirusTotal API key | Optional (opt-in, off by default) | `.env` -> `VIRUSTOTAL_ENABLED=true`, `VIRUSTOTAL_API_KEY` |
