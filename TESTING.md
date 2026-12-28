# Testing

## Automated Test Suite

Run type-checking and unit/integration tests locally:

```bash
npx tsc --noEmit
npm test
```

- `tests/unit/`: Pure domain, URL, classifier, policy, database, formatter, admin-command, HTTP-provider, adapter, and local control-panel tests (`tests/unit/control-panel.test.ts`, `tests/unit/member-allowed-domains.test.ts`, `tests/unit/formatters.test.ts`, etc.).
- `tests/integration/app.test.ts`: End-to-end wired application (`buildApp`) tested with `MockWhatsApp`, mock reputation providers, fake DNS/HTTP transport, and in-memory SQLite.
- `tests/integration/startup.test.ts`: `start()` lifecycle tests (configuration validation, missing WhatsApp module handling, local control panel startup, QR event wiring, and idempotent shutdown).
- **Safety rule:** Tests never contact real external networks or real WhatsApp servers, and use synthetic domains (`*.example`, `*.test`) only. Never place real malicious URLs in test files.

## Security & Moderation Scenario Coverage

Unit = `tests/unit/...`, Integration = `tests/integration/app.test.ts` (describe block in brackets).

| Scenario | Unit Coverage | Integration Coverage |
| --- | --- | --- |
| Normal text message | `moderation-engine`: "ignores normal text" | `[normal messages]` "normal text: untouched" |
| Single URL | `moderation-engine`: member safe-looking URL; `url-extractor` | `[normal messages]` member single URL; member suspicious URL |
| Multiple URLs & captions | `moderation-engine`: "multiple URLs"; `url-extractor` | `[normal messages]` "multiple URLs"; caption URL |
| Member-allowed domain exception | `member-allowed-domains`: policy, redirects, commands | Covered via policy + moderation engine tests |
| Administrator safe URL | `policy-engine`; `moderation-engine` | `[administrator messages]` "admin SAFE URL is allowed" |
| Administrator suspicious URL | `policy-engine`; `moderation-engine` | `[administrator messages]` "admin SUSPICIOUS" |
| Administrator malicious URL | `policy-engine`; `moderation-engine`; `security-engine` | `[administrator messages]` "admin MALICIOUS" |
| Regular member URL | `policy-engine` (matrix); `moderation-engine` | `[normal messages]` member tests |
| URL shortener | `url-extractor`; `domain-validator`; `security-engine`; `moderation-engine` | `[shorteners...]` "URL shortener" |
| Redirect chain & SSRF guard | `redirect-analyzer`; `redirect-engine`; `node-network` | `[shorteners...]` shortener -> malicious; internal hop never contacted |
| Punycode & Unicode homograph | `domain-validator`; `threat-classifier`; `security-engine` | `[shorteners...]` "punycode domain"; "Unicode homograph" |
| IP-based & malformed URLs | `domain-validator`; `url-normalizer`; `threat-classifier` | `[shorteners...]` "IP-based URL"; "malformed URL" |
| Unknown domain / no provider | `security-engine`; `threat-classifier` | `[administrator messages]` "unknown domain"; "no external provider configured" |
| Provider timeout & disagreement | `security-engine`; `moderation-engine`; `http-providers` | `[provider failures]` timeout; hang + safe; throws; disagreement |
| Database failure | `security-engine`; `moderation-engine` | `[failure handling]` events and cache tables dropped |
| Message deletion failure | `moderation-engine`; `wwebjs-adapter` (read-back required) | `[failure handling]` "deletion failure"; "deletion throws" |
| Notification & privacy formatting | `formatters` (admin-only sender identity, link hiding); `moderation-engine` | `[failure handling]` "notification failure ... audited" |
| Unauthorized admin command | `admin-commands`; `command-parser` | `[administrator commands]` member `/security off`; member `/allow-domain` |
| Local control panel & data wipe | `control-panel`: CSRF/Origin/Host guards, session reset, DB user data wipe | `startup.test.ts`: panel lifecycle during `start()` / `stop()` |

## Controlled Integration Test Group Procedure

Before deploying to a real school or university group, validate live WhatsApp behavior in a **private test group containing only dedicated test accounts** (`BOT` as group admin, `ADMIN` as group admin, `MEMBER` as regular participant):

1. **Startup, QR & panel:** Run `kurulum.bat` (or `npm run build && npm start`). Confirm the local control panel opens at `http://127.0.0.1:3847` and the QR code renders cleanly in the terminal. Scan the QR code with the dedicated bot account; restart the process and confirm session persistence without a new QR prompt.
2. **Plain text vs. link reception:** Send plain text from `MEMBER` (ignored, nothing logged). Send `https://example.com` from `MEMBER` (message deleted for everyone; `deletion_confirmed` recorded).
3. **Media caption inspection:** Send an image with a URL caption from `MEMBER` and confirm removal.
4. **Administrator link checks:** With `GOOGLE_SAFE_BROWSING_API_KEY` set, post a benign link (`https://example.com`) from `ADMIN` and confirm it is allowed; test without a key (or with a shortener/TEST-NET IP `http://192.0.2.10`) and confirm removal.
5. **Notifications & sender identity:** Trigger a `SUSPICIOUS` alert (e.g., `http://192.0.2.10`) and verify both the group alert and administrator DMs arrive without clickable URLs, and that sender name/number appear only in the administrator DM.
6. **Deletion failure handling:** Temporarily remove the bot's group-admin role, send a link from `MEMBER`, and verify administrators receive the urgent `NOT removed` DM (`deletion_failed`).
7. **Administrator commands:** Verify `/status`, `/allow-domain`, `/remove-domain`, `/allow-member-domain`, `/member-domains`, `/remove-member-domain`, `/events`, `/events clear confirm`, `/group-info`, and `/security off` -> `/security strict`. Confirm `MEMBER` commands are rejected and audited.
8. **Session & user data wipe button:** In the local control panel (`http://127.0.0.1:3847`), click **"Kayıtlı Kişinin Verilerini Sil ve Yeni QR Oluştur"**, confirm logout + `.wwebjs_auth` removal + SQLite reset, and verify a fresh QR code immediately appears in the terminal.
