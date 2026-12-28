# Changelog

## Unreleased

- **Performance:**
  - Group name and sender lookups run only for commands and messages containing a URL, in parallel, and are limited to 3 seconds.
  - Member links that are certain to be blocked are deleted while the analysis is still running; decisions, alerts, and recorded events are unchanged.
  - Redirect hops are checked in parallel, identical links being analyzed at the same moment share one analysis, and at most 16 URLs of a message are analyzed at once.
  - Only administrators (not every participant) are converted when reading a group's administrator list.
  - SQLite uses write-ahead logging and new indexes (migration `003_performance_indexes`).
- **Reliability:** The bot reconnects by itself after a dropped connection or a browser crash; before, it kept running without protecting the groups. It does not retry when WhatsApp has blocked the account.
- **Privacy:**
  - Deleted records are overwritten on disk; before, sender ids stayed readable inside the database file, even after a data wipe.
  - Links to private or internal addresses are no longer sent to external reputation providers.
- **Fixes:**
  - `SECURITY_MODE` now sets the mode of groups the bot sees for the first time; before, it had no effect.
  - The minimum Node.js version is 22.13 (documented as 22.5, where the bot could not start); `kurulum.bat` checks it.
  - A long message such as `http://x))))...` could block the bot for over 10 seconds.
  - A group's stored name is no longer cleared when the name is unavailable.
- **Dependencies:** `ws` 8.23.4 and `cross-spawn` 7.1.2 (security updates). `whatsapp-web.js` stays at 1.34.7: 1.34.8 rewrites the login code this adapter hooks into and needs a live test first. Tests run on Vitest 5 (development only).
- "Message ignored" lines are written only when `LOG_LEVEL=debug`.

## 0.1.0 (2026)

- **Core Security & Moderation:**
  - URL de-obfuscation, extraction, normalization, and structural/homograph hostname validation (`src/security/`).
  - SSRF-guarded, IP-pinned hop-by-hop redirect analyzer (`src/security/redirect-analyzer.ts`, `src/security/node-network.ts`).
  - Local intelligence, Google Safe Browsing Lookup v4 provider, and opt-in read-only VirusTotal v3 provider with sliding-window rate limiting (`src/providers/`).
  - Fail-closed threat classifier, strict moderation policy engine (with optional administrator-managed member-allowed domain list), and verified-deletion moderation engine (`src/core/`).
- **WhatsApp Integration & Notifications:**
  - Isolated `WhatsAppAdapter` contract and `WwebjsAdapter` implementation with WhatsApp Web compatibility shims, read-back deletion verification, terminal QR rendering (`qrcode-terminal`), and live session reset (`src/whatsapp/`).
  - Non-clickable group and administrator security notifications with sanitized sender identity lines in administrator DMs (`src/notifications/`).
- **Administration, Persistence & Local Control Panel:**
  - Group administrator DM commands (`/status`, `/security`, `/allow-domain`, `/remove-domain`, `/allow-member-domain`, `/remove-member-domain`, `/member-domains`, `/events`, `/group-info`, `/reload`) and hourly data retention (`src/admin/`).
  - SQLite persistence via `node:sqlite` with schema migrations and transactional user-data wipe (`src/database/`).
  - Loopback-only (`127.0.0.1`) Turkish control panel (`src/panel/control-panel.ts`) for live status monitoring, registered user/session data deletion, and instant new terminal QR generation.
  - One-step Windows installer and launcher (`kurulum.bat`) and MIT License (`LICENSE`).
