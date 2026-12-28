# Development Status

## Current State

- **Build & Type Safety:** Strict TypeScript configuration (`npx tsc --noEmit` and `npm run build` via `tsconfig.build.json`), MIT licensed (`LICENSE`).
- **Core Pipeline:** URL de-obfuscation, extraction, normalization, structural/homograph domain validation, SSRF-guarded hop-by-hop redirect analysis (`node:dns` + IP-pinned `node:http`/`node:https`), local intelligence, Google Safe Browsing v4 client, opt-in VirusTotal v3 lookup client, strict threat classifier, and fail-closed moderation policy engine.
- **Persistence & Privacy:** Built-in `node:sqlite` database with migrations (`001_initial`, `002_member_allowed_domains`, `003_performance_indexes`), automatic startup + hourly retention (`purgeExpired`), URL redaction in structured logs, hash-only URL storage, sanitized sender display name/phone in administrator DMs only, and transactional user-data wipe (`wipeStoredUserData`).
- **WhatsApp Integration (`src/whatsapp/wwebjs-adapter.ts`):**
  - Terminal QR code rendering via `qrcode-terminal` (`stderr` only).
  - Compatibility workarounds for recent WhatsApp Web builds (`whatsapp-web.js` `1.34.7`): fallback message ID reconstruction and prototype getter (`extractMessageId`, `ensureIdShim`), direct in-memory group participant/admin lookup (`fetchAdmins`), explicit `Admin`/`Sender` revoke fallback (`revokeWithExplicitType`), `10 x 500 ms` read-back polling for deletion confirmation, 45 s post-authentication stall diagnostics/retry (`reportReadyStall`), and outgoing `/` command routing (`message_create`).
  - Automatic reconnect with growing delays after a dropped connection or a browser crash (`scheduleReconnect`).
  - Live session logout, safe directory removal (`WHATSAPP_SESSION_PATH` and `.wwebjs_cache`), and automatic client re-initialization (`resetSession`) so a fresh QR code can be generated without restarting the process.
- **Local Control Panel & Launcher:**
  - `src/panel/control-panel.ts`: Loopback-only (`127.0.0.1`) Turkish management UI with `Host`, `Origin`, and cryptographic `X-Panel-Token` protection, live connection status, masked linked-account indicator, **"Kayıtlı Kişinin Verilerini Sil ve Yeni QR Oluştur"** workflow, and event-history clearing.
  - `kurulum.bat`: One-step Windows setup and launcher (UTF-8 console for clean QR rendering, `.env` bootstrap, dependency check, build, automatic panel browser launch, and foreground bot execution).

## Pre-Production Verification Checklist

Before deploying in a live school or university group:

1. Execute the full [controlled integration test group procedure](TESTING.md#controlled-integration-test-group-procedure) using a dedicated bot WhatsApp account in a private test group (verifying group alerts, administrator DMs, media caption links, member-allowed domain commands, and session reset).
2. Confirm Google Safe Browsing API key restrictions, quota, and terms of service (and VirusTotal terms if enabled).
3. On Linux/ARM64 server deployments, validate headless Chromium launch flags and restrict OS filesystem permissions (`700` / `600`) on `WHATSAPP_SESSION_PATH`, `DATABASE_PATH`, and `.env`.
