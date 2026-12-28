# Installation and Operation

## Requirements

- **Node.js >= 24 LTS** recommended (minimum Node.js 22.13, the first 22.x release where `node:sqlite` works without an extra flag). `node:sqlite` may print an experimental warning at startup.
- **A dedicated WhatsApp account/number** for the bot. `whatsapp-web.js` is an unofficial WhatsApp Web automation library; never use a critical personal number in production.
- **Group administrator role:** The bot account must be a group administrator in every monitored group so it can delete blocked messages for everyone.
- **Google Safe Browsing API key (recommended):** Without an external reputation provider configured, administrator links cannot obtain positive SAFE evidence and will be blocked as `UNKNOWN` in strict mode.

## Windows Quick Start (`kurulum.bat`)

1. Double-click or run `kurulum.bat` in a terminal.
2. On first run, `kurulum.bat`:
   - Verifies your Node.js version.
   - Copies `.env.example` to `.env` if `.env` does not exist yet (edit `.env` to add `GOOGLE_SAFE_BROWSING_API_KEY`).
   - Installs dependencies (`npm install`) and compiles TypeScript (`npm run build`).
   - Starts the bot, automatically opens the local control panel (`http://127.0.0.1:3847`), and displays the **WhatsApp login QR code directly in the terminal**.
3. On the bot phone, open **WhatsApp -> Linked devices -> Link a device** and scan the QR code shown in the terminal.
4. Make the bot account a **group administrator** in your group.
5. Whenever you want to unlink the registered WhatsApp account and wipe saved user/session data, click **"Kayıtlı Kişinin Verilerini Sil ve Yeni QR Oluştur"** in the local control panel (`http://127.0.0.1:3847`). A fresh QR code will immediately appear in the terminal.

To force a clean dependency reinstall later, run `kurulum.bat --install`.

## Manual Installation (Linux / macOS / Windows)

1. Install dependencies:
   ```bash
   npm install
   ```
2. Verify type-checking and tests:
   ```bash
   npx tsc --noEmit
   npm test
   ```
3. Copy `.env.example` to `.env` and configure variables (never commit `.env`):

   | Variable | Default | Meaning |
   | --- | --- | --- |
   | `LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error` |
   | `DATABASE_PATH` | `./data/bot.db` | SQLite database file (parent directory is created automatically) |
   | `SECURITY_MODE` | `strict` | Mode for groups seen for the first time (`strict` / `off`); existing groups keep theirs, changed via `/security` |
   | `LOG_RETENTION_DAYS` | `30` | Purges `security_events` older than this window (`1`–`3650`) |
   | `GOOGLE_SAFE_BROWSING_API_KEY` | empty | Optional (recommended for positive SAFE verification) |
   | `VIRUSTOTAL_ENABLED` / `VIRUSTOTAL_API_KEY` | `false` / empty | Opt-in URL report lookup; requires both variables |
   | `WHATSAPP_SESSION_PATH` | `./.wwebjs_auth` | Local WhatsApp session directory. Treat as a secret (restrict OS permissions, never commit) |
   | `PROVIDER_TIMEOUT_MS` | `5000` | Per-provider request timeout in ms (`100`–`60000`) |
   | `REDIRECT_MAX_HOPS` | `5` | Maximum redirect hops followed (`0`–`10`) |
   | `PANEL_ENABLED` | `true` | Starts the loopback-only (`127.0.0.1`) management panel |
   | `PANEL_PORT` | `3847` | Port for the local management panel (`0`–`65535`; falls back to an available port if busy) |
   | `CHROME_EXECUTABLE_PATH` | empty (auto-detect) | Custom Chrome/Chromium/Edge executable path; auto-detects Puppeteer cache or system Chrome/Edge when empty |
   | `CHROME_NO_SANDBOX` | `false` | Passes `--no-sandbox` / `--disable-setuid-sandbox` on restricted Linux VMs |

4. Build and start:
   ```bash
   npm run build
   npm start
   ```
5. On first login, `qrcode-terminal` renders a scannable QR code on `stderr` (never written to structured logs). Scan it with the dedicated bot WhatsApp account.
6. Add the bot to a private test group as an administrator and complete the [controlled test procedure](TESTING.md#controlled-integration-test-group-procedure) before monitoring a real group.

## Operation & Local Control Panel

- **Graceful shutdown:** Stop with `Ctrl+C` (`SIGINT` / `SIGTERM`), which closes the local control panel, clears the retention timer, closes SQLite, and shuts down the WhatsApp client.
- **Connection loss:** The bot reconnects by itself (first retry after 5 seconds, then at growing intervals up to 5 minutes); the panel shows "Yeniden Bağlanıyor..." meanwhile. If the account was unlinked from the phone, a new QR code appears in the terminal.
- **Local Control Panel (`http://127.0.0.1:<PANEL_PORT>`):**
  - Accessible only from the local machine (`127.0.0.1`). Set `PANEL_ENABLED=false` on headless servers if not needed, or access via SSH port forwarding (`ssh -L 3847:127.0.0.1:3847 ...`).
  - **Wipe Registered User Data:** Logs out the linked WhatsApp session, removes `WHATSAPP_SESSION_PATH` and `.wwebjs_cache`, optionally clears stored SQLite user/group/event records (and/or domain allowlists), and restarts the client to emit a new QR code in the terminal.
- **Administrator commands** (sent in the group; bot replies privately via DM):
  - `/status` — Show group security mode, retention setting, and configured providers.
  - `/security strict|off` — Set the group's moderation mode (`off` still blocks confirmed `MALICIOUS` links).
  - `/allow-domain <domain>` / `/remove-domain <domain>` — Manage global trusted domains (relaxes soft structural flags only; never overrides `MALICIOUS`).
  - `/allow-member-domain <domain>` / `/remove-member-domain <domain>` / `/member-domains` — Manage domains that regular members are permitted to share when verified `SAFE`.
  - `/events [1-50]` / `/events clear confirm` — Inspect or clear recent security events for the group.
  - `/group-info` — Summary of group event counts by threat level.
  - `/reload` — Reload local blocklist source if configured.
- Note: Any command message containing a bare domain or link (such as `/allow-domain school.edu`) also passes through moderation after command execution and may be deleted if strict link verification fails.

## Server Deployment Notes (Linux / Oracle Cloud Always Free)

The runbook below outlines a typical 24/7 Linux VM setup and must be validated on your target distribution before production use:

1. **Puppeteer / Chromium requirements:** On Linux servers (especially ARM64 shapes where bundled Chrome binaries may not be available, or hardened Ubuntu kernels restricting unprivileged user namespaces), Puppeteer may require a system-installed `chromium` binary (`executablePath`) and headless flags. Verify browser launch in an interactive session first.
2. **Network & user isolation:** Keep all inbound ports closed except SSH (`22`). The bot requires only outbound HTTPS (`443`) and HTTP (`80`, for redirect checks); the local control panel binds strictly to `127.0.0.1` (set `PANEL_ENABLED=false` or tunnel over SSH if needed). Run under a dedicated non-root OS user.
3. **Persistent storage permissions:** Store `DATABASE_PATH` and `WHATSAPP_SESSION_PATH` in a directory owned by the service user with mode `700` (for example `/var/lib/school-bot/`).
4. **Initial QR pairing:** Run `npm start` once in an interactive SSH terminal to scan the QR code, verify reconnection after a restart, and then manage the process under `systemd` (`Restart=on-failure`).
