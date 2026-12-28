# School WhatsApp Security & Anti-Phishing Bot

A security and anti-phishing moderation bot for school and university WhatsApp groups. It inspects every URL posted in a monitored group (including administrator messages and media captions), blocks unauthorized member links, allows administrator links only when positively verified as SAFE, follows redirect chains with SSRF protection, and sends non-clickable security alerts to both the group and its administrators.

The fixed moderation rules are documented in [SECURITY_POLICY.md](SECURITY_POLICY.md).

## Verification Status

| Area | State | Evidence |
| --- | --- | --- |
| URL extraction, normalization, threat classification, strict policy | Implemented and unit-tested | Automated test suite (`npm test`) and strict TypeScript check (`npx tsc --noEmit`) |
| Redirect analysis (SSRF guard, DNS-rebinding guard) | Implemented; tested with fakes and a loopback HTTP server | Verify against live public endpoints before production rollout |
| Google Safe Browsing / VirusTotal providers | Implemented; tested with mocked `fetch` | Confirm current API quotas and terms of service before production use ([API_INTEGRATION.md](API_INTEGRATION.md)) |
| WhatsApp integration (`whatsapp-web.js` + `qrcode-terminal`) | Implemented behind an isolated adapter with terminal QR rendering and compatibility shims | Unofficial client library; always validate in a controlled test group ([TESTING.md](TESTING.md)) |
| Local control panel (`127.0.0.1`) & session/data wipe | Implemented and unit-tested (`src/panel/control-panel.ts`) | Loopback-only UI with CSRF/DNS-rebinding protection |

Before relying on the bot in a live community group, complete the [controlled integration test group procedure](TESTING.md#controlled-integration-test-group-procedure) using a dedicated bot WhatsApp number.

## Key Capabilities

- **Strict member link policy:** Regular members cannot post links by default (messages are deleted for everyone). Administrators may optionally approve specific domains for members (`/allow-member-domain`), which still require every URL and redirect hop to be verified SAFE.
- **Zero-trust administrator link scanning:** Administrator links are allowed only when every URL in the message is positively verified SAFE. `SUSPICIOUS` and `MALICIOUS` links are blocked with alerts; `UNKNOWN` links (including provider timeouts/outages) fail closed and are blocked.
- **SSRF-guarded redirect analysis:** URL shorteners and redirect chains are inspected hop-by-hop without executing JavaScript, downloading response bodies, or contacting private/internal IP ranges.
- **Verified deletion reporting:** A message is reported as "blocked" only after reading it back from WhatsApp confirms removal. Otherwise administrators receive an urgent `ACTION REQUIRED` direct message.
- **Automatic reconnect:** If WhatsApp drops the connection or the browser crashes, the bot reconnects on its saved session, retrying after 5 seconds and then at growing intervals up to 5 minutes. It does not retry when WhatsApp has blocked the account.
- **Privacy-preserving alerts and logs:** Security notifications never contain clickable links or domains. Stored events record only SHA-256 URL hashes and hostnames (see [PRIVACY.md](PRIVACY.md)).
- **Local Control Panel (`127.0.0.1`):** Provides live connection status and a one-click **"Kayıtlı Kişinin Verilerini Sil ve Yeni QR Oluştur"** button to log out the linked WhatsApp session, remove local session/user records, and immediately print a fresh QR code in the terminal.
- **Administrator commands (replies via DM):** `/status`, `/security strict|off`, `/allow-domain`, `/remove-domain`, `/allow-member-domain`, `/remove-member-domain`, `/member-domains`, `/events [1-50]`, `/events clear confirm`, `/group-info`, `/reload`.

## Quick Start

### Windows (One-Step Launcher)
Run `kurulum.bat`. It checks Node.js, creates `.env` from `.env.example` if needed, installs dependencies, builds the project, opens the local control panel (`http://127.0.0.1:3847`), and starts the bot in the terminal so you can scan the WhatsApp QR code directly.

### Manual Setup (Cross-Platform)
See [INSTALLATION.md](INSTALLATION.md): Node.js >= 24 (minimum 22.13 for `node:sqlite`), `npm install`, copy `.env.example` to `.env`, configure `GOOGLE_SAFE_BROWSING_API_KEY`, `npm run build`, `npm start`, scan the QR code printed in the terminal, and grant the bot account group administrator permissions.

## Documentation

[ARCHITECTURE.md](ARCHITECTURE.md) | [SECURITY_POLICY.md](SECURITY_POLICY.md) | [THREAT_MODEL.md](THREAT_MODEL.md) | [API_INTEGRATION.md](API_INTEGRATION.md) | [INSTALLATION.md](INSTALLATION.md) | [TESTING.md](TESTING.md) | [PRIVACY.md](PRIVACY.md) | [CHANGELOG.md](CHANGELOG.md) | [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) | [docs/FEASIBILITY.md](docs/FEASIBILITY.md)

## Known Limitations

- URLs split across multiple messages are not reassembled (each message is inspected independently).
- Bare domains (`example.edu` without a scheme) are matched against a known TLD table rather than the full Public Suffix List.
- Group administrators are queried live from WhatsApp rather than cached in the `administrators` SQLite table.
- Messages posted while the bot is disconnected are not guaranteed to be checked after it reconnects.
- Local domain blocklist reloading (`/reload`) currently has no external file/URL feed configured.

## License

Released under the [MIT License](LICENSE).
