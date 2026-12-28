# Technical Feasibility & Capability Assessment — School WhatsApp Security Bot

This document summarizes the architectural feasibility assessment, library trade-offs, and live-verification requirements for running a link-moderation bot on WhatsApp groups.

## 1. Stack & Integration Choice

- **Runtime:** Node.js (>= 24 LTS recommended; minimum 22.13 for built-in `node:sqlite`) + TypeScript (strict mode), Zod, and Vitest.
- **WhatsApp Client:** `whatsapp-web.js` (`^1.34.7`, `engines.node >= 18`), driving WhatsApp Web via Puppeteer/Chromium, paired with `qrcode-terminal` for console QR pairing.
- **Architectural Isolation:** Because `whatsapp-web.js` is an unofficial integration and the official WhatsApp Business Platform does not expose consumer-group message moderation/deletion APIs, all WhatsApp interactions are isolated behind `WhatsAppAdapter` (`src/whatsapp/whatsapp-adapter.interface.ts`) so the transport layer can be swapped or patched independently of the security engine.

## 2. WhatsApp Capability Matrix

| Capability | Design Requirement | Operational Notes |
| --- | --- | --- |
| Group message reception (`message` / `message_create`) | Inspect all group URLs and handle outgoing `/` admin commands | Validate across text and media messages in a controlled test group |
| Group identification (`@g.us`) | Ignore private 1:1 chats for moderation | Enforced at adapter boundary |
| Sender & admin identification (`@c.us` / `@lid`) | Distinguish group admins from regular members; resolve display name/phone for admin DMs | Reads in-memory `groupMetadata.participants` with LID-to-phone mapping fallback |
| Media caption reading | Prevent link bypass via image/video/document captions | Captions delivered via `body`/`caption` fields are extracted alongside message text |
| Delete for everyone & confirmation | Never claim `"blocked"` unless deletion took effect | Uses `message.delete(true)` with explicit-type page revoke fallback and `10 x 500 ms` read-back polling |
| Group alerts & administrator DMs | Notify both group and administrators without clickable URLs | Group and per-admin notifications are fault-isolated |
| Session persistence & reset (`LocalAuth`) | Persist login across restarts; allow instant logout and local data wipe | Stored in `WHATSAPP_SESSION_PATH` (git-ignored); resettable anytime via the `127.0.0.1` control panel |

## 3. Security Architecture Summary

- **Strict default policy:** Regular member links are blocked by default (unless explicitly matched by `member_allowed_domains` **and** verified `SAFE`); administrator links are allowed only when positively verified `SAFE`; `UNKNOWN` verdicts and provider outages fail closed.
- **Single-source malicious blocking:** A single non-low-confidence `MALICIOUS` report blocks the message (no majority voting), and domain trust lists cannot override `MALICIOUS`.
- **SSRF & DNS-rebinding defense:** Redirect hops are resolved once, checked against private/reserved IP ranges, pinned to the validated IP, capped in hop count and duration, and inspected via headers only (no body download or script execution).
- **Privacy by default:** Full URLs and chat text are never persisted; `VirusTotal` lookups are opt-in (`false` by default) and read-only; local session/user data can be wiped on demand from the local control panel.

## 4. Operational Risks & Mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Upstream WhatsApp Web changes or account restriction | High | Isolated adapter, dedicated bot phone number, version pinning, controlled test-group checks |
| Bot lacks group-admin permissions | High | Post-delete read-back detects failure and dispatches urgent `ACTION REQUIRED` DMs to admins |
| Reputation API outage or quota exhaustion | Medium | Strict mode fails closed (`UNKNOWN` => block); SQLite `provider_cache` and client rate limiters reduce calls |
| Session directory disclosure | High | Git-ignored paths, OS permission guidance, and one-click session/user data wipe in the local panel |
