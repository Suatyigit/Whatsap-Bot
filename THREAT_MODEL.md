# Threat Model

Scope: the bot process, its SQLite database, its WhatsApp Web session, its loopback management panel (`127.0.0.1`), and the external reputation services it queries.

| Threat | Mitigation | Residual Risk / Operational Notes |
| --- | --- | --- |
| **SSRF through redirect analysis** (`127.0.0.1`, `169.254.x.x`, internal hostnames) | Per-hop URL validation, private/reserved/internal IP refusal, standard ports `80`/`443` only, `http`/`https` only, credentials stripped | Tested with fakes and loopback HTTP servers. Initial submitted URL (before hop 1) is still queried against external reputation APIs if configured |
| **DNS rebinding** | Hostname resolved once per hop; every returned IP must be public; socket pinned to the validated IP while preserving original `Host`/SNI | Verified in unit tests |
| **Redirect chains / URL shorteners hiding destination** | Hop-by-hop analysis, every hop classified, worst verdict wins, shorteners carry a hard structural flag (`SUSPICIOUS` minimum) | Destination cloaking (serving benign headers to HEAD probes) cannot be detected without full browser content analysis |
| **Unicode homograph / punycode / mixed-script spoofing** | Confusable skeleton mapping + mixed-script detection => hard flag (`SUSPICIOUS` minimum); rejected from `/allow-domain` | Confusable table covers common lookalikes rather than the full Unicode UTS #39 dataset |
| **Obfuscated URLs** (`hxxp`, `[.]`, zero-width characters) | De-obfuscation pass prior to URL extraction | Novel obfuscation patterns or URLs split across multiple messages can bypass single-message extraction |
| **Member bypass via media captions or `/...` commands** | Body and caption inspected together; `/` messages run through command handling and always pass through URL moderation afterwards | Validate media caption delivery across media types in your target WhatsApp Web build |
| **Reputation provider outage or malformed response** | Strict per-provider timeouts, Zod response validation, error isolation, fail-closed (`UNKNOWN` => blocked), single malicious source blocks | Quota exhaustion under heavy link floods causes `UNKNOWN` blocks until quota recovers |
| **Compromised group administrator account** | Administrator links are scanned (never auto-safe); domain allowlists never override `MALICIOUS`; mode/domain changes are audited | A compromised admin can run `/security off` (which still blocks confirmed `MALICIOUS` links); monitor `audit_log` |
| **CSRF / DNS rebinding against the local control panel** | Binds strictly to `127.0.0.1`; validates `Host` header (`127.0.0.1` / `localhost`), validates `Origin`, and requires a per-process 24-byte random `X-Panel-Token` via `timingSafeEqual` | Any local process/user on the same OS account can reach `127.0.0.1`; restrict multi-user machine access |
| **Unsafe path deletion during session wipe** | `isSafeSessionDirectory` refuses filesystem roots, current working directory, parent directories, and folders containing `package.json` or `src` | Keep `WHATSAPP_SESSION_PATH` pointed at a dedicated subdirectory (default `./.wwebjs_auth`) |
| **WhatsApp Web client fragility / account restriction** | Isolated `WhatsAppAdapter`, compatibility shims, read-back deletion verification | Unofficial client; use a dedicated phone number and test before updating `whatsapp-web.js` |
| **Unconfirmed message deletion** | Deletion reported as `"blocked"` only when read-back confirms revocation; otherwise urgent `ACTION REQUIRED` DM sent to admins | Unsafe message remains visible in chat until an admin deletes it manually if bot loses admin rights |
| **Session theft (`.wwebjs_auth`)** | Git-ignored; QR rendered only to `stderr`; one-click session wipe via local control panel | Restrict OS directory permissions (`chmod 700` / Windows ACLs) on `WHATSAPP_SESSION_PATH` and `DATABASE_PATH` |
| **API key or PII leakage in logs/DB** | Keys read from env and masked; full URLs redacted in logs and omitted from SQLite; sender name/phone shown only in admin DMs (never stored) | `sender_id` (WhatsApp JID) is stored in `security_events` (purged by retention) and `audit_log` (cleared on panel user-data wipe) |

## Out of Scope

Host OS compromise, malicious payloads inside otherwise legitimate `SAFE` domains, file attachment malware scanning (attachments are never downloaded), and non-URL social engineering (such as plain phone numbers or QR images inside chat media).
