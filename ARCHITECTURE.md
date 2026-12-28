# Architecture

Node.js + TypeScript (strict), SQLite via built-in `node:sqlite`, Zod for configuration and command validation, structured JSON logging, built-in `node:http` for the loopback management panel, and Vitest for automated testing. `whatsapp-web.js` is isolated behind `WhatsAppAdapter`.

## Message and Control Flow

```
WwebjsAdapter (whatsapp-web.js)      src/whatsapp/wwebjs-adapter.ts
  -> MessageRouter                   src/admin/message-router.ts      single adapter message handler
       "/..." text -> AdminCommandHandler   (verified via adapter.isSenderAdmin; replies by DM)
       EVERY message -> ModerationEngine    (commands never bypass URL moderation)
  ModerationEngine                   src/core/moderation-engine.ts
       extract URLs (body + caption)        src/security/url-extractor.ts
       group row / security mode            src/database/repositories
       sender role (admin check; error => member)   runs alongside the analysis below
       member link that is certain to be blocked => deletion starts here, before the analysis ends
       SecurityEngine.analyzeMany           src/core/security-engine.ts
            normalize + validate            src/security/url-normalizer.ts, domain-validator.ts
            providers (timeout, cache)      src/providers/* (local intel, Safe Browsing, VirusTotal)
            redirect analysis               src/security/redirect-analyzer.ts + node-network.ts
            classify                        src/security/threat-classifier.ts, redirect-verdict.ts
       decideModeration (pure)              src/core/policy-engine.ts
       delete + read-back verification      adapter.deleteMessageForEveryone
       notify group + admins                src/notifications/*
       record security events               SHA-256 hashes + hostnames only

Local Control Panel (127.0.0.1)      src/panel/control-panel.ts
  -> GET / , GET /api/status                live connection state (masked account) + DB summary
  -> POST /api/wipe-user-data               adapter.resetSession({ restart: true }) + app.wipeUserData()
  -> POST /api/clear-events                 clears security_events + provider_cache
```

`src/app.ts` (`buildApp`) wires core services with dependency injection; `src/index.ts` (`start`, `main`) attaches the WhatsApp adapter, terminal QR renderer (`qrcode-terminal`), and loopback control panel when executed directly (importing `src/index.ts` has no side effects).

## Modules

| Module | Responsibility |
| --- | --- |
| `config/` | `environment.ts` (Zod env schema, secret masking), `security-policy.ts` (enums, `STRICT_POLICY` constants) |
| `security/` | Pure URL extraction, normalization, hostname validation, threat classification, and SSRF-guarded redirect analysis |
| `providers/` | `SecurityProvider` contract; local intelligence (blocklist + prior malicious hashes, never returns `"safe"`); Google Safe Browsing; VirusTotal (opt-in lookup only); rate limiter; provider factory |
| `core/` | `SecurityEngine`, `decideModeration` (pure policy), `ModerationEngine` |
| `whatsapp/` | `WhatsAppAdapter` interface and `WwebjsAdapter` (`whatsapp-web.js` integration, terminal QR hook, compatibility shims, safe session logout/reset) |
| `panel/` | Loopback-only (`127.0.0.1`) HTTP control panel with Host/Origin validation and per-process CSRF token protection |
| `notifications/` | Group and administrator alert formatters and dispatchers (no clickable links or domains; sanitized sender name/phone in admin DMs only) |
| `admin/` | Command parser (Zod), command handler, message router, and retention purge (`purgeExpired`) |
| `database/` | SQLite migration runner, migrations (`001_initial`, `002_member_allowed_domains`, `003_performance_indexes`), repositories, and transactional `wipeStoredUserData` |
| `utils/` | Structured logger (URL redaction and secret-field masking), sliding-window rate limiter |

## Key Design Decisions

- **Fail closed:** Admin verification error => member. Security engine failure => `UNKNOWN` (blocked). Provider error/timeout => cannot be `SAFE`. Unrecognized mode => `strict`.
- **Verified deletion semantics:** `"blocked"` is reported only when post-delete read-back confirms the message is revoked/gone. Lifecycle states remain distinct (`received`, `classified`, `deletion_requested`, `deletion_confirmed`, `deletion_failed`).
- **Domain trust vs. URL safety:** `trusted_domains` relaxes soft structural heuristics only and never overrides `MALICIOUS`. `member_allowed_domains` permits member links only when every URL and redirect hop matches the list **and** achieves a `SAFE` verdict.
- **Distinct risk levels:** `UNKNOWN`, `SUSPICIOUS`, and `MALICIOUS` are never conflated in logs, database rows, or alerts.
- **Zero raw URL persistence:** Events store only SHA-256 hashes and normalized hostnames; logs redact URLs; internal/private redirect hops are never forwarded to external reputation APIs.
- **Fault isolation:** Database, notification, audit, command-handler, or panel-binding failures are logged and never prevent deleting an unsafe message.
- **Loopback-only management:** The control panel binds exclusively to `127.0.0.1`, refuses unsafe session directory paths before deletion, and triggers immediate client re-initialization for fresh terminal QR generation.

## Database Schema

SQLite database (`DATABASE_PATH`): `groups`, `administrators`, `security_events`, `trusted_domains`, `member_allowed_domains`, `provider_cache`, `audit_log`, and `schema_migrations`. No column stores full URLs or chat message text.
