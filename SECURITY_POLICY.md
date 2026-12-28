# Security Policy

The rules below define the bot's moderation policy and are enforced in `src/config/security-policy.ts` (`STRICT_POLICY`) and `src/core/policy-engine.ts`.

## URL Classification

| Level | Meaning |
| --- | --- |
| `SAFE` | At least one fresh (<= 24 h), non-low-confidence `"safe"` provider result, zero provider errors/timeouts, and no hard structural flags |
| `SUSPICIOUS` | Hard structural flag, redirect anomaly, conflicting provider evidence, or a provider `suspicious` report |
| `MALICIOUS` | Any trusted provider, local blocklist entry, or previously recorded malicious URL hash reports phishing/malware (single-source block; no majority vote) |
| `UNKNOWN` | No positive evidence, malformed URL, provider timeout/outage, or internal analysis error |

- **Hard structural flags** (always at least `SUSPICIOUS`, even if an external provider reports safe): URL shortener, literal IP host, URL userinfo (`user@host`), Unicode homograph / mixed-script host, private or internal host, non-standard port, embedded URL, invalid punycode, misleading subdomain, encoding evasion (percent-encoded host, control characters, double encoding), and excessive URL length (`HARD_FLAGS` in `src/security/threat-classifier.ts`).
- **Soft flags** (suspicious TLD, deep subdomain chain): waived only when the domain is in `trusted_domains` **and** a reputation provider positively reports the URL as `SAFE`.
- Plain punycode/IDN without confusable or mixed-script indicators is informational only.

## Strict Mode Actions (Default)

| Sender | Worst URL in Message | Action |
| --- | --- | --- |
| Member | Any URL (not on member-allowed list) | Block (delete); block + notify if `SUSPICIOUS` or `MALICIOUS` |
| Member | Every URL + redirect hop on `member_allowed_domains` AND `SAFE` | Allow |
| Administrator | Every URL `SAFE` | Allow |
| Administrator | Any URL `SUSPICIOUS` or `MALICIOUS` | Block + notify |
| Administrator | Any URL `UNKNOWN` (including provider unavailable) | Block |

- **Whole-message evaluation:** A message containing multiple URLs is judged by its highest-severity URL; one unsafe or unverifiable URL blocks the entire message.
- **Optional member-allowed domain exception:** Administrators can manage `member_allowed_domains` (`/allow-member-domain`, `/remove-member-domain`, `/member-domains`; empty by default). A member link is allowed only if **every** URL in the message is verified `SAFE` and its initial host, final destination, and every intermediate redirect hop match a listed domain (or subdomain). `UNKNOWN`, `SUSPICIOUS`, and `MALICIOUS` verdicts are never permitted.
- **No automatic trust for administrators:** Administrator privileges never classify a URL as safe.
- **Domain trust boundaries:** `trusted_domains` (`/allow-domain`) never overrides a `MALICIOUS` verdict and never substitutes for missing provider evidence.
- **`off` mode behavior:** Setting `/security off` for a group disables member and `UNKNOWN`/`SUSPICIOUS` blocking, but **still blocks and alerts on confirmed `MALICIOUS` URLs**.

## Notification Rules

- Triggered alerts are sent to **both** the WhatsApp group and group administrators (via direct message).
- Notifications never include clickable links, raw URLs, or domain names.
- Threat levels (`UNKNOWN`, `SUSPICIOUS`, `MALICIOUS`) are always reported distinctly.
- Deletion is reported as `"Message blocked (removal confirmed)"` **only** when post-delete read-back verifies the message is gone/revoked. Otherwise notifications state `"Message NOT removed"` and administrators receive an urgent `ACTION REQUIRED` alert.
- Routine non-malicious blocks (member posting a `SAFE`/`UNKNOWN` link, or administrator posting an `UNKNOWN` link) do not post group-chat alerts, avoiding chat noise; administrators are still alerted immediately if deletion fails.

## Administrator Authorization & Local Panel Security

- Group commands require live administrator verification through the WhatsApp adapter (`isSenderAdmin`). Any lookup error fails closed (treated as non-administrator), writes an `unauthorized_command` audit record, and replies via DM.
- The local control panel binds strictly to `127.0.0.1`, validates `Host` and `Origin` headers, and requires a per-process cryptographic `X-Panel-Token` on all state-changing requests (`wipe-user-data`, `clear-events`).

## Redirect Analysis Rules

- Protocols restricted to `http:` and `https:` on standard ports (`80` / `443`).
- Hop count capped by `REDIRECT_MAX_HOPS`; per-hop and total timeouts enforced; redirect loops detected.
- Every hop hostname is resolved once via DNS; if **any** returned IP is private, loopback, link-local, or reserved, the hop is refused and the socket is never opened.
- Outbound connections pin the validated IP address directly (preventing DNS rebinding) while preserving the original `Host` / TLS SNI name.
- Requests use `HEAD` (falling back to `GET` only on `405`/`501` without reading the body); no JavaScript execution, cookies, or file downloads occur, and confirmed `MALICIOUS` URLs are never contacted.
