# Limits and defaults

Every fixed bound the collector, dashboard and SDKs enforce, and the default
each setting starts from. Values that an operator can change are marked
*configurable* with their range; everything else is a compiled-in cap.

## Products and stored records

| Item | Bound |
|---|---|
| Products | 64 (server-wide) |
| Installations per product | 100,000 |
| Metric definitions per product | 250 |
| Error codes per product | 250 |
| Environments per product | 32 |
| Versions per product | 1,024 (least recently seen evicted first) |
| Headline metrics per product | 8 |
| Feedback types per product | 16 labels |
| Feedback tags | 16 labels per message |
| Alert events per destination | 4 (`feedback`, `installation`, `version`, `metric`) |
| Product-only destinations per product | 8 |
| Alert connectors | unique by name; no count limit |
| Admin API tokens | 512 |

A cap answers `409 resource_limit` on the admin API; a dashboard form shows
the same words as plain text, `resource limit`. Per-product limits apply
within each product.

## Text and label formats

| Field | Bound |
|---|---|
| Product slug | 1–48 lowercase ASCII letters, digits or hyphens, starting and ending alphanumeric |
| Environment, deployment, metric category | `[a-z0-9][a-z0-9_-]{0,31}` |
| Metric, error, feedback-type name | `[a-z][a-z0-9_]{0,63}` |
| Submission ID, session ID | 32 lowercase hex characters |
| Version | 1–64 ASCII alphanumerics or `.+_-`, starting alphanumeric |
| Platform | two 1–15 character lowercase components separated by `/` |
| Installation name, metric display name, connector name | 100 characters |
| Installation note | 1,000 characters |
| Feedback note | 2,000 characters |
| Feedback message | 1–5,000 characters, at least one non-whitespace |
| Feedback subject | 200 characters, no control characters |
| Reply address | one address, no display name, 254 bytes |
| Destination URL | 2,048 bytes |
| Destination secret or bot token | 1,024 bytes |
| Webhook header name | `X-` plus 1–62 letters, digits or hyphens |
| ntfy topic | 1–64 letters, digits, `_` or `-` |
| Telegram chat | numeric ID, or `@` plus 1–32 letters, digits or `_` |
| Operator username | 128 bytes, no colon |
| Operator password | 12–1,024 bytes |

## Admin API pagination

`limit` is 1–200 (default 50) and `offset` is 0–100,000 (default 0). A bulk
feedback action accepts at most 200 selected rows.

## Operator sessions and sign-in

| Item | Value |
|---|---|
| Session lifetime | 12 hours without activity, and at most 24 hours after sign-in |
| Session lifetime, “Keep me signed in” | 7 days without activity, and at most 30 days after sign-in |
| Session storage | a database row holding a SHA-256 of the cookie token, so sign-ins survive a restart |
| Active sessions | 256 (a new sign-in then answers 503) |
| Sign-in attempts | 30 per 10 seconds per source address (TCP peer, or the forwarded client address when the peer is a configured trusted proxy; IPv6 grouped by /64), with at most 2 concurrent password checks server-wide |
| Throttled retry | 10 seconds (`Retry-After`) |
| Sign-in form token | 15 minutes |
| Last-seen accuracy | written at most once a minute per session |

The **Sessions** page lists every sign-in with its device, address and times,
and can sign out one session, all others, or (from the header) the current one.
Expired rows are pruned by the maintenance cycle. The cookie is a browser-session
cookie unless “Keep me signed in” was ticked, which makes it persistent.

`QUOLLCALL_ADMIN_HASH` must be an Argon2id hash with memory 32,768–131,072
KiB, iterations 1–6 and parallelism 1–4. `quollcall hash-password` produces
one that the collector accepts.

## Admin API tokens

Create and revoke tokens on the **API tokens** page. A token is `qc_`
followed by 43 URL-safe characters (46 in total), shown once and stored as a
SHA-256 hash. Expiry is optional and at most 730 days ahead. Revoked and
expired tokens are pruned after 30 days. A read-only token reads; a read/write
token also changes records and can reach the dashboard pages it can read.

## Ingestion

| Item | Bound or default |
|---|---|
| Telemetry body | 16 KiB |
| Feedback body | 32 KiB |
| Signed timestamp | at most 15 minutes old, 5 minutes ahead |
| Duplicate window | 24 hours |
| Request/identity/hour | 1 telemetry, 5 feedback (*configurable* 1–60) |
| Registrations per IP/hour | 5 (*configurable* 1–60) |
| Feedback per IP/hour | 5 (*configurable* 1–60) |
| Server-wide registrations/hour | 500 (all products; `QUOLLCALL_MAX_REGISTRATIONS_PER_HOUR` may lower it) |
| Requests per client/minute | 5 (`QUOLLCALL_MAX_REQUESTS_PER_MINUTE`, 1–600) |
| Concurrent ingest requests | 32 (`QUOLLCALL_MAX_CONCURRENT`, which may lower it) |
| Tracked clients in memory | 100,000 IPv4 addresses or IPv6 /64s |
| Tracked peers in memory | 4,096 |
| Trusted proxy ranges | 16, none may be `/0`; `X-Forwarded-For` over 1,024 bytes or 16 hops is ignored |
| Proof difficulty | 22 default (*configurable* 0–26) |

The server-wide registration budget is global rather than per product and is
consumed at the moment a registration commits.

## Retention and maintenance

The retention settings are per product, with system defaults inherited:

| Setting | Default | Range |
|---|---|---|
| Keep telemetry | 365 days | 1–730 |
| Keep installations | 365 days | 1–730 |
| Keep feedback | 365 days | 1–730 |
| Stopped reporting after | 30 days | 1–365 |

Housekeeping is fixed:

| Record | Kept |
|---|---|
| Accepted request digests | 24 hours |
| Admission timestamps | 1 hour |
| Alert delivery rows | 90 days |
| Revoked and expired tokens | 30 days |
| Backups | 14 copies by default, 1–90, every 24 hours by default, 1–720 |

Maintenance runs once a minute. Each run prunes at most 256 telemetry reports,
256 feedback rows and 256 installations per product, 10,000 accepted digests,
10,000 admission timestamps and 1,000 delivery rows. A failed backup is
retried at most hourly.

## Storage

The default logical database limit is 5,000,000,000 bytes
(`QUOLLCALL_CAPACITY_BYTES`, at least 1,048,576). Writes are refused with 503
once the write-ahead log exceeds `min(256 MiB, max(16 MiB, capacity/8))` or
once used pages cannot be brought under `capacity − min(256 KiB, capacity/8)`
by pruning 128 oldest reports. The logical size excludes the freelist, so the
file on disk can be larger. Maintenance checkpoints the WAL when it is over
the limit.

## SDK

| Item | Value |
|---|---|
| Report interval | 24 hours (*configurable* 1 second – 30 days) |
| Jitter | up to 10% of the interval, capped at 1 hour |
| Restart guard | `min(interval, 1 hour)` per version |
| Attempts per submission | 3, with exponential backoff |
| Delivery budget after the first attempt | 30 seconds |
| HTTP timeout | 8 seconds; 5 seconds to connect |
| Proof deadline | 45 seconds (*configurable* up to 2 minutes) |
| Proof hash budget | `min(8 × 2^difficulty, 2^29)` |
| Concurrent feedback sends | 4 (a fifth returns `ErrBusy` / `BusyError`) |
| Identity files | seed and state written 0600 in a 0700 directory |

See [protocol](protocol.md), [administration API](admin-api.md),
[analytics](analytics.md), [privacy](privacy.md), [Go SDK](sdk.md) and the
[deployment guide](../deploy/README.md).
