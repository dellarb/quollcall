# Private administration API

Use the private listener with `Authorization: Bearer <token>`. Create or
revoke tokens after signing in to the operator dashboard. A token is `qc_`
followed by 43 characters, shown once, hashed in SQLite, and either read-only
or read/write. Revocation and expiry take effect on the next request. The API
has no token management or credential routes. The public listener has no
administration routes.

All paths below are relative to `/api/v1/admin`. Product routes use
`/products/{slug}` as their base.

| Method | Route | Result |
|---|---|---|
| GET, POST | `/products` | List or create product |
| GET, PUT | `/settings` | Read effective global defaults or replace global overrides |
| GET, PUT | `/products/{slug}` | Product with effective settings, or update name and overrides |
| GET | `/products/{slug}/overview` | Reporting counts, version adoption, trend and unread feedback |
| GET | `/products/{slug}/environments` | Discovered environment labels |
| GET | `/products/{slug}/installations` | Paginated installation list |
| GET, PATCH, DELETE | `/products/{slug}/installations/{fingerprint}` | Installation detail, edit block/exclusion/note, or delete installation and telemetry |
| GET | `/products/{slug}/installations/{fingerprint}/history` | Paginated retained telemetry |
| GET | `/products/{slug}/metrics` | Metric catalogue |
| GET, PUT | `/products/{slug}/metrics/{metric}` | Analytics/history, or replace metric config and category allowlist |
| GET | `/products/{slug}/errors` | Conservative error counts and trends, optionally with `code` |
| GET | `/products/{slug}/feedback` | Paginated inbox |
| GET, PATCH, DELETE | `/products/{slug}/feedback/{id}` | Feedback detail, triage, or delete message |

JSON creates return 201 and the created product. Successful updates and
deletes return 204. Use 1–200 for `limit` (default 50) and 0–100000 for
`offset` (default 0) on paginated routes. Lists are JSON arrays.
Analytics accepts `from` and `to` as UTC dates or RFC 3339 timestamps,
along with `environment` and `version`. See [analytics](analytics.md) for
range limits and definitions. Installation lists accept `environment`.
Feedback lists accept `type`, `status`, `priority`, and `fingerprint`.
Times ending in `_ms` are Unix epoch milliseconds.

```sh
curl -H "Authorization: Bearer $QUOLLCALL_TOKEN" \
  -H 'Content-Type: application/json' -X POST \
  --data '{"slug":"example","name":"Example","settings":{"proof":22}}' \
  "$QUOLLCALL_PRIVATE/api/v1/admin/products"
```

Product setting keys are `telemetry`, `feedback`, `proof`,
`telemetry_rate`, `feedback_rate`, `registration_ip_rate`,
`feedback_ip_rate`, `telemetry_days`, `identity_days`, `feedback_days`,
`inactive_days`, `headline_environments` and `feedback_types`. An omitted
override inherits the global setting. Proof is 0–26 bits. Rates are 1–60/hour.
Retention is 1–730 days and inactivity is 1–365 days.

Installation edits accept `{"blocked":true,"excluded":true,"name":"...","note":"..."}`,
with any field omitted to leave it as-is. Feedback edits similarly accept
`status` (new/read/archived), `priority` (low/normal/high), `tags` (up to 16
labels), and `notes`. Installation deletion preserves feedback. A blocked
installation stays blocked until unblocked or explicitly deleted.

Metric settings accept `kind` (number/boolean/category), `display_name`,
`enabled`, `headline`, `format` (number/percentage/duration/bytes), `chart`
(line/bar/distribution), `aggregation` (empty/latest/sum/average/counter_delta/percentage),
`persistent_counter`, and `categories`. The metric path sets its stable name.
Existing kinds are immutable. Only approved categorical definitions can be
created before discovery. At most eight metrics per product can be headline.

Errors include `{"code":"invalid_request"}` (400), `invalid_token` (401),
`read_only_token` (403), `not_found` (404), `resource_limit` (409),
`narrow_date_range` (422) and `unavailable` (503). An unmatched URL or method
may return the standard HTTP 404 or 405 response. A write with a read-only
token is refused before parsing, so it never reports a validation error.

The dashboard uses the same routes under `/products/{slug}` as HTML and
answers errors as plain text with the code's words (`read only token`). These
are the operator UI, not a supported API:

| Purpose | Route |
|---|---|
| CSV export | `GET /products/{slug}/export/{installations,feedback,metrics}`, honouring the list filters; cells beginning with `=`, `+`, `@`, `-`, tab or line break are prefixed with `'` |
| Bulk feedback action | `POST /products/{slug}/feedback` with `op` (read, unread, archive, unarchive), repeated `id`, and optional `next` |
| Single feedback action | `POST /products/{slug}/feedback/{id}` with `op` and an optional same-product `back` inbox URL |
| Allow a text metric | `POST /products/{slug}/metrics/_allowlist` with `name` and `categories` |
| Product-only alert destination | `POST /products/{slug}/destinations[/{id}]` |
| Product alert rules | `POST /products/{slug}/connector` |
| Delete a product | `POST /products/{slug}/delete`, confirmed by typing the display name |

Every form carries the session CSRF token, and every product destination
is one of at most eight per product. Dashboard and API requests share a
10-second timeout and a 32 KiB form body limit. Static assets under
`/assets/` are served without authentication. See [limits](limits.md) for
counts, formats and token expiry.

A read-only token can also browse the operator dashboard by sending its
`Authorization: Bearer` header. The same token limits apply: the pages render
with a read-only notice, write controls are omitted, and any write request
answers 403 `read_only_token` rather than a generic failure. Opening a
feedback message marks it read for a browser sign-in or a read/write token,
as before; for a read-only token the page renders only and the message
stays unread. A read-only token can read every dashboard page, including
the API tokens page (token names and access levels, never a secret, which is
shown only when a token is created), the Sessions page, and the system
pages. Connector settings render names, types and topics but never stored
secret or endpoint URL values, only an unchanged placeholder. A browser
without a sign-in session still gets the sign-in page. A read/write token
sees the writable dashboard, including its API token page, so treat one as
an operator credential: from the dashboard it can create and revoke tokens
and end any session, including signing out every device at once, without a
CSRF token because a Bearer header is not ambient browser authority.
Sessions and sign-in throttling are described in [limits](limits.md).

The **Sessions** page lists the browsers currently signed in, with their
device, address and times, and can end any of them. Sign-ins are stored in the
database — only a SHA-256 of each cookie token — so a restart no longer signs
the operator out. Expired rows are pruned by the maintenance cycle.
