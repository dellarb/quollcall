# Implementation status

## Public repository and release automation

Status: in progress.

- Repository `dellarb/QuollCall` made public by the owner.
- Full-history secret scan (gitleaks v8.24.2, all refs, 17 commits): no leaks.
  Regex scan of tracked files: only test fixtures and canary strings.
- Release workflow `.github/workflows/release.yml`:
  - Runs gofmt, `go test -race`, and `go vet` before publishing.
  - Publishes multi-arch (AMD64 and ARM64) images to `ghcr.io/dellarb/quollcall`.
  - UAT builds run only on manual `workflow_dispatch`, pushing `:uat` and
    `:sha-<commit>`.
  - Releases run on `v*` tags, pushing `:<version>` and `:sha-<commit>`, then
    creating a GitHub Release.
- Third-party actions are pinned to full commit SHAs. The pins match the
  latest release at the time of writing.

## Decisions

- **Test reporting:** keep the existing record protocol and exit-code checks.
  Assertion records name their test so parallel output cannot misattribute
  them. A load failure gets its own package record and log. A count mismatch
  makes all reported counts unreliable.

- **Optional admin origin:** when unset, form origin checks are disabled while
  CSRF tokens remain required. The dashboard and startup logs warn about origin
  checks, proxy cookie security and notification links. The simple Compose
  example documents both optional URL settings.

- **Dashboard form origins:** when a browser omits Origin, accept a single
  same-origin Referer together with the existing CSRF token. An explicit Origin
  remains authoritative when an admin origin is configured.

- **Optional collection URL:** `QUOLLCALL_PUBLIC_URL` can be omitted. A supplied
  value is still validated, and the dashboard hides its Collection URL row
  when the setting is empty.

- **Data directory initialization:** Compose runs a short-lived Alpine helper
  with only the ownership capability to prepare an empty root-owned bind mount.
  It leaves non-empty directories and their contents untouched. The separate
  helper keeps this compatible with already-published QuollCall images.

- **Simple Compose example:** the README quick start now uses credentials in
  `examples/simple/docker-compose.yml`, displays the YAML inline and publishes
  ports 8080 and 8081 on all interfaces, as requested. The README warns that
  this is for trusted networks.

- **Publish triggers:** manual dispatch plus `v*` tags, not every push to
  `main`. The owner asked for this so ordinary commits don't build images.
- **Release tag:** `v1.0.0-rc.1`, matching the `1.0.0-rc.1` image tag used in
  the deploy docs.
- **No `latest` tag:** UAT uses `:uat`, and releases use their explicit
  version. This avoids a moving tag that could hide which build is running.
  The README quick start therefore pins `1.0.0-rc.1` too; it previously named
  `:latest`, which the workflow never publishes.
- **Release assets:** `docker-compose.yml`, `env.example` and `SHA256SUMS`.
  GitHub strips the leading dot from `.env.example`, so the workflow stages
  it as `env.example`. The OCI archive is not attached yet, because the
  workflow pushes straight to GHCR.
- **v1.0.0-rc.1 correction:** the first release attached `default.env.example`
  with a checksum line for `.env.example`, so verification would have failed.
  I replaced the assets with the corrected names and checksums, without moving
  the tag.
- **Permissions:** the workflow default is `contents: read`. Only the publish
  job gets `packages: write` and `contents: write`. No secrets beyond the
  built-in `GITHUB_TOKEN`.
- **Go version:** CI and the release test job use Go `1.26.x`, matching the
  Dockerfile and the Go-via-Docker skill's `golang:1.26-bookworm` image.
- **Deferred:** image signing (cosign) and SBOMs.

## Milestone: pinned CI actions

- **CI action pins:** the `Test` workflow (`.github/workflows/test.yml`)
  actions (`actions/checkout`, `actions/setup-go`) were updated from version
  tags to exact commit SHAs so a workflow run can no longer be silently altered
  by an upstream tag move.

## Milestone: admin UI redesign ("Station Timetable")

- **What changed:** the private dashboard now has a new visual world, chosen
  by the user: a yellow timetable band, white sheet, ruled tables, status
  stamps, and version adoption drawn as a route line. Product context is in
  `PRODUCT.md`, the design system in `DESIGN.md`, and the direction contract in
  `.impeccable/surfaces/`.
- **Navigation (user-approved restructure):** the long home page is split
  into three:
  - **Products** (`/`): a table showing reporting in the last 7 days and
    unread feedback.
  - **System** (`/system`): storage, backups and defaults for all products.
  - **API tokens** (`/tokens`).

  POST routes are unchanged; their redirects now point at the new pages.
- **Font:** Archivo (OFL-1.1, licence embedded as
  `web/archivo-OFL.txt`) is self-hosted at `/assets/archivo.woff2`. The CSP
  gained `font-src 'self'`; nothing is fetched from third parties.
- **Overview:** the page leads with reporting counts and the trend, beside a
  "Needs you" board (unread feedback, error increments in the window, stopped
  reporting). The overview handler now also loads the window's error summary.
- **Charts:** the SVG stretches to its container and its axis labels are
  HTML, so text no longer scales with chart width. Line charts have hover
  columns instead of dots.
- **Settings:** fields are grouped into Collection, Retention and Labels, with
  shorter labels and units. Product settings show the inherited system default
  as the placeholder. Alert destination fields show only for the selected type,
  using pure-CSS `:has()`.
- **Wording:** throughout, labels are shortened and redundant headings
  removed.
- **Copy-check test updates:** the tests asserting page text now look for
  "Reports" instead of "Telemetry snapshots" and "Observations" instead of
  "Metric observations". The token assertions moved to `/tokens`.
- **Deferred:** no dark theme, and no relative ("3 days ago") timestamps.
- **Finish-review fixes:**
  - **Distribution charts:** numeric buckets now sort by their lower bound.
    They were sorted as text, which put `1.0e+09` before `1.5e+08`.
  - **Bucket labels:** the dashboard shows them in the metric's units. The
    API labels are unchanged.
  - **Number formatting:** whole numbers get thousands separators, and chart
    maximums round up to a clean value.
  - **Headline metrics:** they show which headline environments they cover.
  - **Installation reports:** they render as name/value pairs instead of raw
    JSON, with zero error counts left out.
  - **Status stamps:** normal states are now plain text, so stamps mark only
    exceptions.
  - **Narrow screens:** the version route line becomes a station list, and the
    product tabs wrap instead of being clipped.
  - **Detector:** `flat-type-hierarchy` is suppressed for `dashboard.html`,
    because the tight type scale is intentional for an Operate surface.

## Milestone: operator sign-in

- The private dashboard now uses a server-rendered sign-in form in the
  Station Timetable design. Operators return to the page and filters they
  opened, and can sign out from the dashboard header.
- Sessions are held in memory for up to eight hours, capped at 256 active
  sessions, and cleared at restart. (Superseded — sessions are now stored in
  the database; see [limits](limits.md).) Sign-out revokes the current session.
  Login keeps the existing Argon2id verification and throttling. Browser
  forms use same-origin checks and a CSRF token tied to the login form or
  session. HTTPS origins get Secure cookies, including behind a configured
  private TLS proxy. The admin API continues to use Bearer tokens.
- Docker test and vet checks passed with 30 tests passed and two opt-in
  tests skipped. Chromium verified desktop and mobile rendering, focus,
  credential errors, the return link and sign-out. The final visual review
  ran inline because the project hook blocked the separate reviewer.

## Product deletion (settings page)
- Added a "Delete this product" disclosure at the bottom of product settings. The operator must type the exact product name, then press a large red button. `POST /products/{slug}/delete` checks the name and deletes the product and all its data in one transaction. Decision: confirmation matches the display name (as requested), not the slug.

## Feedback inbox actions
- Opening new feedback marks it read. Mark unread and Archive return to the inbox; archived messages can be unarchived to read. The status selector is removed, while priority, tags and notes remain editable. The API's GET behavior is unchanged.
- Docker test and vet checks passed: 32 tests passed, two skipped.


## Test runner structure gate

On clean main at `60078a1`, `time scripts/test` took 8.087 s overall
(7.4 s inside the runner) and reported 32 passes and two existing opt-in
skips. Baseline per-test times are in
`dist/test-runs/run-20261202-013542-5/tests.txt`; the matching metadata
and `dist/test-runs/history.tsv` identify the command and checkout.
Machine and runtime: 6 CPUs, 20,971,421,696 bytes RAM, 196 GiB volume with
131 GiB free, Linux 6.12.118 amd64, Docker 29.10.1, Go 1.26.11 in
`golang:1.26-bookworm` (image ID `ea47ee45f128`).

The offline fixtures cover a clean run, recorded failures, runner death,
a load failure, a foreign crash frame and a count mismatch. Live probes
reported the expected assertion and abort lines (16 and 23). The exact
filter selected only `protocol/TestVectors`. After probe removal, the
full suite passed 32 tests with two skips in 24.288 s overall
(`run-20261202-055221-243750964-7Z91tP`; source/cache state differs from
the initial baseline). The workspace agent instructions already require
reading `failures.txt` before individual logs or `raw.log`.


## Test optimisation pass

- Consolidated package build and vet into one cached `go test -c -vet=all`
  operation and added configurable package lanes. Package discovery overlaps
  compilation, while per-package `t.Parallel()` remains independently sized.
- Kept `TestSDKCancelAndDNT` serial because it changes process-wide
  `DO_NOT_TRACK`. Other protocol and SDK tests are isolated and parallel. The
  Retry-After test uses Go virtual time with an HTTP client/server over an
  in-memory connection, retaining its full time-window assertion.
- The runner records command, checkout, toolchain, host/container resources,
  phases, and per-test timings. The prior standalone agent instructions already
  contained the read-from-disk rule, so no duplicate instructions file was added.

### Warm-cache comparison

The baseline runner from `5d75b0c` and the updated runner used the same source
snapshot at `d8ba72c`, the same `golang:1.26-bookworm` image, shared Go caches,
and the same host. Each command ran three times with the full suite enabled.
Both versions reported 32 passes and three opt-in skips, for 35 test records.

| Runner | Wall times | Median |
| --- | --- | ---: |
| Baseline | 2.744s, 3.006s, 2.873s | 2.873s |
| Updated | 4.137s, 2.757s, 2.660s | 2.757s |

The median improvement is 4%, far below the 3–5× target. The Retry-After test
itself fell from about 1.52 seconds to 2 ms using virtual time, but compilation,
container startup and the server suite dominate the measured run. Host details
were 6 CPUs, 20,479,904 KiB RAM, 133,488,664 KiB filesystem space available,
Linux 6.12.118, Docker 29.10.1, and Go 1.26.11 in the pinned image. Build and
package timing breakdowns are in each run's `phases.tsv`. The full race-enabled
suite also passed 32 tests with three skips in 50.543s, including race build
cost.

The measurements do not justify claiming the requested speedup. Keep the
correctness-preserving parallel tests and virtual-time test, and revisit larger
suite speedups only with a strategy that reduces measured build or container
startup time. No test or assertion was removed or weakened.

## Milestones after the inbox actions

Each of these was committed on `main`; the copy that lived beside the checkout
in `/home/ben/projects/QuollCall/docs` stopped at the feedback inbox work and
is superseded by this file.

- **Shared alert connectors:** reusable destinations live in
  `alert_connectors` with a single system default. Each product chooses a
  connector per event, or follows the system default. Migration `006` moves the
  earlier per-product connector table into `product_alert_rules` and drops it.
  A connector still in use cannot be deleted or lose the default (409).
- **Telegram:** a fourth destination type. The bot token is the write-only
  secret, the chat is a numeric ID or `@name`, and only `ok: true` counts as
  accepted.
- **Configurable public root redirect:** `System → Public Redirect` stores a
  URL that the public listener answers `GET /` with a 307, or 404 when unset.
- **Product list shortcuts:** each row links straight to Installations,
  Metrics, Errors, Feedback and Settings from a fixed end-aligned group.
- **Settings tabs:** product settings split into General, Alerts and Delete
  product; System splits into Storage & Backups, Connectors, Product Defaults
  and Public Redirect. POST routes and their redirects are unchanged.
- **Feedback inbox actions:** opening new feedback marks it read. Bulk and row
  actions follow the selected status (New: Mark read, Archive; Read: Mark
  unread, Archive; Archived: Unarchive) and return to the same filtered inbox.
  The status selector in the editor is gone; priority, tags and notes remain.
  Rows keep a fixed two-slot action grid so buttons line up.
- **Product deletion:** a typed-name confirmation deletes a product and all its
  rows in one transaction. The confirmation matches the display name, as
  requested, not the slug.
- **Read-only tokens in the dashboard:** a Bearer token browses the same pages
  as the operator, with a notice, no write forms, 403 `read_only_token` on
  any write, and opening a feedback message does not mark it read. A
  read/write token sees the writable dashboard, including token management
  and ending any or all sessions, so it is an operator credential.
- **Automatic delivery logging:** the SDK and Python client record whether
  automatic telemetry was accepted, never payloads or identities.
- **Favicon:** an inline SVG yellow square with an ink outline and a black Q,
  served from `/assets/favicon.svg`.

## Test baseline

`scripts/test` on clean `main` at `8d9861c`, 2026-12-05: 40 passed, 0 failed,
0 errors, 3 skipped (the opt-in `TestLocalLoad`, `TestProofCalibration` and
`TestPythonSDKInterop`), 0 crashes. Run
`run-20261205-170208-502944128-YTz57v` took 3.222 s with 6 workers in the
pinned `golang:1.26-bookworm` image, Go 1.26.11, Docker 29.10.1, Linux
6.12.118, 6 CPUs and 20,479,904 KiB RAM. The tree has 43 test functions; the
earlier entries in this file count 30 and 32, which predates the tests added
since. The race-enabled run (`QC_RACE=1`) passed the same 40 with 3 skips in
16.738 s.

## Documentation reconciliation

Each documentation statement was checked against the code and tests. The
limits previously scattered across the docs are now collected in
[limits](limits.md). The fixes that changed meaning rather than wording:

- The README quick start named `:latest`, which the release workflow never
  publishes; it now pins `1.0.0-rc.1`, matching the deploy docs.
- The Go SDK guide described the collector origin as if it were optional and
  its example omitted it. `Config.ServerURL` is required; the example and text
  now say so, and the Go error values are listed.
- `docs/protocol.md` now describes the public listener's `GET /` and
  `GET /healthz`, the 1,024-version catalogue cap, and that a registered
  identity's difficulty is recorded rather than enforced on later reports.
- `docs/admin-api.md` now lists the dashboard routes the UI relies on (CSV
  export, bulk feedback, metric allowlist, destinations, delete), the
  `resource_limit` and read-only refusal ordering, and that a read/write token
  can reach token management through the dashboard.
- `docs/privacy.md` states the 10,000-rows-per-minute dedup cleanup, the
  90-day delivery records, feedback left behind by an expired identity, and
  `secure_delete`.
- `deploy/README.md` now gives the password and hash bounds, the healthcheck
  address caveat, the server-wide registration budget, trusted-proxy bounds,
  Telegram and the retry matrix, backup verification and naming, WAL and
  capacity targets, and the newer-schema refusal.
- `docs/sdk.md` no longer implies a Python figure was benchmarked in CI.
- The README links no longer escape the repository: `docs/benchmark.md` now
  exists inside it.

No test, assertion or bound was changed to fit a document. Two behaviours were
left as they are and documented instead of changed: a read/write token can
manage tokens through the dashboard, and a product's registration budget is
shared server-wide.

## Milestone: sessions in the database

- Browser sign-ins moved from an in-memory map to an `admin_sessions` table, so a
  restart no longer signs the operator out. The cookie still carries a 32-hex
  random token, but only its SHA-256 is stored, as with API tokens.
- A session now ends after 12 hours without activity and at most 24 hours after
  sign-in. A new "Keep me signed in" box on the sign-in form gives a persistent
  cookie with a 7-day sliding idle window under a 30-day ceiling.
- The dashboard gained a **Sessions** page: device, address, sign-in time, last
  seen and latest end for every sign-in, with per-row sign-out and a "Sign out
  every other device" action. A read-only API token sees the page without its
  controls. Expired rows are pruned in the maintenance cycle.
- Last-seen writes are throttled to one a minute per session so browsing does not
  turn every page load into a SQLite write. The 256-session cap is enforced at
  insert, answering 503 as before.
- Docker `go build`, `go vet` and the test suite passed (48 passed, three
  opt-in tests skipped). The new tests cover restart persistence, sliding idle
  expiry against the absolute cap, the session cap, revocation, pruning, and the
  read-only token view. Rendering was reviewed in the template only; this
  milestone had no browser session for a screenshot review.
