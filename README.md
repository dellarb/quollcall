# QuollCall

![Status: Development](https://img.shields.io/badge/status-development-red?style=for-the-badge)

> [!CAUTION]
> **Development build — public test.** QuollCall is under active development
> and is being opened to the public for early testing. Expect breaking changes
> and incomplete features. Do not rely on it for production data yet.

QuollCall collects opt-in installation telemetry and explicitly submitted
feedback for self-hosted software. It runs as one Go binary in one container
with SQLite. Tiller Router and Mammoth Mail can integrate with the same public
protocol used by any other product.

The private dashboard shows reporting installations, version adoption,
metric charts, observed error increments and a feedback inbox. Operators can
create products, configure collection, triage feedback, manage API tokens and
take consistent SQLite backups. Metrics and error codes are discovered from
approved reports. Headline metrics are selected by the operator.

## Local quick start

The simple Compose setup uses a username and password in the file and publishes
both ports on all network interfaces. Replace `change-this-password` with your
own password (12 or more characters), and use this example only on a trusted
network.

```yaml
# Minimal QuollCall: one container, one data folder, ports on all interfaces.
# Setup and run steps are in README.md. For production use deploy/docker-compose.yml.
services:
  init-data:
    image: alpine:3.22
    user: "0:0"
    environment:
      DATA_UID: "65532"
      DATA_GID: "65532"
    volumes:
      - ./data:/data
    read_only: true
    cap_drop: [ALL]
    cap_add: [CHOWN]
    security_opt:
      - no-new-privileges:true
    command: >-
      sh -ec 'for id in "$$DATA_UID" "$$DATA_GID"; do
        case "$$id" in ""|*[!0-9]*) echo "UID and GID must be numeric" >&2; exit 1;; esac;
      done;
      owner=$$(stat -c %u /data);
      if [ "$$owner" = 0 ]; then
        entries=$$(ls -A /data);
        if [ -z "$$entries" ]; then chmod 700 /data; chown "$$DATA_UID:$$DATA_GID" /data; fi;
      fi'
  quollcall:
    image: ghcr.io/dellarb/quollcall:1.0.0-rc.1
    depends_on:
      init-data:
        condition: service_completed_successfully
    environment:
      QUOLLCALL_ADMIN_USER: operator
      QUOLLCALL_ADMIN_PASSWORD: change-this-password
      # QUOLLCALL_PUBLIC_URL: http://quollcall.example.com
      # QUOLLCALL_ADMIN_ORIGIN: http://quollcall.example.com
    ports:
      - "8080:8080" # public ingestion
      - "8081:8081" # private dashboard and admin API
    volumes:
      - ./data:/data
    restart: unless-stopped
```

Save this as `examples/simple/docker-compose.yml` (an identical copy is in the
checkout). From the repository root, pull the published image, or build it:

```sh
docker pull ghcr.io/dellarb/quollcall:1.0.0-rc.1
docker build -t ghcr.io/dellarb/quollcall:1.0.0-rc.1 .
cd examples/simple
```

Compose prepares a new, empty data directory automatically using a short-lived
Alpine container. Existing non-empty data directories are left unchanged; make
them writable by UID/GID 65532 if needed. Start the service and check it.

```sh
docker compose up -d
curl --fail http://127.0.0.1:8080/healthz
```

Open the private dashboard at [http://localhost:8081/](http://localhost:8081/),
sign in as `operator` with your password, and create a product with slug
`example`.

Run the independent Go consumer with Go 1.26 or newer. It reports only when
opted in and sends the sample feedback after turning reporting off.

```sh
cd ../../examples/consumer
go run . -server http://127.0.0.1:8080 -local-http -product example \
  -opt-in -for 60s -feedback 'This feedback was submitted explicitly.'
```

See the [deployment guide](deploy/README.md) for release artifacts, private
proxy setup, backup restore, and moving an installation.

## Testing

```sh
scripts/test                  # whole suite, short summary on stdout
scripts/test TestSDK          # filter (passed verbatim to go test -run)
scripts/test --exact TestVectors
scripts/test --last           # reprint the newest summary
scripts/test --full TestVectors
scripts/test --prune --keep 20
```

Detail goes to `dist/test-runs/<run>/` (`latest` links the newest):
`summary.txt`, `failures.txt` with source lines, `detail/<package>/<Test>.log`,
`raw.log`, `meta.txt`, `tests.txt`, and a `history.tsv` ledger one level up.
Never re-run to see more output. Start with `failures.txt`, then read the
individual test log and `raw.log` for more detail. The runner uses local
Go 1.26+ if present, otherwise the pinned
`golang:1.26-bookworm` container with no network. Set `QC_ENGINE=local|docker`,
`QC_TIMEOUT` (seconds) or `QC_RACE=1` to override. `QC_PACKAGE` accepts a Go
package pattern. `QC_SHARDS` controls package lanes and `QC_TEST_PARALLEL`
controls `t.Parallel()` tests. Both default to `QC_WORKERS`, which defaults to
the detected CPU count. Set concurrency to `1` for serial execution. The
runner records discovery, build, per-package, test, and formatting timings.

The engine compiles and vets packages in one cached
`go test -c -vet=all` operation while discovering package lanes. Set
`QC_DISCOVER_PARALLEL=0` to run discovery first. Go uses stable output paths
to reuse unchanged test binaries alongside its module and build caches.
Each run executes the selected test bodies. Set `QC_BINARY_CACHE=0` for a
private binary output directory. Container `/tmp` is tmpfs by default.
Set `QC_MEM_MB` to change the memory limit (default half
the detected RAM), `QC_TMPFS_MB` to change scratch (`0` disables tmpfs), and
`QC_CACHE` to change the module/build cache (default `../.build-cache`).
The `internal/server` tests use private `t.TempDir()` databases and `httptest`
ports. Serial tests have specific constraints. `TestAdminHash` and
`TestSDKCancelAndDNT` use process-wide environment variables. `TestRetryAfterDefersNextReport`
also sets `DO_NOT_TRACK`. `TestPythonSDKInterop` coordinates with an external
Python process through a port and marker file. `TestProofCalibration` measures
proof solving time and runs alone so other tests do not distort the sample.
Other protocol and SDK tests use per-test scratch and can run concurrently.
`scripts/selftest` checks the runner itself offline. Load and calibration
tests stay skipped unless `QUOLLCALL_LOAD=1` or `QUOLLCALL_CALIBRATE=1`.

## Integration and data

- Embed the headless Go SDK as `github.com/dellarb/quollcall/sdk`. The app
  controls consent, callbacks and feedback preview. [SDK guide](docs/sdk.md)
- Other clients can implement the Ed25519-signed v1 wire protocol.
  [Protocol and test vectors](docs/protocol.md)
- Read data or manage records through the private Bearer API.
  [Administration API](docs/admin-api.md)
- Interpret the dashboards as measurements of reporting installations.
  Counter gaps and lost history cannot be reconstructed.
  [Analytics definitions](docs/analytics.md)
- Check every fixed bound and default in one place.
  [Limits and defaults](docs/limits.md)
- Stable installation IDs are pseudonymous. No IPs, user agents or raw
  telemetry request bodies are persisted. Explicit feedback may contain
  personal information. [Privacy details](docs/privacy.md)

QuollCall does not send its own telemetry. The SDK and protocol use the Go
standard library. Those two directories carry MIT licenses, and
`sdk-python/` does too. The collector and dashboard are licensed
AGPL-3.0-only. See [LICENSE](LICENSE), each package's license file and
[sdk-python/README.md](sdk-python/README.md).

The release candidate uses a provisional proof difficulty. See
[local measurements](docs/benchmark.md),
[implementation status](docs/implementation-status.md) and
[limits and defaults](docs/limits.md). The Raspberry Pi 4 calibration is
still outstanding.

## Public listener

The public listener answers `POST /v1/telemetry`, `POST /v1/feedback`,
`GET /healthz` and, when an operator sets one, `GET /` as a redirect to the
public root URL. It serves no dashboard, API or asset route.
