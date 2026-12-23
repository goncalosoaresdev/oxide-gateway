# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **New engine: one non-blocking event loop per CPU core.** Replaces the thread-per-connection engine. Idle clients no longer exhaust the workers, HTTP/2 streams run in parallel, and responses stream as PHP produces them.
- **Breaking:** `protocol = "h2c"` and the `h2c_*` upstream settings are gone. OxidePHP speaks HTTP/1.1 only, so they could never work with it.
- **Breaking:** `server.trust_forwarded_headers` now defaults to `false`. Use the new `server.trusted_proxies` to name your load balancers.
- **Breaking:** paths with `.` or `..` segments are answered with `400`.
- `upstreams.*.retries` defaults to `1` and `pool_max_idle_per_host` to `256` per core.
- Six libc socket functions are now declared in `package.blood`.

### Added
- `auth.*.cache_by_uri`: caches auth decisions per URL, for auth services that decide by URL.
- `server.trusted_proxies`, `server.keepalive_timeout_secs`, `server.drain_grace_secs`.
- `tests/integration`: the gateway image against real OxidePHP containers, also in CI.

### Fixed
- PHP and per-IP rate limits saw `127.0.0.1` instead of the client address.
- A `HEAD` request could fill the edge cache with an empty body.
- A response PHP had already compressed was cached and served to clients that cannot decode it.
- Client-supplied identity headers (`X-User-Id`, ...) reached PHP on routes without auth.
- A `POST` whose response failed midway was sent to PHP twice.
- A JWT with an unknown `kid` was checked against the first JWKS key.
- A cache purge could be undone by a request already in flight.
- Under more than 64 concurrent requests per core, upstream connections were reopened until local ports ran out.

### Changed
- **Ported Oxide Gateway from Rust to Pure Blood (`v0.0.20`)**: full feature-parity rewrite in pure Blood, matching the OxidePHP Blood runtime port:
  - Native `pkg/toml` configuration loader with `${VAR}` / `${VAR:-default}` interpolation, validation (`--check-config`), and hot live reload (`SIGHUP` / `POST /_oxide/reload`) with idle upstream pool cleanup.
  - Native `pkg/http` (`H2Conn`, `next_head`, `ChunkedDecoder`, `ClientFetch`), `pkg/tls` / `pkg/tls.io` (pure-Blood TLS 1.3 with ALPN `h2` + `http/1.1`), `pkg/cache` (`ShardedCache` TinyLFU), `pkg/ratelimit` (`ShardedKeyedLimiter` GCRA), `pkg/redis` (RESP2 auth lookup, write-through, and Pub/Sub invalidation), and `std.compress.{zstd,gzip}` / `std.crypto` / `std.hash.blake3`.
  - Complete unit and end-to-end integration test suite (`src/gateway_tests.blood`) plus multi-stage Blood `Dockerfile` with optional 2-pass LLVM PGO (`ENABLE_PGO=1` via `--pgo-train`).

### Added
- **Shared-Nothing Multi-Worker Mode (`server.thread_per_core`)**: Linux multi-listener `SO_REUSEPORT` workers each with its own upstream connection pool.
- **Stale-While-Revalidate (`SWR`) & Stale-If-Error (`SIE`) Edge Caching**: supports `stale_while_revalidate_secs`, `stale_if_error_secs`, and RFC 5861 `Cache-Control` directives with singleflight background refresh (`X-Gateway-Cache: STALE` / `STALE-IF-ERROR`) and `edge_cache_stale_hits` metrics.
- **Slow-Client Response Buffering Shield & Non-Cached Edge Compression**: opt-in per-route `buffer_response_bytes` and `compress = true` (`zstd` / `gzip`), with automatic SSE bypass.
- **Unix Domain Socket (`unix://`) Upstreams**: supports `unix:///run/oxide/app.sock` (including active `/healthz` probes over UDS).
- **Speculative Request Hedging (`hedge_after_ms`)**: races secondary upstream nodes for slow idempotent requests across multi-node clusters and closes the slower sibling, tracked via `hedged_requests` / `oxide_gateway_hedged_requests_total`.
- **Opt-In OxidePHP Runtime Header Contract**: propagates `X-Oxide-Deadline-Ms` (`server.propagate_deadline`), ingests in-band `X-Oxide-Load` telemetry (<1ms steering/overload shedding), indexes `X-Oxide-Cache-Tags`, performs read-your-own-writes `X-Oxide-Purge-Tags` invalidation + surgical `POST /_oxide/cache/purge?tag=...`, and strips all internal `X-Oxide-*` headers before external clients.
- **Auth Cache-Skip Diagnostics**: added `cache_skipped_cache_control` counter in `/_oxide/stats` & Prometheus `/metrics` plus a one-time actionable warning when an auth upstream returns `Cache-Control: no-cache` (e.g., Laravel/Symfony's default `no-cache, private`), and updated `examples/gateway.toml` with `respect_cache_control = false` guidance.
- **OxidePHP-Aligned Edge Latency Histograms**: added lock-free `oxide_gateway_request_duration_seconds` Prometheus histograms (by `route` and `status_class`, matching OxidePHP's exact 12 bucket boundaries) for side-by-side Grafana comparison.
- **Declarative CORS (`[cors]` / `[routes.cors]`)**: answers `OPTIONS` preflights directly at the edge (`204 No Content`, zero auth/PHP hops) and applies CORS headers to all responses including `4xx`/`5xx` gateway errors.
- **Standalone Pure-Blood TLS 1.3 Termination (`[server.tls]`)**: pure-Blood TLS 1.3 with ALPN `h2` + `http/1.1` negotiation and automatic `X-Forwarded-Proto: https`.
- **Built-in Profile-Guided Optimization (PGO)** (`ENABLE_PGO=1` in `Dockerfile` and `.github/workflows/release.yml`, driven by `oxide-gateway --pgo-train`).
- **Edge Cache Singleflight Stampede Coalescing**: concurrent cold misses for the same GET cache key coalesce into a single upstream OxidePHP call (`X-Gateway-Cache: COALESCED` + `edge_cache_coalesced` metrics).

## [0.0.2] - 2026-12-21

### Added
- **OxidePHP Deep Integration**: live `/_oxide/stats` telemetry scraping (`active_workers`, `in_flight`, `peak_php_memory_mb`, `worker_recycles`), worker-saturation-normalized Peak-EWMA load balancing, and proactive `503 Retry-After` overload shedding (`overload_in_flight_per_worker`).
- **Striped HTTP/2 (`h2c`) Upstreams & Tuned Windows**: multi-socket `h2c_connections` striping with configurable `1 MiB` stream / `4 MiB` connection flow-control windows.
- **Dynamic Async DNS Discovery**: periodic `dns_refresh_secs` expansion of multi-A-record ECS/Kubernetes service names into individual load-balanced nodes.
- **Edge Response Cache + Compression**: opt-in per-route GET response caching (`[routes.cache]`) with `Vary` partitioning, `ETag` / `304 Not Modified`, and lazy `zstd` / `gzip` compression.
- **cgroup v1/v2 CPU Quota Detection**: sizes worker threads automatically to container vCPUs to prevent Linux CFS throttling.

## [0.0.1] - 2026-12-21

### Added
- Initial Oxide Gateway release for OxidePHP microservices: declarative TOML config, specificity routing, 3-tier auth engine (in-memory BLAKE3 cache + local JWT/JWKS + direct Redis + upstream subrequest), anti-spoofing, HMAC-SHA256 signing, `h2c` upstream multiplexing, GCRA rate limiting, isolated admin listener, and Docker/CI workflows.
