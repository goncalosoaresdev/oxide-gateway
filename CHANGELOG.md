# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Shared-Nothing Thread-Per-Core Mode (`server.thread_per_core`)**: dedicated `current_thread` Tokio workers per vCPU with worker-local direct `h2c` `SendRequest` slots, worker-local `http1` pools, Linux multi-listener `SO_REUSEPORT` RSS distribution, and background `h2c` connection pre-warming (`prewarm_h2c`).
- **Stale-While-Revalidate (`SWR`) & Stale-If-Error (`SIE`) Edge Caching**: supports `stale_while_revalidate_secs`, `stale_if_error_secs`, and RFC 5861 `Cache-Control` directives with singleflight background refresh (`X-Gateway-Cache: STALE` / `STALE-IF-ERROR`) and `edge_cache_stale_hits` metrics.
- **Slow-Client Response Buffering Shield & Non-Cached Edge Compression**: opt-in per-route `buffer_response_bytes` (frees OxidePHP workers immediately) and `compress = true` (`zstd` / `gzip` via `zlib-rs`), with automatic SSE bypass and zero-failure `ProxyBody::Prefixed` streaming fallback.
- **Unix Domain Socket (`unix://`) Upstreams**: supports `unix:///run/oxide/app.sock` for both `h2c` and `http1` (including active `/healthz` probes over UDS).
- **Speculative Request Hedging (`hedge_after_ms`)**: races secondary upstream nodes for slow idempotent requests across multi-node clusters and cancels slower streams (`h2c` `RST_STREAM`), tracked via `hedged_requests` / `oxide_gateway_hedged_requests_total`.
- **Opt-In OxidePHP Runtime Header Contract**: propagates `X-Oxide-Deadline-Ms` (`server.propagate_deadline`), ingests in-band `X-Oxide-Load` telemetry (<1ms steering/overload shedding), indexes `X-Oxide-Cache-Tags`, performs read-your-own-writes `X-Oxide-Purge-Tags` invalidation + surgical `POST /_oxide/cache/purge?tag=...`, and strips all internal `X-Oxide-*` headers before external clients.
- **Auth Cache-Skip Diagnostics**: added `cache_skipped_cache_control` counter in `/_oxide/stats` & Prometheus `/metrics` plus a one-time actionable warning when an auth upstream returns `Cache-Control: no-cache` (e.g., Laravel/Symfony's default `no-cache, private`), and updated `examples/gateway.toml` with `respect_cache_control = false` guidance.
- **OxidePHP-Aligned Edge Latency Histograms**: added lock-free sharded `oxide_gateway_request_duration_seconds` Prometheus histograms (by `route` and `status_class`, matching OxidePHP `v0.0.4`'s exact 12 bucket boundaries) for side-by-side Grafana comparison.
- **Declarative CORS (`[cors]` / `[routes.cors]`)**: answers `OPTIONS` preflights directly at the Rust edge (`204 No Content`, zero auth/PHP hops) and applies CORS headers to all responses including `4xx`/`5xx` gateway errors.
- **Standalone Rustls TLS Termination (`[server.tls]`)**: pure-Rust TLS with ALPN `h2` + `http/1.1` negotiation and automatic `X-Forwarded-Proto: https`.
- **Built-in Profile-Guided Optimization (PGO)** (`ENABLE_PGO=1` in `Dockerfile` and `.github/workflows/release.yml`, driven by `oxide-gateway --pgo-train`) with `x86-64-v2` / ARM64 `+lse` release target flags and tuned `mimalloc` purge settings.
- **Edge Cache Singleflight Stampede Coalescing**: concurrent cold misses for the same GET cache key coalesce into a single upstream OxidePHP call (`X-Gateway-Cache: COALESCED` + `edge_cache_coalesced` metrics).

### Changed
- **Hot-Path Contention & Allocation Overhaul**: sharded `ShardedCounter` & 4-way sharded histograms, `IdentityBuildHasher` on Moka + `xxh3_128` edge cache keys + stack `blake3::hash`, zero-SipHash flat-slice/`FxHashMap` `Router`, Edge Cache short-circuit before request header mutation + pre-built cached response `HeaderMap`, `const HeaderName` / `StandardHeader` probes, per-second cached HMAC outcomes, worker-pinned sharded HTTP/1.1 pools, `64 KiB` HTTP/2 frames, `flate2` `zlib-rs`, boxed cold miss futures, JWKS refresh singleflight, pre-compiled Redis key templates, and keep-alive body draining on auth/health probes.

### Changed
- **O(path-depth) Segment Radix Trie Router & Pre-Linked Routes**: replaced linear prefix scan + `Vec<Method>` with a segment trie + `u16` `MethodMask` bitmask and pre-linked `Arc` handles to upstreams, auth policies, rate limiters, and edge caches (zero `HashMap` lookups per request).
- **128-Byte Cache-Line-Padded Atomics & Zero-Alloc Fast Paths**: padded hot counters (`CachePadded<T>`) to eliminate cross-core false sharing, pre-serialized `/healthz` responses, pre-computed per-connection client IP `HeaderValue`, added zero-alloc stack `u64` header formatting, enabled Unix `SO_REUSEPORT`, `http1().pipeline_flush(true)`, and tuned inbound HTTP/2 adaptive flow-control windows (`1 MiB` / `4 MiB`).

## [0.0.2] - 2026-12-21

### Added
- **OxidePHP Deep Integration**: live `/_oxide/stats` telemetry scraping (`active_workers`, `in_flight`, `peak_php_memory_mb`, `worker_recycles`), worker-saturation-normalized Peak-EWMA load balancing, and proactive `503 Retry-After` overload shedding (`overload_in_flight_per_worker`).
- **Striped HTTP/2 (`h2c`) Upstreams & Tuned Windows**: multi-socket `h2c_connections` striping with configurable `1 MiB` stream / `4 MiB` connection flow-control windows.
- **Dynamic Async DNS Discovery**: periodic `dns_refresh_secs` expansion of multi-A-record ECS/Kubernetes service names into individual load-balanced nodes.
- **Edge Response Cache + Compression**: opt-in per-route GET response caching (`[routes.cache]`) with `Vary` partitioning, `ETag` / `304 Not Modified`, and lazy `zstd` / `gzip` compression.
- **cgroup v1/v2 CPU Quota Detection**: sizes Tokio worker threads automatically to container vCPUs to prevent Linux CFS throttling.

### Changed
- **Zero-Allocation Hot Path**: replaced `BoxBody` with concrete `ProxyBody` enum, mutated request/response headers in-place without `HashSet`/`HeaderMap` copies, pre-baked Moka auth cache outcomes into `Arc`, constructed upstream URIs via `Uri::from_parts` with pre-parsed `Authority`, and upgraded the rate limiter to a lock-free atomic GCRA with zero-alloc `&str` lookups.

## [0.0.1] - 2026-12-21

### Added
- Pure-Rust API Gateway built on Tokio, Hyper 1.5 (HTTP/1.1 & HTTP/2 `h2c`), Moka, and `mimalloc`.
- Declarative TOML configuration (`gateway.toml`) with `${VAR}` / `${VAR:-default}` environment variable interpolation, startup validation (`--check-config`), and zero-downtime live reload (`SIGHUP` / `POST /_oxide/reload`).
- Nginx-compatible specificity routing (`exact` > longest segment-aware `prefix`, with optional HTTP method filters and `strip_prefix`).
- Reusable auth subrequest policies with **BLAKE3**-hashed in-memory `moka` caching, **singleflight** stampede coalescing, `Cache-Control: max-age` / `no-store` compliance, `X-Auth-Cache: GATEWAY-HIT` observability, automatic anti-spoofing header stripping, and optional **HMAC-SHA256** signed context headers.
- Local JWT & JWKS verification (`HS256`/`384`/`512`, `RS256`/`384`/`512`, `ES256`/`384`, `EdDSA`) in `standalone` or fail-fast `prefilter` mode with automatic claim-to-header mapping and `exp`-clamped cache TTLs.
- Direct async Redis auth-context cache lookup (`{token_sha256}`, `{token_blake3}`, `{header:...}`, `{jwt:...}` key templates) with optional write-through caching and Redis Pub/Sub real-time cache invalidation across gateway replicas.
- Native **OxidePHP** upstream integration: HTTP/2 cleartext (`h2c`) upstream multiplexing, active `/healthz` probes detecting `503 {"status":"draining"}` on `SIGTERM`, Peak-EWMA + least-in-flight load balancing, circuit breaker, and idempotent retries.
- Zero-copy streaming reverse proxy with streaming body size cap (`413`), SSE / `BinaryFileResponse` pass-through, RFC 9110 hop-by-hop header stripping, `X-Request-Id` propagation, and per-IP or per-header token-bucket rate limiting (`429`).
- Isolated admin listener (`127.0.0.1:9090`) exposing `/healthz`, `/_oxide/stats` (JSON), `/metrics` (Prometheus), `POST /_oxide/cache/purge`, and `POST /_oxide/reload`.
- Drop-in `examples/gateway.toml`, minimal non-root Docker image, Docker Compose template, and GitHub Actions CI + multi-arch (`linux/amd64`, `linux/arm64`) GHCR release workflows.
