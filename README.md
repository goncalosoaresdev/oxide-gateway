# Oxide Gateway

[![CI](https://github.com/goncalosoaresdev/oxide-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/goncalosoaresdev/oxide-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Built for OxidePHP](https://img.shields.io/badge/Built%20for-OxidePHP-orange.svg)](https://github.com/goncalosoaresdev/oxidephp)

High-performance, pure-**Blood** (`v0.0.20`, zero C FFI) API Gateway purpose-built for **[OxidePHP](https://github.com/goncalosoaresdev/oxidephp)** microservices (native HTTP/1.1 & HTTP/2 `h2c` + pure-Blood TLS 1.3 + sharded TinyLFU cache + GCRA rate limiter + native Redis).

Designed as a drop-in, zero-overhead replacement for Nginx API gateways using `auth_request` subrequests — eliminating per-request auth hops, HTTP/1.1 upstream bottlenecks, and copy-pasted location blocks.

---

## Key Features

- **3-Tier Zero-PHP Auth Engine**
  - **Tier 1 — In-Memory Sharded Cache + Singleflight**: Caches verified auth contexts in RAM keyed by a **BLAKE3** hash of `(Authorization, X-Tenant-Id, X-Workspace-Id)` (raw tokens are never stored in cache keys or logs), coalescing concurrent bursts into **1** resolution (`X-Auth-Cache: GATEWAY-HIT`).
  - **Tier 2a — Local JWT & JWKS Verification**: Validates `HS256/384/512`, `RS256/384/512`, `ES256/384`, and `EdDSA` JWTs plus auto-refreshing JWKS endpoints directly in pure Blood (`mode = "standalone"` for zero-dependency stateless auth, or `mode = "prefilter"` to reject invalid/expired tokens at the edge before touching Redis or PHP, emitting `X-Auth-Cache: JWT-LOCAL`).
  - **Tier 2b — Direct Redis Auth Cache & Pub/Sub Invalidation**: Reads auth context JSON directly from Redis (`{token_sha256}`, `{token_blake3}`, `{header:...}`, `{jwt:...}` key templates, `X-Auth-Cache: REDIS-HIT`) with optional write-through and real-time Redis Pub/Sub invalidation across all gateway replicas.
  - **Tier 3 — Upstream Subrequest Fallback**: Transparently falls back to `/api/internal/verify` on cache misses, honoring `Cache-Control: max-age` / `no-store`.
- **Automatic Anti-Spoofing & Optional HMAC Context Signing** — Automatically strips untrusted client-supplied headers (`X-Gateway-Secret`, `X-User-Id`, `X-Permissions`, `X-Features`, etc.) before injecting verified auth headers, with optional HMAC-SHA256 signed context headers (`X-Gateway-Signature` + `X-Gateway-Timestamp`).
- **Native OxidePHP Integration**
  - **Striped HTTP/2 (`h2c`) & Unix Domain Socket (`unix://`) Upstreams** — Stripes concurrent requests across persistent HTTP/2 sockets (`h2c_connections`) with tuned `1 MiB` / `4 MiB` flow-control windows and HPACK header compression directly to OxidePHP over TCP or `unix://` UDS.
  - **Live OxidePHP Worker-Saturation Load Balancing & Overload Shedding** — Actively probes `/healthz` (ejecting `503 {"status":"draining"}` on `SIGTERM`), ingests in-band `X-Oxide-Load` headers, scrapes OxidePHP's `/_oxide/stats`, propagates `X-Oxide-Deadline-Ms`, and sheds overload cleanly with `503 Retry-After`.
  - **Dynamic DNS Discovery & Speculative Request Hedging** — Periodically resolves multi-A-record ECS/Kubernetes service names into individual load-balanced nodes and supports speculative request hedging (`hedge_after_ms`) with immediate sibling cancellation.
- **High-Throughput Edge Offloading**
  - O(1) exact + O(path-depth) segment Radix Trie router with `u16` method bitmask, cache-line-padded sharded counters, lock-free sharded GCRA rate limiting, and cgroup v1/v2 CPU-quota-aware worker sizing (`SO_REUSEPORT` on Linux).
  - Opt-in per-route **Edge Response Cache** (TinyLFU + singleflight stampede coalescing + `ETag`/`304 Not Modified` + lazy `zstd`/`gzip` compression + `Vary` tenant partitioning + `SWR`/`SIE` + `X-Oxide-Cache-Tags` / `X-Oxide-Purge-Tags` surrogate-key invalidation), plus non-cached response buffering & edge compression.
- **Zero-Downtime Operations, Observability, CORS & TLS** — Graceful `SIGTERM`/`SIGINT` draining, live config reload via `SIGHUP` or `POST /_oxide/reload` (with clean teardown of superseded upstream pools), on-demand cache purge (`POST /_oxide/cache/purge` and `?tag=`), JSON stats (`/_oxide/stats`), Prometheus `/metrics` with OxidePHP-aligned 12-bucket `oxide_gateway_request_duration_seconds` histograms (by `route` and `status_class`), declarative `[cors]` (edge `OPTIONS` preflight + error-response headers), and optional pure-Blood TLS 1.3 `[server.tls]` (ALPN `h2` + `http/1.1`).

---

## Quick Start

### 1. Build & Run Tests in Docker

```bash
# Run blood check and full unit + E2E integration test suite
docker build --target test .

# Build minimal production runtime image (pass --build-arg ENABLE_PGO=1 for 2-pass LLVM PGO)
docker build -t oxide-gateway:latest .
```

### 2. Validate & Run with the Example Config

```bash
# Validate config syntax and required env vars
docker run --rm \
  -e GATEWAY_SECRET=my-secret \
  -v "$(pwd)/examples/gateway.toml:/etc/oxide-gateway/gateway.toml:ro" \
  oxide-gateway:latest --check-config

# Run gateway on :8080 (admin stats/metrics on 127.0.0.1:9090)
docker run --rm \
  -p 8080:8080 \
  -p 127.0.0.1:9090:9090 \
  -e GATEWAY_SECRET=my-secret \
  -v "$(pwd)/examples/gateway.toml:/etc/oxide-gateway/gateway.toml:ro" \
  oxide-gateway:latest
```

See [`examples/gateway.toml`](examples/gateway.toml) for a complete drop-in replacement of an Nginx `auth_request` gateway.

---

## Admin Endpoints (`127.0.0.1:9090` by default)

| Endpoint | Method | Description |
|---|---|---|
| `/healthz`, `/up` | `GET`, `HEAD` | Liveness/readiness (`200` ok / `503` draining) |
| `/_oxide/stats` | `GET` | Live JSON telemetry (requests, auth cache hit/coalesce counts, per-node EWMA latency & drain status) |
| `/metrics` | `GET` | Prometheus text exposition metrics |
| `/_oxide/cache/purge` | `POST` | Flush all in-memory caches immediately (or `?tag=...` for surrogate-key purge) |
| `/_oxide/reload` | `POST` | Validate and hot-swap `gateway.toml` without dropping connections |

---

## Contributing & Community

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

- **Security issues**: Please report vulnerabilities privately per [SECURITY.md](SECURITY.md).
- **Changelog**: See [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under the [MIT License](LICENSE).
