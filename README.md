# Oxide Gateway

[![CI](https://github.com/goncalosoaresdev/oxide-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/goncalosoaresdev/oxide-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Built for OxidePHP](https://img.shields.io/badge/Built%20for-OxidePHP-orange.svg)](https://github.com/goncalosoaresdev/oxidephp)

High-performance, pure-Rust API Gateway purpose-built for **[OxidePHP](https://github.com/goncalosoaresdev/oxidephp)** microservices (Tokio + Hyper HTTP/1.1 & HTTP/2 `h2c` + Moka + `mimalloc`).

Designed as a drop-in, zero-overhead replacement for Nginx API gateways using `auth_request` subrequests — eliminating per-request auth hops, HTTP/1.1 upstream bottlenecks, and copy-pasted location blocks.

---

## Key Features

- **3-Tier Zero-PHP Auth Engine**
  - **Tier 1 — In-Memory Moka Cache + Singleflight**: Caches verified auth contexts in Rust RAM keyed by a **BLAKE3** hash of `(Authorization, X-Tenant-Id, X-Workspace-Id)` (raw tokens are never stored in cache keys or logs), coalescing concurrent bursts into **1** resolution (`X-Auth-Cache: GATEWAY-HIT`).
  - **Tier 2a — Local JWT & JWKS Verification**: Validates `HS*` / `RS*` / `ES*` / `EdDSA` JWTs and auto-refreshing JWKS endpoints directly in Rust (`mode = "standalone"` for zero-dependency stateless auth, or `mode = "prefilter"` to reject invalid/expired tokens at the edge before touching Redis or PHP, emitting `X-Auth-Cache: JWT-LOCAL`).
  - **Tier 2b — Direct Redis Auth Cache & Pub/Sub Invalidation**: Reads auth context JSON directly from Redis (`{token_sha256}`, `{token_blake3}`, `{header:...}`, `{jwt:...}` key templates, `X-Auth-Cache: REDIS-HIT`) with optional write-through and real-time Redis Pub/Sub invalidation across all gateway replicas.
  - **Tier 3 — Upstream Subrequest Fallback**: Transparently falls back to `/api/internal/verify` on cache misses, honoring `Cache-Control: max-age` / `no-store`.
- **Automatic Anti-Spoofing & Optional HMAC Context Signing** — Automatically strips untrusted client-supplied headers (`X-Gateway-Secret`, `X-User-Id`, `X-Permissions`, `X-Features`, etc.) before injecting verified auth headers, with optional HMAC-SHA256 signed context headers (`X-Gateway-Signature` + `X-Gateway-Timestamp`).
- **Native OxidePHP Integration**
  - **Striped HTTP/2 (`h2c`) Upstream Multiplexing** — Stripes concurrent requests across multiple persistent HTTP/2 sockets (`h2c_connections`) with tuned `1 MiB` / `4 MiB` flow-control windows and HPACK header compression directly to OxidePHP's Hyper HTTP/2 server.
  - **Live OxidePHP Worker-Saturation Load Balancing & Overload Shedding** — Actively probes `/healthz` (ejecting `503 {"status":"draining"}` on `SIGTERM`) and optionally scrapes OxidePHP's `/_oxide/stats` (`active_workers`, `in_flight`, `peak_php_memory_mb`) to steer traffic away from saturated PHP worker pools and shed overload cleanly with `503 Retry-After`.
  - **Dynamic Async DNS Discovery** — Periodically resolves multi-A-record ECS/Kubernetes service names into individual load-balanced nodes while preserving EWMA & OxidePHP telemetry.
- **Zero-Allocation Hot Path & Edge Offloading**
  - Concrete zero-boxing `ProxyBody`, in-place header sanitization, pre-baked Moka auth outcomes, lock-free atomic GCRA rate limiting, and cgroup v1/v2 CPU-quota-aware Tokio thread sizing.
  - Opt-in per-route **Edge Response Cache** (`moka` + `ETag`/`304 Not Modified` + lazy `zstd`/`gzip` compression + `Vary` tenant partitioning).
- **Zero-Downtime Operations, Observability, CORS & TLS** — Graceful `SIGTERM`/`SIGINT` draining, live config reload via `SIGHUP` or `POST /_oxide/reload`, on-demand cache purge (`POST /_oxide/cache/purge`), JSON stats (`/_oxide/stats`), Prometheus `/metrics` with OxidePHP-aligned `oxide_gateway_request_duration_seconds` histograms (by `route` and `status_class`) and `cache_skipped_cache_control` diagnostics, declarative `[cors]` (edge `OPTIONS` preflight + error-response headers), and optional pure-Rust Rustls `[server.tls]` (ALPN `h2` + `http/1.1`).

---

## Quick Start

### 1. Build & Run Tests in Docker

```bash
# Run rustfmt, clippy, and full unit + integration test suite
docker build --target test .

# Build minimal production runtime image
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
| `/_oxide/cache/purge` | `POST` | Flush all in-memory auth caches immediately |
| `/_oxide/reload` | `POST` | Validate and hot-swap `gateway.toml` without dropping connections |

---

## Contributing & Community

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

- **Security issues**: Please report vulnerabilities privately per [SECURITY.md](SECURITY.md).
- **Changelog**: See [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under the [MIT License](LICENSE).
