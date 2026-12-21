# Oxide Gateway

[![CI](https://github.com/goncalosoaresdev/oxide-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/goncalosoaresdev/oxide-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Built for OxidePHP](https://img.shields.io/badge/Built%20for-OxidePHP-orange.svg)](https://github.com/goncalosoaresdev/oxidephp)

High-performance, pure-Rust API Gateway purpose-built for **[OxidePHP](https://github.com/goncalosoaresdev/oxidephp)** microservices (Tokio + Hyper HTTP/1.1 & HTTP/2 `h2c` + Moka + `mimalloc`).

Designed as a drop-in, zero-overhead replacement for Nginx API gateways using `auth_request` subrequests — eliminating per-request auth hops, HTTP/1.1 upstream bottlenecks, and copy-pasted location blocks.

---

## Key Features

- **In-Memory Auth Verification Cache + Singleflight Coalescing** — Caches `/api/internal/verify` responses in Rust RAM (`moka`) keyed by a **BLAKE3** hash of `(Authorization, X-Partner-Id, X-Section-Id)` (raw tokens are never stored in cache keys or logs). Concurrent bursts with the same token coalesce into **1** upstream auth call, honoring `Cache-Control: max-age` / `no-store` and surfacing `X-Auth-Cache: GATEWAY-HIT`.
- **Automatic Anti-Spoofing & Optional HMAC Context Signing** — Automatically strips untrusted client-supplied headers (`X-Gateway-Secret`, `X-User-Id`, `X-Permissions`, `X-Features`, etc.) before injecting verified auth headers, with optional HMAC-SHA256 signed context headers (`X-Gateway-Signature` + `X-Gateway-Timestamp`).
- **Native OxidePHP Integration**
  - **HTTP/2 Cleartext (`h2c`) Upstream Multiplexing** — Multiplexes concurrent requests over persistent TCP connections with HPACK header compression directly to OxidePHP's Hyper HTTP/2 server.
  - **Drain-Aware Active Health Checks** — Detects OxidePHP's `503 {"status":"draining"}` response on `SIGTERM` and immediately ejects draining tasks from rotation.
  - **Peak-EWMA + Least-In-Flight Load Balancing & Circuit Breaker** — Routes to the fastest, least-loaded healthy replica with automatic idempotent failover.
- **Zero-Copy Streaming Reverse Proxy** — Streams request uploads (with streaming `max_body_bytes` enforcement -> `413`) and SSE / `BinaryFileResponse` / `StreamedResponse` downloads in constant O(1) memory.
- **Per-Partner / Per-User Token-Bucket Rate Limiting** — Bounded in-memory rate limiting keyed by client IP or any verified header (e.g., `header:X-Partner-Id`).
- **Zero-Downtime Operations** — Graceful `SIGTERM`/`SIGINT` draining, live config reload via `SIGHUP` or `POST /_oxide/reload`, on-demand auth cache purge (`POST /_oxide/cache/purge`), JSON stats (`/_oxide/stats`), and Prometheus `/metrics` on an isolated admin port.

---

## Quick Start

### 1. Build & Run Tests in Docker

```bash
# Run rustfmt, clippy, and full unit + integration test suite
docker build --target test .

# Build minimal production runtime image
docker build -t oxide-gateway:latest .
```

### 2. Validate & Run with the `fcm-poc` Config

```bash
# Validate config syntax and required env vars
docker run --rm \
  -e GATEWAY_SECRET=my-secret \
  -v "$(pwd)/examples/fcm-gateway.toml:/etc/oxide-gateway/gateway.toml:ro" \
  oxide-gateway:latest --check-config

# Run gateway on :8080 (admin stats/metrics on 127.0.0.1:9090)
docker run --rm \
  -p 8080:8080 \
  -p 127.0.0.1:9090:9090 \
  -e GATEWAY_SECRET=my-secret \
  -v "$(pwd)/examples/fcm-gateway.toml:/etc/oxide-gateway/gateway.toml:ro" \
  oxide-gateway:latest
```

See [`examples/fcm-gateway.toml`](examples/fcm-gateway.toml) for a complete drop-in replacement of an Nginx `auth_request` gateway.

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
