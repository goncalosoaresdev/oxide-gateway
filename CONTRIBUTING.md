# Contributing to Oxide Gateway

Thank you for your interest in contributing to **Oxide Gateway**! Every contribution — bug reports, documentation improvements, tests, and code changes — is welcome.

## Code of Conduct

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## Development Setup

All builds, Blood type/effect/linearity checks, and unit/E2E integration tests run inside Docker so contributors do not need a local Blood toolchain.

### Prerequisites

- Docker with BuildKit enabled
- Git

### Running Tests Locally

```bash
# Run blood check and all unit + E2E integration tests
docker build --target test --build-arg BLOOD_LTO=thin .

# Build the production container image and validate the example config
docker build -t oxide-gateway:dev --build-arg BLOOD_LTO=thin .
docker run --rm -e GATEWAY_SECRET=dev-secret oxide-gateway:dev --check-config
```

## Making Changes

1. Fork the repository and create a feature branch from `main` (e.g. `feat/my-feature` or `fix/my-bug`).
2. Keep pull requests focused and small when possible.
3. Add unit or end-to-end integration tests covering your change in `src/gateway_tests.blood`.
4. Ensure CI passes on your PR (`Blood Check, Tests & Container Build`).

## Architecture Overview

- `src/cli.blood`: CLI flags and `OXIDE_GATEWAY_*` / `OXIDE_LOG_FORMAT` environment parser.
- `src/config.blood`: Declarative TOML config schema (`pkg/toml`), `${VAR}` / `${VAR:-default}` interpolation, and fail-fast validation.
- `src/router.blood`: O(1) exact + O(path-depth) segment Radix Trie router with `u16` method bitmask.
- `src/upstream.blood`: Persistent HTTP/1.1 & striped HTTP/2 (`h2c`) upstream pools (TCP & `unix://` UDS), active `/healthz` OxidePHP drain detection, `/_oxide/stats` telemetry scraping, Peak-EWMA + saturation load balancing, dynamic DNS discovery, and circuit breaker.
- `src/jwt.blood`: Pure-Blood local JWT/JWKS verifier (`HS256/384/512`, `RS256/384/512`, `ES256/384`, `EdDSA`).
- `src/redis_cache.blood`: Native `pkg/redis` auth lookup, write-through, and Pub/Sub invalidation.
- `src/auth.blood`: 3-tier auth engine (BLAKE3 `ShardedCache` + singleflight, JWT, Redis, upstream fallback), anti-spoofing header stripping, and HMAC-SHA256 signing.
- `src/ratelimit.blood`: Lock-free sharded GCRA rate limiter (`pkg/ratelimit`).
- `src/cache.blood`: Edge response cache (TinyLFU + singleflight + `ETag`/`304` + `zstd`/`gzip` + `SWR`/`SIE` + surrogate tag index).
- `src/cors.blood`: Declarative edge CORS preflight and response header injection.
- `src/metrics.blood`: 12-bucket OxidePHP-aligned Prometheus latency histograms.
- `src/tls.blood`: Pure-Blood TLS 1.3 PEM loading and ALPN (`h2` + `http/1.1`) setup.
- `src/proxy.blood`: Request pipeline, header sanitization, retries, speculative hedging with task cancellation, and buffering/compression.
- `src/server.blood`: Public & admin listeners, HTTP/1.1 + `h2c` + TLS 1.3 connection handlers, `SO_REUSEPORT` workers, graceful `SIGTERM` drain, `SIGHUP` / HTTP live reload, `/_oxide/stats`, and `/metrics`.
- `src/pgo.blood`: Self-contained `--pgo-train` workload for 2-pass LLVM PGO release builds.
- `src/main.blood`: CLI entrypoint (`oxide-gateway`), `--check-config`, and cgroup CPU detection.
- `src/gateway_tests.blood`: Unit and live end-to-end integration tests.

## Reporting Security Issues

Please **do not** report security vulnerabilities in public GitHub issues. See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.
