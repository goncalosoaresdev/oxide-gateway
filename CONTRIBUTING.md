# Contributing to Oxide Gateway

Thank you for your interest in contributing to **Oxide Gateway**! Every contribution — bug reports, documentation improvements, tests, and code changes — is welcome.

## Code of Conduct

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## Development Setup

All builds, formatting checks, Clippy lints, and unit/integration tests run inside Docker so contributors do not need a local Rust toolchain.

### Prerequisites

- Docker with BuildKit enabled
- Git

### Running Tests Locally

```bash
# Run rustfmt, clippy (-D warnings), and all unit + integration tests
docker build --target test --build-arg CARGO_LTO=thin --build-arg CARGO_CGU=16 .

# Build the production container image and validate the example config
docker build -t oxide-gateway:dev --build-arg CARGO_LTO=thin --build-arg CARGO_CGU=16 .
docker run --rm -e GATEWAY_SECRET=dev-secret oxide-gateway:dev --check-config
```

### Formatting Code Before Opening a PR

```bash
docker run --rm -v "$(pwd):/src" -w /src rust:1-bookworm sh -c \
  'rustup component add rustfmt && cargo fmt'
```

## Making Changes

1. Fork the repository and create a feature branch from `main` (e.g. `feat/my-feature` or `fix/my-bug`).
2. Keep pull requests focused and small when possible.
3. Add unit or integration tests covering your change:
   - Unit tests belong alongside the module in `src/`.
   - End-to-end proxy, auth caching, `h2c`, failover, and rate-limiting tests belong in `tests/integration.rs`.
4. Ensure CI passes on your PR (`Format, Clippy, Tests & Container Build`).

## Architecture Overview

- `src/config.rs`: Declarative TOML config schema, `${VAR}` / `${VAR:-default}` interpolation, and fail-fast validation.
- `src/router.rs`: Nginx-compatible route matcher (`exact` > longest segment-aware `prefix` + HTTP method filtering).
- `src/upstream.rs`: Hyper HTTP/1.1 & HTTP/2 (`h2c`) upstream pools, active `/healthz` OxidePHP drain detection, Peak-EWMA + least-in-flight load balancing, and circuit breaker.
- `src/auth.rs`: Reusable auth subrequest engine with BLAKE3-hashed Moka cache, singleflight coalescing, anti-spoofing header stripping, and optional HMAC-SHA256 signing.
- `src/ratelimit.rs`: Bounded in-memory token-bucket rate limiter (per IP or verified header).
- `src/proxy.rs`: Zero-copy streaming Hyper reverse proxy, hop-by-hop header sanitization, `X-Request-Id` propagation, and idempotent failover.
- `src/server.rs`: Public & admin listeners, graceful `SIGTERM` drain, `SIGHUP` / HTTP live reload, `/_oxide/stats`, and Prometheus `/metrics`.
- `src/main.rs`: CLI entrypoint (`oxide-gateway`), `--check-config`, tracing, and `mimalloc` allocator setup.

## Reporting Security Issues

Please **do not** report security vulnerabilities in public GitHub issues. See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.
