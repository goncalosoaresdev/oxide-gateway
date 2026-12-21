# syntax=docker/dockerfile:1.7

ARG DEBIAN_SUITE=bookworm
ARG CARGO_LTO=fat
ARG CARGO_CGU=1
ARG ENABLE_PGO=0
ARG CARGO_TARGET_FLAGS=""

# Stage 1: Build Oxide Gateway binary with cached dependency layer (+ optional PGO)
FROM rust:1-${DEBIAN_SUITE} AS builder
ARG CARGO_LTO
ARG CARGO_CGU
ARG ENABLE_PGO
ARG CARGO_TARGET_FLAGS

WORKDIR /build

# Pre-build third-party dependencies into a cacheable Docker layer
COPY Cargo.toml ./
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && echo '' > src/lib.rs \
    && RUSTFLAGS="${CARGO_TARGET_FLAGS}" \
       CARGO_PROFILE_RELEASE_LTO="${CARGO_LTO}" \
       CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CARGO_CGU}" \
       cargo build --release --bin oxide-gateway

# Build actual source (optionally with LLVM Profile-Guided Optimization)
COPY src ./src
COPY tests ./tests
RUN touch src/main.rs src/lib.rs \
    && if [ "${ENABLE_PGO}" = "1" ]; then \
        rustup component add llvm-tools-preview \
        && LLVM_PROFDATA="$(find "$(rustc --print sysroot)" -name llvm-profdata -type f | head -n 1)" \
        && rm -rf /tmp/pgo-data /tmp/pgo.profdata \
        && RUSTFLAGS="${CARGO_TARGET_FLAGS} -Cprofile-generate=/tmp/pgo-data" \
           CARGO_PROFILE_RELEASE_LTO=thin \
           CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
           cargo build --release --bin oxide-gateway \
        && /build/target/release/oxide-gateway --pgo-train \
        && "${LLVM_PROFDATA}" merge -o /tmp/pgo.profdata /tmp/pgo-data \
        && RUSTFLAGS="${CARGO_TARGET_FLAGS} -Cprofile-use=/tmp/pgo.profdata -Cllvm-args=-pgo-warn-missing-function" \
           CARGO_PROFILE_RELEASE_LTO="${CARGO_LTO}" \
           CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CARGO_CGU}" \
           cargo build --release --bin oxide-gateway \
        && rm -rf /tmp/pgo-data /tmp/pgo.profdata; \
    else \
        RUSTFLAGS="${CARGO_TARGET_FLAGS}" \
        CARGO_PROFILE_RELEASE_LTO="${CARGO_LTO}" \
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CARGO_CGU}" \
        cargo build --release --bin oxide-gateway; \
    fi

# Optional verification stage: fmt + clippy + unit & integration tests
FROM builder AS test
ARG CARGO_LTO
ARG CARGO_CGU
RUN rustup component add rustfmt clippy \
    && cargo fmt --check \
    && cargo clippy --all-targets -- -D warnings \
    && CARGO_PROFILE_RELEASE_LTO="${CARGO_LTO}" \
       CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CARGO_CGU}" \
       cargo test --release

# Stage 2: Minimal non-root runtime container
FROM debian:${DEBIAN_SUITE}-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin oxide

COPY --from=builder /build/target/release/oxide-gateway /usr/local/bin/oxide-gateway
COPY examples/gateway.toml /etc/oxide-gateway/gateway.toml

ENV MIMALLOC_EAGER_COMMIT=1
ENV MIMALLOC_PURGE_DELAY=1000
ENV OXIDE_GATEWAY_CONFIG=/etc/oxide-gateway/gateway.toml
ENV OXIDE_LOG_FORMAT=json

USER oxide
EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/oxide-gateway"]
