# syntax=docker/dockerfile:1.7

ARG DEBIAN_SUITE=bookworm
ARG BLOOD_VERSION=0.0.20
ARG ENABLE_PGO=0
ARG BLOOD_LTO=full

# Stage 1: Build pure-Blood Oxide Gateway binary with cached dependency layer (+ optional 2-pass LLVM PGO)
FROM debian:${DEBIAN_SUITE}-slim AS builder
ARG BLOOD_VERSION
ARG ENABLE_PGO
ARG BLOOD_LTO

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    clang-19 \
    curl \
    git \
    libclang-rt-19-dev \
    lld-19 \
    llvm-19 \
    && ln -sf /usr/bin/clang-19 /usr/local/bin/clang \
    && ln -sf /usr/bin/lld-19 /usr/local/bin/lld \
    && ln -sf /usr/bin/ld.lld-19 /usr/local/bin/ld.lld \
    && ln -sf /usr/bin/llvm-profdata-19 /usr/local/bin/llvm-profdata \
    && rm -rf /var/lib/apt/lists/*

ENV BLOOD_HOME=/opt/blood
ENV PATH="/opt/blood/bin:${PATH}"

RUN curl -fsSLO https://github.com/anomalyco/blood/raw/HEAD/tools/install/install.sh \
    && sh install.sh --version "${BLOOD_VERSION}" --root /opt/blood \
    && rm -f install.sh \
    && blood --version

WORKDIR /build

# Pre-fetch Blood packages into a cacheable Docker layer
COPY package.blood package.lock ./
RUN blood pkg fetch

# Build native Blood binary (optionally with 2-pass LLVM Profile-Guided Optimization)
COPY src ./src
COPY examples ./examples

RUN set -eu; \
    if [ "${ENABLE_PGO}" = "1" ]; then \
        mkdir -p /tmp/pgo-raw; \
        blood build oxide_gateway.main --release --opt 3 --lto thin --pgo generate=/tmp/pgo-raw -o /tmp/oxide-gateway-pgo; \
        LLVM_PROFILE_FILE="/tmp/pgo-raw/oxide-gateway-%p.profraw" /tmp/oxide-gateway-pgo --pgo-train; \
        llvm-profdata merge -o /tmp/pgo.profdata /tmp/pgo-raw/*.profraw; \
        blood build oxide_gateway.main --release --opt 3 --lto "${BLOOD_LTO}" --pgo use=/tmp/pgo.profdata -o /usr/local/bin/oxide-gateway; \
        rm -rf /tmp/pgo-raw /tmp/pgo.profdata /tmp/oxide-gateway-pgo; \
    else \
        blood build oxide_gateway.main --release --opt 3 --lto "${BLOOD_LTO}" -o /usr/local/bin/oxide-gateway; \
    fi; \
    strip /usr/local/bin/oxide-gateway 2>/dev/null || true

# Optional verification stage: Blood type/effect/linearity checker + unit & E2E integration tests
FROM builder AS test
RUN set -eu; \
    blood check --all-errors; \
    blood test

# Stage 2: Minimal non-root runtime container
FROM debian:${DEBIAN_SUITE}-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin oxide

COPY --from=builder /usr/local/bin/oxide-gateway /usr/local/bin/oxide-gateway
COPY examples/gateway.toml /etc/oxide-gateway/gateway.toml

ENV OXIDE_GATEWAY_CONFIG=/etc/oxide-gateway/gateway.toml
ENV OXIDE_LOG_FORMAT=json

USER oxide
EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/oxide-gateway"]
