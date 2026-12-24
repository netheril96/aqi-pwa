# syntax=docker/dockerfile:1.7

FROM docker.io/library/rust:1-slim-trixie AS builder

ARG CARGO_BUILD_JOBS=2

RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS}" cargo build --release --locked \
    && mkdir -p /out \
    && cp /app/target/release/aqi-pwa /out/aqi-pwa

FROM docker.io/library/debian:trixie-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system appuser \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /data /run/aqi \
    && chown 10001:10001 /data /run/aqi \
    && chmod 0755 /run/aqi

COPY --from=builder /out/aqi-pwa /usr/local/bin/aqi-pwa

USER 10001:10001
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/aqi-pwa"]
