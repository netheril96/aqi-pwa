# syntax=docker/dockerfile:1.7

FROM docker.io/library/rust:1-slim-trixie AS builder

ARG CARGO_BUILD_JOBS=2

RUN --mount=type=cache,id=aqi-pwa-builder-apt-cache,target=/var/cache/apt \
    --mount=type=cache,id=aqi-pwa-builder-apt-lists,target=/var/lib/apt/lists \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets

RUN --mount=type=cache,id=aqi-pwa-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=aqi-pwa-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=aqi-pwa-cargo-target,target=/app/target \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS}" cargo build --release --locked \
    && mkdir -p /out \
    && cp /app/target/release/aqi-pwa /out/aqi-pwa

FROM docker.io/library/debian:trixie-slim AS runtime

RUN --mount=type=cache,id=aqi-pwa-runtime-apt-cache,target=/var/cache/apt \
    --mount=type=cache,id=aqi-pwa-runtime-apt-lists,target=/var/lib/apt/lists \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && groupadd --gid 10001 --system appuser \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /data /run/aqi \
    && chown 10001:10001 /data /run/aqi \
    && chmod 0755 /run/aqi

COPY --from=builder /out/aqi-pwa /usr/local/bin/aqi-pwa

USER 10001:10001
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/aqi-pwa"]
