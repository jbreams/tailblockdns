# syntax=docker/dockerfile:1

# ---- build ----
FROM rust:1-slim-bookworm AS builder
WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Cache dependencies separately from the application sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked

COPY src ./src
COPY ui ./ui
RUN cargo build --release --locked

# The official image carries a static `tailscale` CLI we can copy out.
FROM tailscale/tailscale:latest AS tailscale

# ---- runtime ----
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# `tailscale` talks to the sidecar's tailscaled over TS_SOCKET.
COPY --from=tailscale /usr/local/bin/tailscale /usr/local/bin/tailscale
COPY --from=builder /build/target/release/tailblockdns /usr/local/bin/tailblockdns
COPY config.toml.example /etc/tailblockdns/config.toml.example

ENTRYPOINT ["/usr/local/bin/tailblockdns"]
CMD ["/etc/tailblockdns/config.toml"]
