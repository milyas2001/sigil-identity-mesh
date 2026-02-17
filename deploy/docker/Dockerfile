# Multi-stage build for SIGIL Rust services
FROM rust:1.77-slim-bookworm AS builder

RUN apt-get update && apt-get install -y \
    pkg-config \
    libssl-dev \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy workspace configuration
COPY Cargo.toml Cargo.toml

# Copy all crate manifests
COPY tbit-issuer/Cargo.toml tbit-issuer/Cargo.toml
COPY tbit-validator/Cargo.toml tbit-validator/Cargo.toml
COPY delegation-chain/Cargo.toml delegation-chain/Cargo.toml
COPY audit-ledger/Cargo.toml audit-ledger/Cargo.toml

# Create dummy source files for dependency caching
RUN mkdir -p tbit-issuer/src tbit-validator/src delegation-chain/src audit-ledger/src && \
    echo "fn main() {}" > tbit-issuer/src/main.rs && \
    echo "" > tbit-issuer/src/lib.rs && \
    echo "" > tbit-validator/src/lib.rs && \
    echo "" > delegation-chain/src/lib.rs && \
    echo "" > audit-ledger/src/lib.rs

# Build dependencies only (cached layer)
RUN cargo build --release 2>/dev/null || true

# Copy actual source code
COPY tbit-issuer/src tbit-issuer/src
COPY tbit-validator/src tbit-validator/src
COPY delegation-chain/src delegation-chain/src
COPY audit-ledger/src audit-ledger/src

# Touch source files to invalidate cache
RUN touch tbit-issuer/src/main.rs

# Build the actual binaries
RUN cargo build --release --bin tbit-issuer

# Runtime image
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r sigil && useradd -r -g sigil -d /home/sigil -s /sbin/nologin sigil
RUN mkdir -p /etc/sigil/keys && chown -R sigil:sigil /etc/sigil

COPY --from=builder /build/target/release/tbit-issuer /usr/local/bin/tbit-issuer

USER sigil

EXPOSE 50051 8080

ENTRYPOINT ["tbit-issuer"]
