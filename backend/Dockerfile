FROM rust:1.101-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 hdns \
    && useradd --system --uid 10001 --gid hdns --no-create-home hdns \
    && mkdir -p /var/lib/hdns && chown hdns:hdns /var/lib/hdns
COPY --from=builder /build/target/release/hdns /usr/local/bin/hdns
USER 10001:10001
WORKDIR /var/lib/hdns
ENV HDNS_HOST=0.0.0.0 HDNS_PORT=8080 HDNS_ENCRYPTION_KEY_FILE=/var/lib/hdns/encryption.key
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 CMD ["hdns", "--healthcheck"]
ENTRYPOINT ["hdns"]
