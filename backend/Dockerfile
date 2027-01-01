FROM rust:1.85-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --create-home hdns
WORKDIR /app
COPY --from=builder /app/target/release/hdns /usr/local/bin/hdns
USER hdns
ENV HDNS_HOST=0.0.0.0
ENV HDNS_PORT=8080
EXPOSE 8080
ENTRYPOINT ["hdns"]
