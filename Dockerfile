FROM rust:1.95-bookworm AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        clang \
        git \
        libbpf-dev \
        linux-libc-dev \
        llvm \
        pkg-config && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .
WORKDIR /src/pugdns-rs
RUN cargo test && cargo build --release --bin pugdns-rs && \
    cp target/release/pugdns-rs /pugdns

FROM debian:trixie-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /pugdns /usr/local/bin/pugdns
ENTRYPOINT ["/usr/local/bin/pugdns"]
