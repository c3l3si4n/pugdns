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
RUN cargo test && cargo build --release --bin pugdns && \
    cp target/release/pugdns /pugdns

FROM debian:trixie-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates iproute2 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /pugdns /usr/local/bin/pugdns
ENTRYPOINT ["/usr/local/bin/pugdns"]
