#!/bin/bash
set -euo pipefail

# Build script for the Rust PugDNS release binary.

VERSION=${VERSION:-"dev"}
BUILD_TIME=$(date -u '+%Y-%m-%d_%H:%M:%S')
GIT_COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")

echo "Building PugDNS..."
echo "Version: $VERSION"
echo "Build Time: $BUILD_TIME"
echo "Git Commit: $GIT_COMMIT"

(
    cd pugdns-rs
    cargo build --release --bin pugdns-rs
)

cp pugdns-rs/target/release/pugdns-rs ./pugdns

echo "Build successful! Binary: ./pugdns"
echo ""
echo "Example usage:"
echo "  ./pugdns --help"
echo "  ./pugdns --version"
echo "  ./pugdns --generate-config config.yaml"
echo "  sudo ./pugdns -domains domains.txt -interface eth0 -resolve-mode iterative"
