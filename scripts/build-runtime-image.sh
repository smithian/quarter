#!/usr/bin/env bash
# Cross-build the static runtime for Fly (x86_64 Linux, musl) and pack it into the
# image the device keeps and pushes (plan 4b). Needs zig, cargo-zigbuild and the
# x86_64-unknown-linux-musl rustup target. No Docker.
set -euo pipefail
cd "$(dirname "$0")/.."

target=x86_64-unknown-linux-musl
cargo zigbuild --release --target "$target" -p pdsswarm-runtime
binary="target/$target/release/pdsswarm-runtime"
file "$binary" | grep -q 'statically linked\|static-pie' || {
    echo "not a static binary: $binary" >&2
    exit 1
}

out="${1:-target/runtime-image}"
cargo run --release -p pdsswarm-device --bin pdsswarm -- image build \
    --binary "$binary" --ca /etc/ssl/cert.pem --out "$out"
