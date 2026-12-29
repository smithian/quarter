#!/bin/sh
# Build pdsswarm-se, the Secure Enclave helper, into target/se-helper/ (or $1).
# macOS only; needs the Xcode command line tools (swiftc).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-"$root/target/se-helper"}

if [ "$(uname -s)" != Darwin ]; then
    echo "build-se-helper: macOS only" >&2
    exit 1
fi

mkdir -p "$out"
swiftc -O \
    -target "$(uname -m)-apple-macos13.0" \
    -framework CryptoKit -framework LocalAuthentication -framework Security \
    -o "$out/pdsswarm-se" \
    "$root/apps/macos/se-helper/main.swift"
# Ad-hoc signed, so the binary runs; no Apple developer identity is needed (spec § Keys).
codesign --force --sign - "$out/pdsswarm-se"
echo "$out/pdsswarm-se"
