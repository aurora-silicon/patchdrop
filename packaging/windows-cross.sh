#!/bin/bash
# Cross-build the Windows x86_64 NSIS installer from Linux (cargo-xwin + NSIS).
# Run inside an Ubuntu 24.04 container with a checkout at /w/src (read-only is fine)
# and a writable /w for toolchains and output:
#   docker run --rm -v "$PWD":/w/src:ro -v "$OUT":/w -v "$PWD/packaging/windows-cross.sh":/build.sh:ro \
#     ubuntu:24.04 bash /build.sh
# The installer is unsigned (Authenticode signing needs a certificate).
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq curl ca-certificates git nsis clang lld llvm build-essential pkg-config xz-utils >/dev/null
export CARGO_HOME=/w/cargo RUSTUP_HOME=/w/rustup CARGO_TARGET_DIR=/w/target npm_config_cache=/w/npm XWIN_CACHE_DIR=/w/xwin
[ -x /w/cargo/bin/rustup ] || curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal --no-modify-path
export PATH=/w/cargo/bin:/w/node/bin:$PATH
rustup target add x86_64-pc-windows-msvc
command -v cargo-xwin || cargo install --locked -q cargo-xwin
if [ ! -x /w/node/bin/node ]; then mkdir -p /w/node; curl -sSfL https://nodejs.org/dist/v22.12.0/node-v22.12.0-linux-x64.tar.xz | tar -xJ -C /w/node --strip-components=1; fi
git config --global --add safe.directory "*"
rm -rf /w/srcw && git clone -q /w/src /w/srcw && cd /w/srcw
npm ci --no-audit --no-fund
export CARGO_BUILD_JOBS=8
npx tauri build --runner cargo-xwin --target x86_64-pc-windows-msvc --bundles nsis
find /w/target -path '*release/bundle*' -name '*.exe' -exec sha256sum {} \;
