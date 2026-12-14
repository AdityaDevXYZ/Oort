#!/usr/bin/env bash
set -euo pipefail

# OORT RR-010 Multi-Target Offline Cargo Vendoring & Verification Helper
#
# Prepares a self-contained offline crate vendor bundle traceable strictly to Cargo.lock
# without altering Cargo.lock, weakening deny.toml, or claiming cross-target builds for
# toolchains that are not actually installed on the local host.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR_DIR="${1:-${ROOT_DIR}/vendor}"

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo is required" >&2
  exit 1
fi

echo "==> Inspecting deny.toml Unix/Linux/macOS metadata targets offline where cached"
SUPPORTED_TARGETS=(
  "x86_64-unknown-linux-gnu"
  "aarch64-unknown-linux-gnu"
  "aarch64-linux-android"
  "aarch64-apple-darwin"
)

cd "$ROOT_DIR"

echo "==> Vendoring Cargo.lock dependencies into: ${VENDOR_DIR}"
mkdir -p "$(dirname "$VENDOR_DIR")"
cargo vendor --locked "$VENDOR_DIR" > "${VENDOR_DIR}.cargo-config.toml"

echo "==> Verifying offline metadata per supported deny.toml target"
for target in "${SUPPORTED_TARGETS[@]}"; do
  if cargo metadata --locked --offline --filter-platform "$target" --format-version 1 >/dev/null; then
    echo "  [OK] offline metadata resolved cleanly for target: ${target}"
  else
    echo "  [ERR] offline metadata failed for target: ${target}" >&2
    exit 1
  fi
done

HOST_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
echo "==> Host target detected: ${HOST_TARGET}"

echo "==> Verifying offline check/test on actually installed toolchains only"
cargo check --workspace --locked --offline \
  --config "source.crates-io.replace-with=\"vendored-sources\"" \
  --config "source.vendored-sources.directory=\"${VENDOR_DIR}\""

for target in "${SUPPORTED_TARGETS[@]}"; do
  if rustc --print target-libdir --target "$target" >/dev/null 2>&1; then
    if [ -d "$(rustc --print sysroot)/lib/rustlib/${target}/lib" ]; then
      echo "  [INSTALLED] Running cargo check --workspace --locked --offline --target ${target}"
      cargo check --workspace --locked --offline --target "$target" \
        --config "source.crates-io.replace-with=\"vendored-sources\"" \
        --config "source.vendored-sources.directory=\"${VENDOR_DIR}\""
    else
      echo "  [UNINSTALLED STD] Target ${target} stdlib not installed locally; NOT claiming compiled binary verification."
    fi
  else
    echo "  [UNINSTALLED] Target ${target} not installed locally; NOT claiming compiled binary verification."
  fi
done

echo "==> Vendor bundle ready at ${VENDOR_DIR}"
echo "    Config snippet written to ${VENDOR_DIR}.cargo-config.toml"
echo "    Note: Do not commit multi-megabyte third-party crates into Git unless distributing an offline source release."
