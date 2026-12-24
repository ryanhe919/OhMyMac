#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_DIR="$ROOT_DIR/rust"
CORE_PKG_DIR="$ROOT_DIR/apple/Packages/OhMyMacCore"
GENERATED_DIR="$CORE_PKG_DIR/Generated"
FRAMEWORKS_DIR="$CORE_PKG_DIR/Frameworks"
XCFRAMEWORK_PATH="$FRAMEWORKS_DIR/OhMyMacCoreFFI.xcframework"

PROFILE="debug"
CARGO_PROFILE_ARGS=()
if [[ "${1:-}" == "--release" ]]; then
  PROFILE="release"
  CARGO_PROFILE_ARGS=(--release)
fi

TARGET="aarch64-apple-darwin"
export MACOSX_DEPLOYMENT_TARGET="15.0"

echo "==> [1/4] Building Rust omm-ffi ($PROFILE, $TARGET)..."
(
  cd "$RUST_DIR"
  cargo build -p omm-ffi --target "$TARGET" ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"}
)

LIB_DIR="$RUST_DIR/target/$TARGET/$PROFILE"
STATIC_LIB="$LIB_DIR/libomm_ffi.a"
DYLIB="$LIB_DIR/libomm_ffi.dylib"

if [[ ! -f "$STATIC_LIB" || ! -f "$DYLIB" ]]; then
  echo "ERROR: Expected Rust build artifacts not found in $LIB_DIR" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

BINDINGS_OUT="$STAGE_DIR/bindings"
HEADERS_DIR="$STAGE_DIR/headers"
mkdir -p "$BINDINGS_OUT" "$HEADERS_DIR"

echo "==> [2/4] Generating UniFFI Swift bindings..."
(
  cd "$RUST_DIR"
  cargo run --quiet --bin uniffi-bindgen -- generate \
    --language swift \
    --out-dir "$BINDINGS_OUT" \
    "$DYLIB"
)

echo "==> [3/4] Staging headers and modulemap..."
cp "$BINDINGS_OUT"/*.h "$HEADERS_DIR/"
MODULEMAP_FILES=("$BINDINGS_OUT"/*.modulemap)
cp "${MODULEMAP_FILES[0]}" "$HEADERS_DIR/module.modulemap"

mkdir -p "$GENERATED_DIR" "$FRAMEWORKS_DIR"
rm -rf "$GENERATED_DIR"/*.swift "$XCFRAMEWORK_PATH"
cp "$BINDINGS_OUT"/*.swift "$GENERATED_DIR/"

echo "==> [4/4] Creating OhMyMacCoreFFI.xcframework..."
xcodebuild -create-xcframework \
  -library "$STATIC_LIB" \
  -headers "$HEADERS_DIR" \
  -output "$XCFRAMEWORK_PATH" >/dev/null

echo "Done!"
echo "  Swift bindings : $GENERATED_DIR"
echo "  XCFramework    : $XCFRAMEWORK_PATH"
