#!/usr/bin/env bash
# 编译 Rust FFI 核心库、生成 UniFFI Swift 绑定并打包 XCFramework

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # 仓库根目录路径
RUST_DIR="$ROOT_DIR/rust" # Rust 工作区目录路径
CORE_PKG_DIR="$ROOT_DIR/apple/Packages/OhMyMacCore" # 核心 Swift Package 目录路径
GENERATED_DIR="$CORE_PKG_DIR/Generated" # UniFFI Swift 绑定输出目录
FRAMEWORKS_DIR="$CORE_PKG_DIR/Frameworks" # XCFramework 存放目录
XCFRAMEWORK_PATH="$FRAMEWORKS_DIR/OhMyMacCoreFFI.xcframework" # 目标 XCFramework 路径
TARGET="aarch64-apple-darwin" # 默认 Apple Silicon 编译目标三元组

# 编译 Rust 静态库与动态库产物
build_rust_ffi_artifacts() {
  local profile="$1"
  local -a profile_args=()
  if [[ "$profile" == "release" ]]; then
    profile_args=(--release)
  fi

  echo "==> [1/4] Building Rust omm-ffi ($profile, $TARGET)..."
  (
    cd "$RUST_DIR"
    cargo build -p omm-ffi --target "$TARGET" ${profile_args[@]+"${profile_args[@]}"}
  )
}

# 生成 UniFFI Swift 绑定文件并打包 XCFramework
package_uniffi_xcframework() {
  local lib_dir="$1"
  local static_lib="$lib_dir/libomm_ffi.a"
  local dylib="$lib_dir/libomm_ffi.dylib"

  if [[ ! -f "$static_lib" || ! -f "$dylib" ]]; then
    echo "ERROR: Expected Rust build artifacts not found in $lib_dir" >&2
    exit 1
  fi

  local stage_dir
  stage_dir="$(mktemp -d)"
  local bindings_out="$stage_dir/bindings"
  local headers_dir="$stage_dir/headers"
  mkdir -p "$bindings_out" "$headers_dir"

  echo "==> [2/4] Generating UniFFI Swift bindings..."
  (
    cd "$RUST_DIR"
    cargo run --quiet --bin uniffi-bindgen -- generate \
      --language swift \
      --out-dir "$bindings_out" \
      "$dylib"
  )

  echo "==> [3/4] Staging headers and modulemap..."
  cp "$bindings_out"/*.h "$headers_dir/"
  local modulemap_files=("$bindings_out"/*.modulemap)
  cp "${modulemap_files[0]}" "$headers_dir/module.modulemap"

  mkdir -p "$GENERATED_DIR" "$FRAMEWORKS_DIR"
  rm -rf "$GENERATED_DIR"/*.swift "$XCFRAMEWORK_PATH"
  cp "$bindings_out"/*.swift "$GENERATED_DIR/"

  echo "==> [4/4] Creating OhMyMacCoreFFI.xcframework..."
  xcodebuild -create-xcframework \
    -library "$static_lib" \
    -headers "$headers_dir" \
    -output "$XCFRAMEWORK_PATH" >/dev/null
  rm -rf "$stage_dir"
}

# 执行完整 Rust 核心编译与 Swift 桥接打包流程
main() {
  local profile="debug"
  if [[ "${1:-}" == "--release" ]]; then
    profile="release"
  fi
  export MACOSX_DEPLOYMENT_TARGET="15.0"

  build_rust_ffi_artifacts "$profile"
  package_uniffi_xcframework "$RUST_DIR/target/$TARGET/$profile"

  echo "Done!"
  echo "  Swift bindings : $GENERATED_DIR"
  echo "  XCFramework    : $XCFRAMEWORK_PATH"
}

main "$@"
