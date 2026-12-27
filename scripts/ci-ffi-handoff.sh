#!/usr/bin/env bash
# 为 CI 流水线提供 Rust FFI 产物 SHA-256 与静态库完整性校验，以及同机自托管 Runner 原子交接缓存

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # 仓库根目录路径
CORE_PKG_DIR="$ROOT_DIR/apple/Packages/OhMyMacCore" # 核心 Swift Package 目录路径
MANIFEST_REL="Frameworks/ffi-manifest.sha256" # FFI 产物摘要清单相对路径
STATIC_LIB_REL="Frameworks/OhMyMacCoreFFI.xcframework/macos-arm64/libomm_ffi.a" # 静态库相对路径
SWIFT_BINDING_REL="Generated/omm_ffi.swift" # UniFFI Swift 绑定相对路径
C_HEADER_REL="Frameworks/OhMyMacCoreFFI.xcframework/macos-arm64/Headers/omm_ffiFFI.h" # UniFFI C 头文件相对路径
MODULEMAP_REL="Frameworks/OhMyMacCoreFFI.xcframework/macos-arm64/Headers/module.modulemap" # XCFramework modulemap 相对路径
INFO_PLIST_REL="Frameworks/OhMyMacCoreFFI.xcframework/Info.plist" # XCFramework Info.plist 相对路径
CACHE_ROOT="${HOME}/Library/Caches/ohmymac-ci-ffi" # 同机自托管 Runner FFI 交接缓存根目录

# 校验交接键仅包含安全字母数字与连字符，防止目录穿越
validate_run_key() {
  local run_key="$1"
  if [[ ! "$run_key" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "ERROR: Invalid CI FFI run key: $run_key" >&2
    exit 1
  fi
}

# 校验静态库归档结构与所有关键 FFI 文件的 SHA-256 摘要完整性
verify_ffi_artifacts() {
  local static_lib="$CORE_PKG_DIR/$STATIC_LIB_REL"
  local manifest="$CORE_PKG_DIR/$MANIFEST_REL"

  if [[ ! -f "$manifest" ]]; then
    echo "ERROR: Missing FFI SHA-256 manifest at $manifest" >&2
    return 1
  fi
  if [[ ! -f "$static_lib" ]]; then
    echo "ERROR: Missing Rust static archive at $static_lib" >&2
    return 1
  fi
  if ! (cd "$CORE_PKG_DIR" && shasum -a 256 -c "$MANIFEST_REL"); then
    echo "ERROR: Rust FFI artifact SHA-256 verification failed" >&2
    return 1
  fi
  if ! ar -t "$static_lib" >/dev/null 2>&1; then
    echo "ERROR: Corrupted or truncated Mach-O archive detected at $static_lib" >&2
    return 1
  fi
  echo "Verified Rust FFI integrity ($(wc -c < "$static_lib" | tr -d ' ') bytes)."
}

# 生成 FFI 摘要清单并在自托管 Runner 宿主机原子落盘供同机并发作业秒级复用
stage_ffi_artifacts() {
  local run_key="$1"
  validate_run_key "$run_key"

  local static_lib="$CORE_PKG_DIR/$STATIC_LIB_REL"
  if [[ ! -f "$static_lib" ]] || ! ar -t "$static_lib" >/dev/null 2>&1; then
    echo "ERROR: Newly built Rust static archive is missing or malformed at $static_lib" >&2
    exit 1
  fi

  (
    cd "$CORE_PKG_DIR"
    shasum -a 256 \
      "$STATIC_LIB_REL" \
      "$SWIFT_BINDING_REL" \
      "$C_HEADER_REL" \
      "$MODULEMAP_REL" \
      "$INFO_PLIST_REL" > "$MANIFEST_REL"
  )
  verify_ffi_artifacts

  if [[ "${RUNNER_ENVIRONMENT:-}" != "self-hosted" ]]; then
    return 0
  fi

  umask 077
  mkdir -p "$CACHE_ROOT"
  chmod 700 "$CACHE_ROOT"
  find "$CACHE_ROOT" -mindepth 1 -maxdepth 1 -name 'run-*' -mtime +0 -exec rm -rf {} + 2>/dev/null || true

  local target_dir="$CACHE_ROOT/run-${run_key}"
  local tmp_dir="$CACHE_ROOT/run-${run_key}.tmp.$$"
  rm -rf "$tmp_dir"
  mkdir -p "$tmp_dir"
  ditto "$CORE_PKG_DIR/Generated" "$tmp_dir/Generated"
  ditto "$CORE_PKG_DIR/Frameworks" "$tmp_dir/Frameworks"
  rm -rf "$target_dir"
  mv "$tmp_dir" "$target_dir"
  echo "Staged verified self-hosted local FFI handoff at $target_dir"
}

# 写入 GitHub Actions 步骤输出键 hit 以告知后续是否跳过远端产物下载
emit_hit_output() {
  local value="$1"
  echo "local_ffi_hit=${value}"
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    echo "hit=${value}" >> "$GITHUB_OUTPUT"
  fi
}

# 优先从同机自托管缓存恢复并复核 FFI 产物，未命中或校验失败时安全回退至远端下载
restore_local_ffi_artifacts() {
  local run_key="$1"
  validate_run_key "$run_key"

  local source_dir="$CACHE_ROOT/run-${run_key}"
  if [[ "${RUNNER_ENVIRONMENT:-}" != "self-hosted" || ! -f "$source_dir/$MANIFEST_REL" ]]; then
    emit_hit_output "false"
    return 0
  fi

  rm -rf "$CORE_PKG_DIR/Generated" "$CORE_PKG_DIR/Frameworks"
  ditto "$source_dir/Generated" "$CORE_PKG_DIR/Generated"
  ditto "$source_dir/Frameworks" "$CORE_PKG_DIR/Frameworks"

  if verify_ffi_artifacts; then
    echo "Restored verified Rust FFI locally from $source_dir"
    emit_hit_output "true"
  else
    echo "WARN: Local FFI handoff failed verification; falling back to remote artifact download." >&2
    rm -rf "$CORE_PKG_DIR/Generated" "$CORE_PKG_DIR/Frameworks"
    emit_hit_output "false"
  fi
}

# 解析子命令并分发至打包登记、同机恢复或完整性复核流程
main() {
  local cmd="${1:-}"
  case "$cmd" in
    stage)
      stage_ffi_artifacts "${2:?missing run key}"
      ;;
    restore-local)
      restore_local_ffi_artifacts "${2:?missing run key}"
      ;;
    verify)
      verify_ffi_artifacts
      ;;
    *)
      echo "Usage: $0 {stage <run-key>|restore-local <run-key>|verify}" >&2
      exit 1
      ;;
  esac
}

main "$@"
