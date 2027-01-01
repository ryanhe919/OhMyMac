#!/usr/bin/env bash
# 构建 Release 版 OhMyMac.app、执行代码签名与公证并生成带校验和的 DMG 安装包

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # 仓库根目录路径
ENTITLEMENTS_PATH="$ROOT_DIR/apple/OhMyMacApp/Resources/OhMyMac.entitlements" # 应用签名权限文件路径
HELPER_ENTITLEMENTS_PATH="$ROOT_DIR/apple/OhMyMacPrivilegedHelper/Resources/OhMyMacPrivilegedHelper.entitlements" # 特权 XPC 助手签名权限文件路径

# 输出脚本使用帮助与环境变量说明
usage() {
  cat <<'EOF'
Usage: scripts/package-dmg.sh [options]

Builds a Release OhMyMac.app (arm64), signs it (Developer ID when configured,
otherwise ad-hoc), optionally notarizes and staples it, packages a compressed
.dmg installer with an Applications shortcut, and writes a .sha256 checksum.

Options:
  --version <semver>       App marketing version (e.g. 0.2.0 or v0.2.0)
  --build-number <int>     CFBundleVersion integer (default: git commit count)
  --output-dir <dir>       Output directory for .dmg and .sha256 (default: dist)
  --skip-rust-build        Reuse existing release XCFramework without rebuilding Rust
  -h, --help               Show this help message
EOF
}

# 校验语义化版本号格式是否合法
validate_semver() {
  local version="$1"
  if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    echo "ERROR: Invalid semantic version '$version'." >&2
    exit 1
  fi
}

# 解析当前构建使用的代码签名身份（优先 Developer ID，其次 Apple Development，默认 Ad-hoc）
resolve_signing_identity() {
  if [[ -n "${DEVELOPER_ID_APPLICATION:-}" ]]; then
    printf '%s' "$DEVELOPER_ID_APPLICATION"
  elif [[ -n "${MACOS_SIGNING_IDENTITY:-}" ]]; then
    printf '%s' "$MACOS_SIGNING_IDENTITY"
  else
    printf '%s' "-"
  fi
}

# 判断当前签名配置是否属于可提交 Apple 公证的 Developer ID Application 身份
is_developer_id_signing() {
  if [[ -n "${DEVELOPER_ID_APPLICATION:-}" ]]; then
    return 0
  fi
  if [[ "${MACOS_SIGNING_IDENTITY:-}" == "Developer ID Application:"* ]]; then
    return 0
  fi
  return 1
}

# 通过临时签名探测当前 Apple 代码签名证书对应的 10 位团队标识（Team ID）
resolve_signing_team_id() {
  local identity="$1"
  if [[ "$identity" == "-" ]]; then
    return 0
  fi
  local probe_bin
  probe_bin="$(mktemp)"
  cp /usr/bin/true "$probe_bin"
  chmod 755 "$probe_bin"
  local sign_args=(--force --sign "$identity")
  if [[ -n "${CODESIGN_KEYCHAIN:-}" ]]; then
    sign_args+=(--keychain "$CODESIGN_KEYCHAIN")
  fi
  local team_id=""
  if codesign "${sign_args[@]}" "$probe_bin" >/dev/null 2>&1; then
    team_id="$(codesign -dvv "$probe_bin" 2>&1 | sed -n 's/^TeamIdentifier=//p' | head -n 1 | tr -d '[:space:]')"
  fi
  rm -f "$probe_bin"
  if [[ "$team_id" =~ ^[A-Z0-9]{10}$ ]]; then
    printf '%s' "$team_id"
  fi
}

# 按 Developer ID、Apple Development 或 Ad-hoc 模式对单个二进制或应用包执行代码签名与稳定 DR 锚定
sign_single_binary() {
  local target_path="$1"
  local identity="$2"
  local identifier="${3:-}"
  local entitlements="${4:-}"
  local team_id="${5:-}"
  local dr_identifier="${6:-$identifier}"
  local args=(--force)

  if [[ "$identity" != "-" ]]; then
    args+=(--options runtime --timestamp)
    if [[ -n "${CODESIGN_KEYCHAIN:-}" ]]; then
      args+=(--keychain "$CODESIGN_KEYCHAIN")
    fi
    if [[ -n "$team_id" && -n "$dr_identifier" ]]; then
      args+=(-r "=designated => identifier \"${dr_identifier}\" and anchor apple generic and certificate leaf[subject.OU] = \"${team_id}\"")
    fi
  fi
  if [[ -n "$identifier" ]]; then
    args+=(--identifier "$identifier")
  fi
  if [[ -n "$entitlements" ]]; then
    args+=(--entitlements "$entitlements")
  fi
  args+=(--sign "$identity" "$target_path")
  codesign "${args[@]}"
}

# 自内而外对内嵌特权助手、辅助命令行工具与动态库执行独立代码签名
sign_nested_binaries() {
  local app_path="$1"
  local identity="$2"
  local team_id="${3:-}"
  local helper_bin="$app_path/Contents/Library/HelperTools/OhMyMacPrivilegedHelper"
  local omm_bin="$app_path/Contents/Helpers/omm"
  local frameworks_dir="$app_path/Contents/Frameworks"

  if [[ -f "$helper_bin" ]]; then
    sign_single_binary "$helper_bin" "$identity" "dev.ohmymac.app.helper" "$HELPER_ENTITLEMENTS_PATH" "$team_id"
  fi
  if [[ -f "$omm_bin" ]]; then
    sign_single_binary "$omm_bin" "$identity" "dev.ohmymac.app.cli" "" "$team_id"
  fi
  if [[ -d "$frameworks_dir" ]]; then
    local nested_item
    while IFS= read -r -d '' nested_item; do
      sign_single_binary "$nested_item" "$identity" "" "" "$team_id" ""
    done < <(find "$frameworks_dir" -maxdepth 2 \( -name '*.dylib' -o -name '*.framework' \) -print0)
  fi
}

# 对构建完成的 OhMyMac.app 及内嵌特权助手执行自内而外代码签名与严格验证
sign_app_bundle() {
  local app_path="$1"
  local helper_bin="$app_path/Contents/Library/HelperTools/OhMyMacPrivilegedHelper"
  local omm_bin="$app_path/Contents/Helpers/omm"
  local identity
  identity="$(resolve_signing_identity)"
  local team_id
  team_id="$(resolve_signing_team_id "$identity")"

  if [[ "$identity" == "-" ]]; then
    echo "==> Signing OhMyMac.app inside-out with Ad-hoc signature"
  elif is_developer_id_signing; then
    echo "==> Signing OhMyMac.app inside-out with Developer ID: $identity (Team ${team_id:-unknown})"
  else
    echo "==> Signing OhMyMac.app inside-out with Apple Development identity (Team ${team_id:-unknown})"
  fi

  sign_nested_binaries "$app_path" "$identity" "$team_id"
  sign_single_binary "$app_path" "$identity" "" "$ENTITLEMENTS_PATH" "$team_id" "dev.ohmymac.app"

  if [[ -f "$helper_bin" ]]; then
    codesign --verify --strict --verbose=2 "$helper_bin"
  fi
  if [[ -f "$omm_bin" ]]; then
    codesign --verify --strict --verbose=2 "$omm_bin"
  fi
  codesign --verify --strict --verbose=2 "$app_path"
}

# 对 DMG 安装包执行可选代码签名及 Developer ID 专属 Apple 公证装订
notarize_and_staple_dmg() {
  local dmg_path="$1"
  local identity
  identity="$(resolve_signing_identity)"

  if [[ "$identity" != "-" ]]; then
    echo "==> Signing DMG with configured Apple certificate..."
    local dmg_sign_args=(--force --timestamp)
    if [[ -n "${CODESIGN_KEYCHAIN:-}" ]]; then
      dmg_sign_args+=(--keychain "$CODESIGN_KEYCHAIN")
    fi
    dmg_sign_args+=(--sign "$identity" "$dmg_path")
    codesign "${dmg_sign_args[@]}"
    codesign --verify --strict "$dmg_path"
  fi

  if ! is_developer_id_signing; then
    echo "==> Skipping Apple Notarization (requires Developer ID Application certificate)."
    return 0
  fi

  if [[ -n "${APPLE_NOTARY_KEY_PATH:-}" \
    && -n "${APPLE_NOTARY_KEY_ID:-}" \
    && -n "${APPLE_NOTARY_ISSUER_ID:-}" ]]; then
    echo "==> Submitting DMG for Apple Notarization via App Store Connect API Key..."
    xcrun notarytool submit "$dmg_path" \
      --key "$APPLE_NOTARY_KEY_PATH" \
      --key-id "$APPLE_NOTARY_KEY_ID" \
      --issuer "$APPLE_NOTARY_ISSUER_ID" \
      --wait
    xcrun stapler staple "$dmg_path"
  elif [[ -n "${APPLE_ID:-}" \
    && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" \
    && -n "${APPLE_TEAM_ID:-}" ]]; then
    echo "==> Submitting DMG for Apple Notarization via temporary keychain profile..."
    local notary_dir
    notary_dir="$(mktemp -d)"
    chmod 0700 "$notary_dir"
    local notary_kc="$notary_dir/notary.keychain-db"
    local notary_kc_pass
    notary_kc_pass="$(uuidgen)"
    local notary_profile="ohmymac-notary-$$"
    (
      trap 'security delete-keychain "$notary_kc" >/dev/null 2>&1 || true; rm -rf "$notary_dir"' EXIT
      security create-keychain -p "$notary_kc_pass" "$notary_kc"
      security unlock-keychain -p "$notary_kc_pass" "$notary_kc"
      python3 - "$notary_profile" "$notary_kc" <<'PY'
import os, pty, select, subprocess, sys, time

profile, keychain = sys.argv[1], sys.argv[2]
password = os.environ["APPLE_APP_SPECIFIC_PASSWORD"] + "\n"
master_fd, slave_fd = pty.openpty()
proc = subprocess.Popen(
    [
        "xcrun", "notarytool", "store-credentials", profile,
        "--apple-id", os.environ["APPLE_ID"],
        "--team-id", os.environ["APPLE_TEAM_ID"],
        "--keychain", keychain,
        "--no-validate",
    ],
    stdin=slave_fd,
    stdout=slave_fd,
    stderr=slave_fd,
    close_fds=True,
)
os.close(slave_fd)
sent = False
deadline = time.monotonic() + 30.0
buf = b""
while proc.poll() is None and time.monotonic() < deadline:
    rlist, _, _ = select.select([master_fd], [], [], 0.2)
    if rlist:
        try:
            chunk = os.read(master_fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if not sent and b"password" in buf.lower():
            os.write(master_fd, password.encode("utf-8"))
            sent = True
os.close(master_fd)
rc = proc.wait(timeout=10)
if rc != 0:
    sys.exit(rc)
PY
      xcrun notarytool submit "$dmg_path" \
        --keychain-profile "$notary_profile" \
        --keychain "$notary_kc" \
        --wait
    )
    xcrun stapler staple "$dmg_path"
  else
    echo "==> Skipping Apple Notarization (optional credentials not configured)."
  fi
}

# 生成 Xcode 工程并编译 Release 版本的 OhMyMac.app
build_release_app() {
  local version="$1"
  local build_number="$2"
  local derived_data_dir="$3"
  local skip_rust_build="$4"

  if [[ "$skip_rust_build" -eq 0 ]]; then
    echo "==> [1/6] Building Rust core and omm CLI in release mode..."
    OHMYMAC_RELEASE_VERSION="$version" "$ROOT_DIR/scripts/build-rust-core.sh" --release
    (cd "$ROOT_DIR/rust" && cargo build --locked --release -p omm-cli --target aarch64-apple-darwin)
  else
    echo "==> [1/6] Reusing pre-built Rust XCFramework..."
  fi

  echo "==> [2/6] Generating OhMyMac.xcodeproj via XcodeGen..."
  (cd "$ROOT_DIR" && xcodegen generate --spec project.yml)

  echo "==> [3/6] Building Release OhMyMac.app (arm64)..."
  xcodebuild \
    -project "$ROOT_DIR/OhMyMac.xcodeproj" \
    -scheme OhMyMac \
    -configuration Release \
    -destination 'platform=macOS,arch=arm64' \
    -derivedDataPath "$derived_data_dir" \
    MARKETING_VERSION="$version" \
    CURRENT_PROJECT_VERSION="$build_number" \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    build

  local omm_cli_bin="$ROOT_DIR/rust/target/aarch64-apple-darwin/release/omm"
  if [[ -f "$omm_cli_bin" ]]; then
    mkdir -p "$derived_data_dir/Build/Products/Release/OhMyMac.app/Contents/Helpers"
    cp "$omm_cli_bin" "$derived_data_dir/Build/Products/Release/OhMyMac.app/Contents/Helpers/omm"
    chmod 0755 "$derived_data_dir/Build/Products/Release/OhMyMac.app/Contents/Helpers/omm"
  fi
}

# 核验应用包 Info.plist 中的版本号与仓库元数据
verify_app_bundle() {
  local app_path="$1"
  local expected_version="$2"

  if [[ ! -d "$app_path" ]]; then
    echo "ERROR: Expected built app bundle not found at $app_path" >&2
    exit 1
  fi
  local embedded_version
  embedded_version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app_path/Contents/Info.plist")"
  local embedded_build
  embedded_build="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$app_path/Contents/Info.plist")"
  local embedded_repo
  embedded_repo="$(/usr/libexec/PlistBuddy -c 'Print :OhMyMacGitHubRepository' "$app_path/Contents/Info.plist")"
  if [[ "$embedded_version" != "$expected_version" ]]; then
    echo "ERROR: Embedded version ($embedded_version) != expected ($expected_version)" >&2
    exit 1
  fi
  "$ROOT_DIR/scripts/verify-app-bundle.sh" "$app_path"
  echo "    Verified Info.plist: v${embedded_version} (build ${embedded_build}), repo=${embedded_repo}"
}

# 使用系统镜像工具生成压缩只读 DMG 文件（新系统优先 diskutil，旧系统回退 hdiutil）
build_dmg_image() {
  local volume_name="$1"
  local source_dir="$2"
  local dmg_path="$3"

  if diskutil help image create from >/dev/null 2>&1; then
    diskutil image create from \
      --format UDZO \
      --volumeName "$volume_name" \
      "$source_dir" \
      "$dmg_path"
  else
    hdiutil create \
      -volname "$volume_name" \
      -srcfolder "$source_dir" \
      -ov \
      -format UDZO \
      -imagekey zlib-level=9 \
      "$dmg_path"
  fi
}

# 打包压缩 DMG 镜像并生成对应的 SHA-256 摘要文件
create_dmg_archive() {
  local app_path="$1"
  local dmg_stage_dir="$2"
  local output_dir="$3"
  local version="$4"
  local build_number="$5"

  echo "==> [5/6] Creating compressed DMG installer..."
  cp -R "$app_path" "$dmg_stage_dir/OhMyMac.app"
  ln -s /Applications "$dmg_stage_dir/Applications"

  local dmg_name="OhMyMac-${version}-arm64.dmg"
  local dmg_path="$output_dir/$dmg_name"
  rm -f "$dmg_path" "${dmg_path}.sha256"

  build_dmg_image "OhMyMac ${version}" "$dmg_stage_dir" "$dmg_path"

  notarize_and_staple_dmg "$dmg_path"

  echo "==> [6/6] Computing SHA-256 checksum..."
  (cd "$output_dir" && shasum -a 256 "$dmg_name" > "${dmg_name}.sha256")
  local sha_value
  sha_value="$(awk '{print $1}' "${dmg_path}.sha256")"
  echo "DMG packaging complete: v${version} (build ${build_number}) -> ${dmg_path} (${sha_value})"
}

# 解析命令行参数并驱动完整的发布打包流程
main() {
  local raw_version=""
  local build_number=""
  local output_dir="$ROOT_DIR/dist"
  local skip_rust_build=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version) raw_version="${2:-}"; shift 2 ;;
      --build-number) build_number="${2:-}"; shift 2 ;;
      --output-dir) output_dir="${2:-}"; shift 2 ;;
      --skip-rust-build) skip_rust_build=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) echo "ERROR: Unknown option '$1'" >&2; usage >&2; exit 1 ;;
    esac
  done

  if [[ -z "$raw_version" ]]; then
    raw_version="$(git -C "$ROOT_DIR" describe --tags --exact-match 2>/dev/null || echo "0.1.0")"
  fi
  local version="${raw_version#v}"
  version="${version#V}"
  validate_semver "$version"

  if [[ -z "$build_number" ]]; then
    build_number="$(git -C "$ROOT_DIR" rev-list --count HEAD 2>/dev/null || echo "1")"
  fi

  local work_dir
  work_dir="$(mktemp -d)"
  local derived_data_dir="$work_dir/DerivedData"
  local dmg_stage_dir="$work_dir/dmg-stage"
  mkdir -p "$derived_data_dir" "$dmg_stage_dir" "$output_dir"

  build_release_app "$version" "$build_number" "$derived_data_dir" "$skip_rust_build"
  local app_path="$derived_data_dir/Build/Products/Release/OhMyMac.app"
  verify_app_bundle "$app_path" "$version"
  echo "==> [4/6] Code-signing OhMyMac.app..."
  sign_app_bundle "$app_path"
  create_dmg_archive "$app_path" "$dmg_stage_dir" "$output_dir" "$version" "$build_number"
  rm -rf "$work_dir"
}

main "$@"
