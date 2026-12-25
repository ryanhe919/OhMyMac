#!/usr/bin/env bash
# 校验已构建的 OhMyMac.app 应用包结构、Info.plist、权限、本地化资源与二进制架构完整性

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # 仓库根目录路径

# 验证应用包核心元数据与架构二进制是否存在且符合预期
verify_bundle_structure() {
  local app_path="$1"
  local info_plist="$app_path/Contents/Info.plist"
  local binary_path="$app_path/Contents/MacOS/OhMyMac"

  if [[ ! -d "$app_path" ]]; then
    echo "ERROR: App bundle not found at $app_path" >&2
    exit 1
  fi
  if [[ ! -f "$info_plist" ]]; then
    echo "ERROR: Info.plist missing in $app_path" >&2
    exit 1
  fi
  if [[ ! -x "$binary_path" ]]; then
    echo "ERROR: Executable binary missing or non-executable at $binary_path" >&2
    exit 1
  fi

  local bundle_id
  bundle_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$info_plist")"
  local version
  version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$info_plist")"
  local repo
  repo="$(/usr/libexec/PlistBuddy -c 'Print :OhMyMacGitHubRepository' "$info_plist")"
  if [[ "$bundle_id" != "dev.ohmymac.app" || -z "$version" || -z "$repo" ]]; then
    echo "ERROR: Invalid Info.plist metadata (id=$bundle_id, version=$version, repo=$repo)" >&2
    exit 1
  fi

  local arch_info
  arch_info="$(lipo -archs "$binary_path")"
  if [[ "$arch_info" != *"arm64"* ]]; then
    echo "ERROR: Expected arm64 architecture in $binary_path, got '$arch_info'" >&2
    exit 1
  fi
  echo "Verified App Bundle: $bundle_id v$version ($arch_info), repo=$repo"
}

# 验证应用包包含中英文本地化资源且动态链接库完整
verify_bundle_resources() {
  local app_path="$1"
  local binary_path="$app_path/Contents/MacOS/OhMyMac"
  local core_bundle="$app_path/Contents/Resources/OhMyMacCore_OhMyMacCore.bundle"

  if [[ ! -d "$core_bundle/Contents/Resources/zh-Hans.lproj" \
    && ! -d "$core_bundle/zh-Hans.lproj" ]]; then
    echo "ERROR: zh-Hans localization bundle missing inside $app_path" >&2
    exit 1
  fi
  if [[ ! -d "$core_bundle/Contents/Resources/en.lproj" \
    && ! -d "$core_bundle/en.lproj" ]]; then
    echo "ERROR: en localization bundle missing inside $app_path" >&2
    exit 1
  fi
  otool -L "$binary_path" >/dev/null
  echo "Verified localization bundles and Mach-O linkage for $app_path"
}

# 验证内置 SMAppService 特权 XPC 助手二进制架构与 LaunchDaemon 清单合法性
verify_privileged_helper() {
  local app_path="$1"
  local helper_bin="$app_path/Contents/Library/HelperTools/OhMyMacPrivilegedHelper"
  local daemon_plist="$app_path/Contents/Library/LaunchDaemons/dev.ohmymac.app.helper.plist"

  if [[ ! -x "$helper_bin" ]]; then
    echo "ERROR: Embedded privileged helper missing or non-executable at $helper_bin" >&2
    exit 1
  fi
  local helper_arch
  helper_arch="$(lipo -archs "$helper_bin")"
  if [[ "$helper_arch" != *"arm64"* ]]; then
    echo "ERROR: Expected arm64 architecture in $helper_bin, got '$helper_arch'" >&2
    exit 1
  fi
  otool -L "$helper_bin" >/dev/null

  local helper_info_tmp
  helper_info_tmp="$(mktemp)"
  otool -P "$helper_bin" | awk '/^<\?xml/,0' > "$helper_info_tmp"
  plutil -lint "$helper_info_tmp" >/dev/null
  local helper_bundle_id
  helper_bundle_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$helper_info_tmp")"
  rm -f "$helper_info_tmp"
  if [[ "$helper_bundle_id" != "dev.ohmymac.app.helper" ]]; then
    echo "ERROR: Invalid embedded __TEXT,__info_plist CFBundleIdentifier '$helper_bundle_id' in $helper_bin" >&2
    exit 1
  fi

  if [[ ! -f "$daemon_plist" ]]; then
    echo "ERROR: Embedded LaunchDaemon plist missing at $daemon_plist" >&2
    exit 1
  fi
  plutil -lint "$daemon_plist" >/dev/null

  local label
  label="$(/usr/libexec/PlistBuddy -c 'Print :Label' "$daemon_plist")"
  local bundle_program
  bundle_program="$(/usr/libexec/PlistBuddy -c 'Print :BundleProgram' "$daemon_plist")"
  local mach_service
  mach_service="$(/usr/libexec/PlistBuddy -c 'Print :MachServices:dev.ohmymac.app.helper' "$daemon_plist")"
  local assoc_bundle
  assoc_bundle="$(/usr/libexec/PlistBuddy -c 'Print :AssociatedBundleIdentifiers:0' "$daemon_plist")"
  if [[ "$label" != "dev.ohmymac.app.helper" \
    || "$bundle_program" != "Contents/Library/HelperTools/OhMyMacPrivilegedHelper" \
    || "$mach_service" != "true" \
    || "$assoc_bundle" != "dev.ohmymac.app" ]]; then
    echo "ERROR: Invalid LaunchDaemon plist metadata (label=$label, program=$bundle_program, mach=$mach_service, assoc=$assoc_bundle)" >&2
    exit 1
  fi
  echo "Verified Privileged Helper: $label ($helper_arch), program=$bundle_program"
}

# 定位并验证指定路径的 OhMyMac.app 应用包
main() {
  local app_path="${1:-$ROOT_DIR/build/DerivedData/Build/Products/Debug/OhMyMac.app}"
  verify_bundle_structure "$app_path"
  verify_bundle_resources "$app_path"
  verify_privileged_helper "$app_path"
}

main "$@"
