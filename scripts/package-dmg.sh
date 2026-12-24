#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENTITLEMENTS_PATH="$ROOT_DIR/apple/OhMyMacApp/Resources/OhMyMac.entitlements"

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

Optional signing & notarization environment variables:
  DEVELOPER_ID_APPLICATION   Codesign identity (e.g. "Developer ID Application: ...")
  APPLE_ID                   Apple ID email for notarytool
  APPLE_APP_SPECIFIC_PASSWORD App-specific password for notarytool
  APPLE_TEAM_ID              Apple Developer Team ID for notarytool
EOF
}

validate_semver() {
  local version="$1"
  if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    echo "ERROR: Invalid semantic version '$version' (expected e.g. 0.2.0 or 0.2.0-beta.1)." >&2
    exit 1
  fi
}

sign_app_bundle() {
  local app_path="$1"
  if [[ -n "${DEVELOPER_ID_APPLICATION:-}" ]]; then
    echo "==> Signing OhMyMac.app with Developer ID: $DEVELOPER_ID_APPLICATION"
    codesign --force --deep --options runtime --timestamp \
      --entitlements "$ENTITLEMENTS_PATH" \
      --sign "$DEVELOPER_ID_APPLICATION" \
      "$app_path"
  else
    echo "==> Signing OhMyMac.app with Ad-hoc signature (no DEVELOPER_ID_APPLICATION set)"
    codesign --force --deep --sign - \
      --entitlements "$ENTITLEMENTS_PATH" \
      "$app_path"
  fi

  codesign --verify --deep --strict --verbose=2 "$app_path"
}

notarize_and_staple_dmg() {
  local dmg_path="$1"
  if [[ -n "${DEVELOPER_ID_APPLICATION:-}" ]]; then
    echo "==> Signing DMG with Developer ID..."
    codesign --force --timestamp --sign "$DEVELOPER_ID_APPLICATION" "$dmg_path"
  fi

  if [[ -n "${DEVELOPER_ID_APPLICATION:-}" \
    && -n "${APPLE_ID:-}" \
    && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" \
    && -n "${APPLE_TEAM_ID:-}" ]]; then
    echo "==> Submitting DMG for Apple Notarization..."
    xcrun notarytool submit "$dmg_path" \
      --apple-id "$APPLE_ID" \
      --password "$APPLE_APP_SPECIFIC_PASSWORD" \
      --team-id "$APPLE_TEAM_ID" \
      --wait
    echo "==> Stapling notarization ticket to DMG..."
    xcrun stapler staple "$dmg_path"
  else
    echo "==> Skipping Apple Notarization (optional credentials not configured)."
  fi
}

main() {
  local raw_version=""
  local build_number=""
  local output_dir="$ROOT_DIR/dist"
  local skip_rust_build=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)
        raw_version="${2:-}"
        shift 2
        ;;
      --build-number)
        build_number="${2:-}"
        shift 2
        ;;
      --output-dir)
        output_dir="${2:-}"
        shift 2
        ;;
      --skip-rust-build)
        skip_rust_build=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "ERROR: Unknown option '$1'" >&2
        usage >&2
        exit 1
        ;;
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

  echo "==> Packaging OhMyMac v${version} (Build ${build_number}, arm64)"

  if [[ "$skip_rust_build" -eq 0 ]]; then
    echo "==> [1/6] Building Rust core in release mode (OHMYMAC_RELEASE_VERSION=${version})..."
    OHMYMAC_RELEASE_VERSION="$version" "$ROOT_DIR/scripts/build-rust-core.sh" --release
  else
    echo "==> [1/6] Reusing pre-built Rust XCFramework (--skip-rust-build)..."
  fi

  echo "==> [2/6] Generating OhMyMac.xcodeproj via XcodeGen..."
  (
    cd "$ROOT_DIR"
    xcodegen generate --spec project.yml
  )

  WORK_DIR="$(mktemp -d)"
  trap '[[ -n "${WORK_DIR:-}" ]] && rm -rf "$WORK_DIR"' EXIT

  local derived_data_dir="$WORK_DIR/DerivedData"
  local dmg_stage_dir="$WORK_DIR/dmg-stage"
  mkdir -p "$derived_data_dir" "$dmg_stage_dir" "$output_dir"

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

  local app_path="$derived_data_dir/Build/Products/Release/OhMyMac.app"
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
  if [[ "$embedded_version" != "$version" ]]; then
    echo "ERROR: Embedded CFBundleShortVersionString ($embedded_version) != expected ($version)" >&2
    exit 1
  fi
  echo "    Verified Info.plist: v${embedded_version} (build ${embedded_build}), repo=${embedded_repo}"

  echo "==> [4/6] Code-signing OhMyMac.app..."
  sign_app_bundle "$app_path"

  echo "==> [5/6] Creating compressed DMG installer..."
  cp -R "$app_path" "$dmg_stage_dir/OhMyMac.app"
  ln -s /Applications "$dmg_stage_dir/Applications"

  local dmg_name="OhMyMac-${version}-arm64.dmg"
  local dmg_path="$output_dir/$dmg_name"
  rm -f "$dmg_path" "${dmg_path}.sha256"

  hdiutil create \
    -volname "OhMyMac ${version}" \
    -srcfolder "$dmg_stage_dir" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "$dmg_path"

  notarize_and_staple_dmg "$dmg_path"

  echo "==> [6/6] Computing SHA-256 checksum..."
  (
    cd "$output_dir"
    shasum -a 256 "$dmg_name" > "${dmg_name}.sha256"
  )

  local sha_value
  sha_value="$(awk '{print $1}' "${dmg_path}.sha256")"
  echo ""
  echo "DMG packaging complete!"
  echo "  Version  : v${version} (build ${build_number})"
  echo "  DMG      : ${dmg_path}"
  echo "  Checksum : ${dmg_path}.sha256 (${sha_value})"
}

main "$@"
