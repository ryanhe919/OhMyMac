#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SWIFT_CONFIG="$ROOT_DIR/.swift-format"

collect_swift_files() {
  find "$ROOT_DIR/apple" \
    -type f -name '*.swift' \
    -not -path '*/.build/*' \
    -not -path '*/.swiftpm/*' \
    -not -path '*/Generated/*' \
    -not -path '*/Frameworks/*' \
    | sort
}

main() {
  local swift_files=()
  while IFS= read -r file; do
    swift_files+=("$file")
  done < <(collect_swift_files)

  echo "==> Formatting Swift files (${#swift_files[@]} files) per Google Swift Style Guide..."
  swift format format --in-place --configuration "$SWIFT_CONFIG" "${swift_files[@]}"

  echo "==> Formatting Rust workspace..."
  (
    cd "$ROOT_DIR/rust"
    cargo fmt --all
  )

  echo "Formatting complete!"
}

main "$@"
