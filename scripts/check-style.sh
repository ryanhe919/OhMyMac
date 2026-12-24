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
  echo "==> [1/5] Checking Google open-source file & symbol naming..."
  python3 "$ROOT_DIR/scripts/check_naming.py"

  local swift_files=()
  while IFS= read -r file; do
    swift_files+=("$file")
  done < <(collect_swift_files)

  echo "==> [2/5] Checking Google Swift Style Guide lint (${#swift_files[@]} files)..."
  swift format lint --strict --configuration "$SWIFT_CONFIG" "${swift_files[@]}"

  echo "==> [3/5] Checking Google Swift Style Guide formatting..."
  local unformatted=0
  TMP_FILE="$(mktemp)"
  trap '[[ -n "${TMP_FILE:-}" ]] && rm -f "$TMP_FILE"' EXIT
  for file in "${swift_files[@]}"; do
    swift format format --configuration "$SWIFT_CONFIG" "$file" > "$TMP_FILE"
    if ! cmp -s "$file" "$TMP_FILE"; then
      echo "Formatting mismatch (run 'just format'): ${file#"$ROOT_DIR/"}" >&2
      diff -u "$file" "$TMP_FILE" | head -n 40 >&2 || true
      unformatted=1
    fi
  done
  if [[ "$unformatted" -ne 0 ]]; then
    echo "ERROR: Swift files are not formatted per .swift-format. Run 'just format'." >&2
    exit 1
  fi

  echo "==> [4/5] Checking Rust formatting and Clippy naming/style lints..."
  (
    cd "$ROOT_DIR/rust"
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- \
      -D warnings \
      -D non_snake_case \
      -D non_camel_case_types \
      -D non_upper_case_globals
  )

  echo "==> [5/5] Checking Shell scripts with shellcheck..."
  if command -v shellcheck >/dev/null 2>&1; then
    shellcheck "$ROOT_DIR"/scripts/*.sh
  elif [[ "${CI:-}" == "true" ]]; then
    echo "ERROR: shellcheck is required in CI but not installed." >&2
    exit 1
  else
    echo "WARN: shellcheck not installed locally; skipping shellcheck (enforced in CI)."
  fi

  echo "All Google style and naming checks passed!"
}

main "$@"
