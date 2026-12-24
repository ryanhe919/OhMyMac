#!/usr/bin/env bash
# 统一执行项目企业级静态质量门禁、Swift 与 Rust 格式化和 Lint 以及 Shell 检查

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # 仓库根目录路径
SWIFT_CONFIG="$ROOT_DIR/.swift-format" # Swift 风格与静态规则配置文件路径

# 收集仓库内待检查的 Swift 源文件列表
collect_swift_files() {
  find "$ROOT_DIR/apple" \
    -type f -name '*.swift' \
    -not -path '*/.build/*' \
    -not -path '*/.swiftpm/*' \
    -not -path '*/Generated/*' \
    -not -path '*/Frameworks/*' \
    | sort
}

# 检查 Swift 代码是否符合格式化与严格静态规则
check_swift_style() {
  local swift_files=()
  while IFS= read -r file; do
    swift_files+=("$file")
  done < <(collect_swift_files)

  echo "==> [2/6] Checking Swift style lint (${#swift_files[@]} files)..."
  swift format lint --strict --configuration "$SWIFT_CONFIG" "${swift_files[@]}"

  echo "==> [3/6] Checking Swift formatting..."
  local unformatted=0
  local tmp_file
  tmp_file="$(mktemp)"
  for file in "${swift_files[@]}"; do
    swift format format --configuration "$SWIFT_CONFIG" "$file" > "$tmp_file"
    if ! cmp -s "$file" "$tmp_file"; then
      echo "Formatting mismatch (run 'just format'): ${file#"$ROOT_DIR/"}" >&2
      diff -u "$file" "$tmp_file" | head -n 40 >&2 || true
      unformatted=1
    fi
  done
  rm -f "$tmp_file"
  if [[ "$unformatted" -ne 0 ]]; then
    echo "ERROR: Swift files are not formatted per .swift-format. Run 'just format'." >&2
    exit 1
  fi
}

# 检查 Rust 格式化、Clippy 严格规则与可选的供应链依赖安全
check_rust_style() {
  echo "==> [4/6] Checking Rust formatting and strict Clippy lints..."
  (
    cd "$ROOT_DIR/rust"
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- \
      -D warnings \
      -D non_snake_case \
      -D non_camel_case_types \
      -D non_upper_case_globals \
      -D clippy::too_many_arguments \
      -D clippy::too_many_lines \
      -D clippy::unwrap_used \
      -D clippy::expect_used
  )

  echo "==> [5/6] Checking Rust dependency advisories and licenses..."
  if command -v cargo-deny >/dev/null 2>&1; then
    (cd "$ROOT_DIR/rust" && cargo deny check)
  elif [[ "${CI:-}" == "true" ]]; then
    echo "WARN: cargo-deny not installed in this runner; handled by dedicated audit job."
  else
    echo "WARN: cargo-deny not installed locally; skipping local supply-chain audit."
  fi
}

# 检查仓库内全部 Shell 脚本的静态语法与安全性
check_shell_scripts() {
  echo "==> [6/6] Checking Shell scripts with shellcheck..."
  if command -v shellcheck >/dev/null 2>&1; then
    shellcheck "$ROOT_DIR"/scripts/*.sh
  elif [[ "${CI:-}" == "true" ]]; then
    echo "ERROR: shellcheck is required in CI but not installed." >&2
    exit 1
  else
    echo "WARN: shellcheck not installed locally; skipping shellcheck (enforced in CI)."
  fi
}

# 顺序执行全部企业级代码规范与静态门禁检查
main() {
  echo "==> [1/6] Running enterprise code quality, comment, architecture & security gates..."
  python3 "$ROOT_DIR/scripts/check_code_quality.py"
  check_swift_style
  check_rust_style
  check_shell_scripts
  echo "All enterprise quality, style, architecture, and security checks passed!"
}

main "$@"
