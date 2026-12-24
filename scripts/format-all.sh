#!/usr/bin/env bash
# 自动格式化仓库中全部 Swift 与 Rust 源码文件

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # 仓库根目录路径
SWIFT_CONFIG="$ROOT_DIR/.swift-format" # Swift 格式化配置文件路径

# 收集仓库内需要格式化的 Swift 源文件列表
collect_swift_files() {
  find "$ROOT_DIR/apple" \
    -type f -name '*.swift' \
    -not -path '*/.build/*' \
    -not -path '*/.swiftpm/*' \
    -not -path '*/Generated/*' \
    -not -path '*/Frameworks/*' \
    | sort
}

# 对 Swift 与 Rust 工作区执行原地格式化
main() {
  local swift_files=()
  while IFS= read -r file; do
    swift_files+=("$file")
  done < <(collect_swift_files)

  echo "==> Formatting Swift files (${#swift_files[@]} files)..."
  swift format format --in-place --configuration "$SWIFT_CONFIG" "${swift_files[@]}"

  echo "==> Formatting Rust workspace..."
  (
    cd "$ROOT_DIR/rust"
    cargo fmt --all
  )

  echo "Formatting complete!"
}

main "$@"
