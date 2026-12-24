#!/usr/bin/env bash
# 为本地仓库安装企业级 Git pre-commit 静态质量门禁钩子

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" # 仓库根目录路径

# 将快速质量校验脚本写入 Git pre-commit 钩子并赋予执行权限
install_pre_commit_hook() {
  local git_hooks_dir
  git_hooks_dir="$(git -C "$ROOT_DIR" rev-parse --git-path hooks)"
  mkdir -p "$git_hooks_dir"
  local hook_path="$git_hooks_dir/pre-commit"

  cat > "$hook_path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(git rev-parse --show-toplevel)"
echo "==> [pre-commit] Running OhMyMac enterprise static quality gate..."
python3 "$ROOT_DIR/scripts/check_code_quality.py"
EOF

  chmod +x "$hook_path"
  echo "Installed pre-commit hook at: $hook_path"
}

# 执行本地开发钩子安装入口
main() {
  install_pre_commit_hook
}

main "$@"
