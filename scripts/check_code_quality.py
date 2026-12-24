#!/usr/bin/env python3
"""企业级静态代码质量门禁入口，统一执行命名、注释、行数、复杂度、架构与安全检查。"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent  # 脚本所在目录路径
if str(SCRIPT_DIR) not in sys.path:
  sys.path.insert(0, str(SCRIPT_DIR))

from quality.rules_architecture import check_architecture
from quality.rules_rust import check_rust_files
from quality.rules_scripts import check_python_files, check_shell_files
from quality.rules_security import check_security
from quality.rules_swift import check_swift_files

VALID_SCOPES = ("all", "swift", "rust", "scripts", "architecture", "security")  # 支持的检查范围选项


def parse_args(argv: list[str]) -> argparse.Namespace:
  """解析命令行参数以支持按模块分组执行检查。"""
  parser = argparse.ArgumentParser(description="OhMyMac 企业级代码质量门禁")
  parser.add_argument(
      "--scope",
      choices=VALID_SCOPES,
      default="all",
      help="指定要执行的检查子集",
  )
  parser.add_argument(
      "--path",
      default=None,
      help="仅检查指定相对路径前缀下的源文件",
  )
  parser.add_argument(
      "--max-errors",
      type=int,
      default=200,
      help="终端最多输出的违规条目数",
  )
  return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
  """按选定范围执行企业级静态检查并输出汇总结果。"""
  args = parse_args(sys.argv[1:] if argv is None else argv)
  errors: list[str] = []
  counts: dict[str, int] = {}
  if args.scope in ("all", "swift"):
    counts["Swift"] = check_swift_files(errors, path_prefix=args.path)
  if args.scope in ("all", "rust"):
    counts["Rust"] = check_rust_files(errors, path_prefix=args.path)
  if args.scope in ("all", "scripts"):
    counts["Shell"] = check_shell_files(errors)
    counts["Python"] = check_python_files(errors)
  if args.scope in ("all", "architecture"):
    check_architecture(errors)
  if args.scope in ("all", "security"):
    check_security(errors)
  if errors:
    print(f"发现 {len(errors)} 项企业级代码规范违规:", file=sys.stderr)
    for err in errors[: args.max_errors]:
      print(f"  - {err}", file=sys.stderr)
    if len(errors) > args.max_errors:
      print(f"  ... 另有 {len(errors) - args.max_errors} 项未展开", file=sys.stderr)
    return 1
  summary = ", ".join(f"{k}: {v}" for k, v in counts.items())
  print(f"企业级静态代码质量门禁通过 ({summary or args.scope}).")
  return 0


if __name__ == "__main__":
  sys.exit(main())
