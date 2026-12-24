"""Python 与 Shell 脚本的命名、注释、行数与复杂度检查。"""

from __future__ import annotations

import ast
import io
from pathlib import Path
import re
import tokenize

from quality.constants import (
    MAX_FILE_LINES,
    MAX_FUNC_LINES,
    MAX_FUNC_PARAMS,
    MAX_NESTING_DEPTH,
    PYTHON_FUNC_RE,
    REPO_ROOT,
    SHELL_FILE_RE,
    SNAKE_CASE_RE,
    UPPER_CAMEL_RE,
    UPPER_CONST_RE,
    has_chinese,
    is_excluded,
)

SHELL_FUNC_RE = re.compile(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*\(\)\s*\{")  # Shell 函数声明模式
SHELL_CONST_RE = re.compile(r"^(?:readonly\s+)?([A-Z][A-Z0-9_]*)=")  # Shell 顶层常量声明模式
SHELL_HEREDOC_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?")  # Shell Here-Doc 起始模式
SHELL_NEST_OPEN_RE = re.compile(r"^\s*(if|for|while|until|case)\b")  # Shell 控制流开启模式
SHELL_NEST_CLOSE_RE = re.compile(r"^\s*(fi|done|esac)\b")  # Shell 控制流结束模式


def _py_nesting_depth(node: ast.AST, current: int = 0) -> int:
  """递归计算 Python 抽象语法树节点的最大控制流嵌套深度。"""
  best = current
  for child in ast.iter_child_nodes(node):
    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
      continue
    is_elif = (
        isinstance(node, ast.If)
        and isinstance(child, ast.If)
        and len(node.orelse) == 1
        and node.orelse[0] is child
    )
    if is_elif:
      depth = _py_nesting_depth(child, current)
    elif isinstance(
        child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
    ):
      depth = _py_nesting_depth(child, current + 1)
    else:
      depth = _py_nesting_depth(child, current)
    if depth > best:
      best = depth
  return best


def _extract_python_comments(source: str) -> dict[int, str]:
  """使用词法分析器提取 Python 源码中的所有行注释。"""
  comments: dict[int, str] = {}
  tokens = tokenize.generate_tokens(io.StringIO(source).readline)
  for tok_type, tok_str, start, _, _ in tokens:
    if tok_type == tokenize.COMMENT:
      comments[start[0]] = tok_str
  return comments


def _check_python_function(
    rel: Path,
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    comments: dict[int, str],
    errors: list[str],
) -> None:
  """校验单个 Python 函数的命名、注释、行数、参数量与嵌套深度。"""
  if not PYTHON_FUNC_RE.match(node.name):
    errors.append(f"{rel}:{node.lineno}: Python 函数 '{node.name}' 必须使用 snake_case 命名")
  doc = ast.get_docstring(node) or ""
  if not has_chinese(doc):
    errors.append(f"{rel}:{node.lineno}: Python 函数 '{node.name}' 缺少中文功能文档注释")
  end_lineno = node.end_lineno or node.lineno
  length = end_lineno - node.lineno + 1
  if length > MAX_FUNC_LINES:
    errors.append(f"{rel}:{node.lineno}: Python 函数 '{node.name}' 共 {length} 行，超过上限 {MAX_FUNC_LINES}")
  args = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
  args = [a for a in args if a not in ("self", "cls")]
  if len(args) > MAX_FUNC_PARAMS:
    errors.append(f"{rel}:{node.lineno}: Python 函数 '{node.name}' 参数数量 {len(args)} 超过上限 {MAX_FUNC_PARAMS}")
  depth = _py_nesting_depth(node)
  if depth > MAX_NESTING_DEPTH:
    errors.append(f"{rel}:{node.lineno}: Python 函数 '{node.name}' 嵌套深度 {depth} 超过上限 {MAX_NESTING_DEPTH}")
  for ln in range(node.lineno + 1, end_lineno + 1):
    if ln in comments:
      errors.append(f"{rel}:{ln}: Python 函数 '{node.name}' 内部禁止出现注释")


def _check_python_constants(
    rel: Path,
    tree: ast.Module,
    comments: dict[int, str],
    errors: list[str],
) -> None:
  """校验 Python 模块顶层常量是否具备中文行内说明注释。"""
  for stmt in tree.body:
    if not isinstance(stmt, ast.Assign):
      continue
    for target in stmt.targets:
      if isinstance(target, ast.Name) and UPPER_CONST_RE.match(target.id):
        if not has_chinese(comments.get(stmt.lineno, "")):
          errors.append(f"{rel}:{stmt.lineno}: Python 常量 '{target.id}' 缺少中文行内说明注释")


def _check_single_python_file(path: Path, rel: Path, errors: list[str]) -> None:
  """对单个 Python 脚本执行全部企业级代码规范检查。"""
  if path.stem != "__init__" and not SNAKE_CASE_RE.match(path.stem):
    errors.append(f"{rel}: Python 文件名必须为 snake_case.py，当前为 '{path.name}'")
  source = path.read_text(encoding="utf-8")
  raw_lines = source.splitlines()
  if len(raw_lines) > MAX_FILE_LINES:
    errors.append(f"{rel}: Python 文件共 {len(raw_lines)} 行，超过上限 {MAX_FILE_LINES}")
  tree = ast.parse(source, filename=str(rel))
  module_doc = ast.get_docstring(tree) or ""
  if not has_chinese(module_doc):
    errors.append(f"{rel}:1: Python 文件顶部缺少中文模块文档概述")
  comments = _extract_python_comments(source)
  _check_python_constants(rel, tree, comments, errors)
  for node in ast.walk(tree):
    if isinstance(node, ast.ClassDef):
      if not UPPER_CAMEL_RE.match(node.name):
        errors.append(f"{rel}:{node.lineno}: Python 类 '{node.name}' 必须使用 UpperCamelCase 命名")
      if not has_chinese(ast.get_docstring(node) or ""):
        errors.append(f"{rel}:{node.lineno}: Python 类 '{node.name}' 缺少中文功能文档注释")
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
      _check_python_function(rel, node, comments, errors)


def check_python_files(errors: list[str]) -> int:
  """遍历并检查 scripts 目录下全部 Python 文件。"""
  scripts_dir = REPO_ROOT / "scripts"
  if not scripts_dir.exists():
    return 0
  checked = 0
  for path in sorted(scripts_dir.rglob("*.py")):
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel):
      continue
    checked += 1
    _check_single_python_file(path, rel, errors)
  return checked


def _check_shell_function_body(
    rel: Path,
    func_name: str,
    lines: list[str],
    start_idx: int,
    errors: list[str],
) -> int:
  """校验单个 Shell 函数的行数、嵌套深度与无内部注释要求并返回结束行索引。"""
  end_idx = start_idx
  heredoc_end: str | None = None
  nest = 0
  max_nest = 0
  for idx in range(start_idx + 1, len(lines)):
    line = lines[idx]
    stripped = line.strip()
    if heredoc_end is not None:
      if stripped == heredoc_end:
        heredoc_end = None
      continue
    hd = SHELL_HEREDOC_RE.search(line)
    if hd:
      heredoc_end = hd.group(1)
      continue
    if line == "}":
      end_idx = idx
      break
    if stripped.startswith("#"):
      errors.append(f"{rel}:{idx + 1}: Shell 函数 '{func_name}' 内部禁止出现注释")
    if SHELL_NEST_OPEN_RE.match(line):
      nest += 1
      if nest > max_nest:
        max_nest = nest
    elif SHELL_NEST_CLOSE_RE.match(line) and nest > 0:
      nest -= 1
  length = end_idx - start_idx + 1
  if length > MAX_FUNC_LINES:
    errors.append(f"{rel}:{start_idx + 1}: Shell 函数 '{func_name}' 共 {length} 行，超过上限 {MAX_FUNC_LINES}")
  if max_nest > MAX_NESTING_DEPTH:
    errors.append(f"{rel}:{start_idx + 1}: Shell 函数 '{func_name}' 嵌套深度 {max_nest} 超过上限 {MAX_NESTING_DEPTH}")
  return end_idx


def _check_single_shell_file(path: Path, rel: Path, errors: list[str]) -> None:
  """对单个 Shell 脚本执行命名、文件头、函数注释、常量注释与复杂度检查。"""
  if not SHELL_FILE_RE.match(path.name):
    errors.append(f"{rel}: Shell 脚本名必须为小写 kebab-case 或 snake_case，当前为 '{path.name}'")
  content = path.read_text(encoding="utf-8")
  lines = content.splitlines()
  if len(lines) > MAX_FILE_LINES:
    errors.append(f"{rel}: Shell 文件共 {len(lines)} 行，超过上限 {MAX_FILE_LINES}")
  if not lines or lines[0].strip() != "#!/usr/bin/env bash":
    errors.append(f"{rel}:1: Shell 脚本首行必须为 '#!/usr/bin/env bash'")
  header_text = " ".join(l for l in lines[1:5] if l.strip().startswith("#"))
  if not has_chinese(header_text):
    errors.append(f"{rel}:2: Shell 脚本顶部缺少中文功能概述注释")
  if "set -euo pipefail" not in content:
    errors.append(f"{rel}: Shell 脚本必须启用 'set -euo pipefail'")
  idx = 0
  while idx < len(lines):
    line = lines[idx]
    func_match = SHELL_FUNC_RE.match(line)
    if func_match:
      func_name = func_match.group(1)
      if not SNAKE_CASE_RE.match(func_name):
        errors.append(f"{rel}:{idx + 1}: Shell 函数 '{func_name}' 必须使用 snake_case 命名")
      prev = lines[idx - 1].strip() if idx > 0 else ""
      if not prev.startswith("#") or not has_chinese(prev):
        errors.append(f"{rel}:{idx + 1}: Shell 函数 '{func_name}' 缺少中文功能注释")
      idx = _check_shell_function_body(rel, func_name, lines, idx, errors) + 1
      continue
    const_match = SHELL_CONST_RE.match(line)
    if const_match and ("#" not in line or not has_chinese(line.split("#", 1)[1])):
      errors.append(f"{rel}:{idx + 1}: Shell 常量 '{const_match.group(1)}' 缺少中文行内说明注释")
    idx += 1


def check_shell_files(errors: list[str]) -> int:
  """遍历并检查 scripts 目录下全部 Shell 脚本。"""
  scripts_dir = REPO_ROOT / "scripts"
  if not scripts_dir.exists():
    return 0
  checked = 0
  for path in sorted(scripts_dir.rglob("*.sh")):
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel):
      continue
    checked += 1
    _check_single_shell_file(path, rel, errors)
  return checked
