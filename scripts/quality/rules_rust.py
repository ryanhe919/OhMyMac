"""Rust 源码命名、文件头、类型与函数注释、常量行内注释及复杂度检查。"""

from __future__ import annotations

from pathlib import Path
import re

from quality.constants import (
    KEBAB_CASE_RE,
    MAX_FILE_LINES,
    MAX_FUNC_LINES,
    MAX_FUNC_PARAMS,
    MAX_NESTING_DEPTH,
    REPO_ROOT,
    SNAKE_CASE_RE,
    UPPER_CAMEL_RE,
    has_chinese,
    is_excluded,
)
from quality.lexer import (
    LineComment,
    compute_nesting_depth,
    count_signature_params,
    find_block_span,
    lex_c_family,
)

RUST_TYPE_RE = re.compile(  # Rust 结构体枚举与 Trait 声明模式
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?"
    r"(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
RUST_FUNC_RE = re.compile(  # Rust 函数声明模式
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?"
    r"(?:unsafe\s+)?(?:extern(?:\s+\"[^\"]*\")?\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
RUST_CONST_RE = re.compile(  # Rust 模块级与类型级常量声明模式
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:"
)


def _has_preceding_rust_doc(raw_lines: list[str], decl_idx: int) -> bool:
  """检查 Rust 声明前是否紧邻包含中文的三斜杠文档注释。"""
  idx = decl_idx - 1
  bracket_balance = 0
  while idx >= 0:
    stripped = raw_lines[idx].strip()
    if stripped == "":
      if bracket_balance > 0:
        idx -= 1
        continue
      return False
    if bracket_balance > 0:
      bracket_balance += stripped.count("]") - stripped.count("[")
      idx -= 1
      continue
    if stripped.startswith("#["):
      idx -= 1
      continue
    if stripped.endswith("]") and not stripped.startswith("///") and not stripped.startswith("//"):
      diff = stripped.count("]") - stripped.count("[")
      if diff >= 0:
        bracket_balance += diff
        idx -= 1
        continue
    if stripped.startswith("///"):
      doc_lines = []
      while idx >= 0 and raw_lines[idx].strip().startswith("///"):
        doc_lines.append(raw_lines[idx].strip())
        idx -= 1
      return has_chinese(" ".join(doc_lines))
    return False
  return False


def _check_rust_file_header(rel: Path, raw_lines: list[str], errors: list[str]) -> None:
  """校验 Rust 文件顶部是否存在中文模块级功能概述注释。"""
  header_lines: list[str] = []
  for line in raw_lines:
    stripped = line.strip()
    if stripped == "":
      if header_lines:
        break
      continue
    if stripped.startswith("//!"):
      header_lines.append(stripped)
    else:
      break
  if not header_lines or not has_chinese(" ".join(header_lines)):
    errors.append(f"{rel}:1: Rust 文件顶部缺少中文模块级功能概述注释 (//!)")


def _find_const_end_line(code_lines: list[str], start_idx: int) -> int:
  """查找 Rust 常量声明结束分号所在的行号。"""
  for idx in range(start_idx, min(len(code_lines), start_idx + 40)):
    if ";" in code_lines[idx]:
      return idx + 1
  return start_idx + 1


def _check_rust_constants(
    rel: Path,
    code_lines: list[str],
    comments_by_line: dict[int, list[LineComment]],
    func_ranges: list[tuple[int, int]],
    errors: list[str],
) -> None:
  """校验 Rust 文件级与类型级常量是否具备中文行内说明注释。"""
  for idx, line in enumerate(code_lines):
    line_no = idx + 1
    if any(start < line_no < end for start, end in func_ranges):
      continue
    match = RUST_CONST_RE.match(line)
    if not match:
      continue
    const_name = match.group(1)
    end_line = _find_const_end_line(code_lines, idx)
    candidate_lines = {line_no, line_no + 1, end_line}
    found = any(
        has_chinese(c.text)
        for ln in candidate_lines
        for c in comments_by_line.get(ln, [])
        if c.kind == "line"
    )
    if not found:
      errors.append(f"{rel}:{line_no}: Rust 常量 '{const_name}' 缺少中文行内说明注释")


def _is_foreign_link_decl(raw_lines: list[str], decl_idx: int) -> bool:
  """判断声明前紧邻的属性中是否包含 C ABI 外部符号绑定 #[link_name = ...]。"""
  idx = decl_idx - 1
  while idx >= 0:
    stripped = raw_lines[idx].strip()
    if stripped.startswith("#[link_name"):
      return True
    if stripped.startswith("#[") or stripped.startswith("///"):
      idx -= 1
      continue
    break
  return False


def _check_rust_functions(
    rel: Path,
    raw_lines: list[str],
    code_lines: list[str],
    comments_by_line: dict[int, list[LineComment]],
    errors: list[str],
) -> list[tuple[int, int]]:
  """校验 Rust 函数命名、注释、行数、嵌套深度、参数量与函数体无注释约束。"""
  func_ranges: list[tuple[int, int]] = []
  for idx, line in enumerate(code_lines):
    match = RUST_FUNC_RE.match(line)
    if not match:
      continue
    line_no = idx + 1
    func_name = match.group(1)
    if not SNAKE_CASE_RE.match(func_name):
      errors.append(f"{rel}:{line_no}: Rust 函数 '{func_name}' 必须使用 snake_case 命名")
    if not _has_preceding_rust_doc(raw_lines, idx):
      errors.append(f"{rel}:{line_no}: Rust 函数 '{func_name}' 缺少中文功能注释")
    span = find_block_span(code_lines, idx)
    is_foreign_abi = span is None and _is_foreign_link_decl(raw_lines, idx)
    param_count = count_signature_params(code_lines, idx, "rust")
    if not is_foreign_abi and param_count > MAX_FUNC_PARAMS:
      errors.append(
          f"{rel}:{line_no}: Rust 函数 '{func_name}' 参数数量 {param_count} 超过上限 {MAX_FUNC_PARAMS}"
      )
    if span is None:
      continue
    body_start, body_end = span
    func_ranges.append((body_start + 1, body_end + 1))
    length = body_end - idx + 1
    if length > MAX_FUNC_LINES:
      errors.append(
          f"{rel}:{line_no}: Rust 函数 '{func_name}' 共 {length} 行，超过上限 {MAX_FUNC_LINES}"
      )
    depth = compute_nesting_depth(code_lines, body_start, body_end, "rust")
    if depth > MAX_NESTING_DEPTH:
      errors.append(
          f"{rel}:{line_no}: Rust 函数 '{func_name}' 控制流嵌套深度 {depth} 超过上限 {MAX_NESTING_DEPTH}"
      )
    for body_ln in range(body_start + 2, body_end + 1):
      for comment in comments_by_line.get(body_ln, []):
        if comment.kind in ("line", "block"):
          errors.append(f"{rel}:{body_ln}: Rust 函数 '{func_name}' 内部禁止出现注释")
  return func_ranges


def _check_single_rust_file(path: Path, rel: Path, errors: list[str]) -> None:
  """对单个 Rust 源文件执行全部企业级代码规范检查。"""
  if not SNAKE_CASE_RE.match(path.stem):
    errors.append(f"{rel}: Rust 文件名必须为 snake_case.rs，当前为 '{path.name}'")
  source = path.read_text(encoding="utf-8")
  raw_lines = source.splitlines()
  if len(raw_lines) > MAX_FILE_LINES:
    errors.append(f"{rel}: Rust 文件共 {len(raw_lines)} 行，超过上限 {MAX_FILE_LINES}")
  _check_rust_file_header(rel, raw_lines, errors)
  lexed = lex_c_family(source, "rust")
  comments_by_line: dict[int, list[LineComment]] = {}
  for comment in lexed.comments:
    comments_by_line.setdefault(comment.line_no, []).append(comment)
  for idx, line in enumerate(lexed.code_lines):
    type_match = RUST_TYPE_RE.match(line)
    if type_match:
      type_name = type_match.group(1)
      line_no = idx + 1
      if not UPPER_CAMEL_RE.match(type_name):
        errors.append(f"{rel}:{line_no}: Rust 类型 '{type_name}' 必须使用 UpperCamelCase 命名")
      if not _has_preceding_rust_doc(raw_lines, idx):
        errors.append(f"{rel}:{line_no}: Rust 类型 '{type_name}' 缺少中文功能注释")
  func_ranges = _check_rust_functions(rel, raw_lines, lexed.code_lines, comments_by_line, errors)
  _check_rust_constants(rel, lexed.code_lines, comments_by_line, func_ranges, errors)


def check_rust_files(errors: list[str], path_prefix: str | None = None) -> int:
  """遍历并检查仓库中所有 Rust crate 目录与源文件。"""
  rust_dir = REPO_ROOT / "rust"
  if not rust_dir.exists():
    return 0
  for parent_name in ("crates", "tools"):
    parent = rust_dir / parent_name
    if not parent.exists():
      continue
    for crate_dir in sorted(p for p in parent.iterdir() if p.is_dir()):
      if not KEBAB_CASE_RE.match(crate_dir.name):
        rel_dir = crate_dir.relative_to(REPO_ROOT)
        errors.append(f"{rel_dir}: Rust crate 目录必须为 kebab-case，当前为 '{crate_dir.name}'")
  checked = 0
  for path in sorted(rust_dir.rglob("*.rs")):
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel):
      continue
    if path_prefix and not rel.as_posix().startswith(path_prefix):
      continue
    checked += 1
    _check_single_rust_file(path, rel, errors)
  return checked
