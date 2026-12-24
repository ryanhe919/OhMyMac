"""Swift 源码命名、文件头、类与函数注释、常量行内注释及复杂度检查。"""

from __future__ import annotations

from pathlib import Path
import re

from quality.constants import (
    LOWER_CAMEL_RE,
    MAX_FILE_LINES,
    MAX_FUNC_LINES,
    MAX_FUNC_PARAMS,
    MAX_NESTING_DEPTH,
    REPO_ROOT,
    SWIFT_FILE_RE,
    SWIFT_OPERATOR_CHARS,
    UPPER_CAMEL_RE,
    has_chinese,
    is_excluded,
)
from quality.lexer import (
    LineComment,
    compute_nesting_depth,
    count_signature_params,
    lex_c_family,
)

SWIFT_TYPE_RE = re.compile(  # Swift 类型声明匹配模式
    r"^\s*(?:(?:public|internal|fileprivate|private|open|final|indirect|nonisolated|"
    r"distributed)\s+)*"
    r"(?:struct|class|enum|protocol|actor)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
SWIFT_FUNC_RE = re.compile(  # Swift 函数声明匹配模式
    r"^\s*(?:(?:public|internal|fileprivate|private|open|static|class|final|override|"
    r"mutating|nonmutating|nonisolated|consuming|borrowing|distributed|convenience|"
    r"required)\s+)*"
    r"(?:func\s+(?:`([^`]+)`|([^\s<(]+))|\b(init)\s*[?!]?\s*(?:<[^>]+>)?\s*\()"
)
SWIFT_STATIC_CONST_RE = re.compile(  # Swift 类型静态常量声明匹配模式
    r"^\s*(?:(?:public|internal|fileprivate|private|open|nonisolated)\s+)*"
    r"static\s+let\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
SWIFT_TOP_CONST_RE = re.compile(  # Swift 顶层常量声明匹配模式
    r"^(?:(?:public|internal|fileprivate|private)\s+)*let\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
SWIFT_DECL_BOUNDARY_RE = re.compile(  # Swift 协议或类型成员新声明边界模式
    r"^\s*(?:@|public\b|internal\b|fileprivate\b|private\b|open\b|static\b|class\b|"
    r"func\b|init\b|var\b|let\b|struct\b|enum\b|protocol\b|actor\b|typealias\b|"
    r"associatedtype\b|extension\b|\})"
)


def _has_preceding_doc_comment(raw_lines: list[str], decl_idx: int) -> bool:
  """检查 Swift 声明前是否紧邻包含中文的三斜杠文档注释。"""
  idx = decl_idx - 1
  paren_balance = 0
  while idx >= 0:
    stripped = raw_lines[idx].strip()
    if stripped == "" or stripped.startswith("#if") or stripped.startswith("#endif"):
      if paren_balance > 0:
        idx -= 1
        continue
      return False
    if paren_balance > 0:
      paren_balance += stripped.count(")") - stripped.count("(")
      idx -= 1
      continue
    if stripped.startswith("@"):
      idx -= 1
      continue
    if stripped.endswith(")") and not stripped.startswith("///") and not stripped.startswith("//"):
      open_diff = stripped.count(")") - stripped.count("(")
      if open_diff >= 0:
        paren_balance += open_diff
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


def _find_swift_func_span(code_lines: list[str], start_idx: int) -> tuple[int, int] | None:
  """定位 Swift 函数或构造器的花括号代码块范围并跳过无实现体的协议声明。"""
  paren = 0
  seen_open_paren = False
  body_start = -1
  depth = 0
  for idx in range(start_idx, len(code_lines)):
    line = code_lines[idx]
    if body_start == -1 and idx > start_idx and seen_open_paren and paren == 0:
      if SWIFT_DECL_BOUNDARY_RE.match(line):
        return None
    for ch in line:
      if body_start == -1:
        if ch == "(":
          seen_open_paren = True
          paren += 1
        elif ch == ")" and paren > 0:
          paren -= 1
        elif ch == "}" and paren == 0:
          return None
      if ch == "{":
        if body_start == -1:
          body_start = idx
        depth += 1
      elif ch == "}":
        depth -= 1
        if body_start != -1 and depth == 0:
          return body_start, idx
  return None


def _check_swift_file_header(rel: Path, raw_lines: list[str], errors: list[str]) -> None:
  """校验 Swift 文件首部是否存在中文功能概述注释。"""
  header_lines: list[str] = []
  for line in raw_lines:
    stripped = line.strip()
    if stripped == "":
      if header_lines:
        break
      continue
    if stripped.startswith("//"):
      header_lines.append(stripped)
    else:
      break
  if not header_lines or not has_chinese(" ".join(header_lines)):
    errors.append(f"{rel}:1: Swift 文件顶部缺少中文功能概述注释")


def _check_swift_constants(
    rel: Path,
    code_lines: list[str],
    comments_by_line: dict[int, list[LineComment]],
    func_ranges: list[tuple[int, int]],
    errors: list[str],
) -> None:
  """校验 Swift 文件级与类型级常量是否具备中文行内说明注释。"""
  for idx, line in enumerate(code_lines):
    line_no = idx + 1
    if any(start < line_no < end for start, end in func_ranges):
      continue
    match = SWIFT_STATIC_CONST_RE.match(line) or SWIFT_TOP_CONST_RE.match(line)
    if not match or "=" not in line:
      continue
    const_name = match.group(1)
    candidate_lines = [line_no, line_no + 1]
    found = any(
        has_chinese(c.text)
        for ln in candidate_lines
        for c in comments_by_line.get(ln, [])
        if c.kind == "line"
    )
    if not found:
      errors.append(f"{rel}:{line_no}: Swift 常量 '{const_name}' 缺少中文行内说明注释")


def _check_swift_functions(
    rel: Path,
    raw_lines: list[str],
    code_lines: list[str],
    comments_by_line: dict[int, list[LineComment]],
    errors: list[str],
) -> list[tuple[int, int]]:
  """校验 Swift 函数命名、注释、行数、嵌套深度、参数量与函数体无注释约束。"""
  func_ranges: list[tuple[int, int]] = []
  for idx, line in enumerate(code_lines):
    match = SWIFT_FUNC_RE.match(line)
    if not match:
      continue
    line_no = idx + 1
    is_init = match.group(3) == "init"
    func_name = "init" if is_init else (match.group(1) or match.group(2) or "")
    if not is_init and func_name and not all(ch in SWIFT_OPERATOR_CHARS for ch in func_name):
      if not LOWER_CAMEL_RE.match(func_name):
        errors.append(f"{rel}:{line_no}: Swift 函数 '{func_name}' 必须使用 lowerCamelCase 命名")
    if not _has_preceding_doc_comment(raw_lines, idx):
      errors.append(f"{rel}:{line_no}: Swift 函数 '{func_name}' 缺少中文功能注释")
    if not is_init:
      param_count = count_signature_params(code_lines, idx, "swift")
      if param_count > MAX_FUNC_PARAMS:
        errors.append(
            f"{rel}:{line_no}: Swift 函数 '{func_name}' 参数数量 {param_count} 超过上限 {MAX_FUNC_PARAMS}"
        )
    span = _find_swift_func_span(code_lines, idx)
    if span is None:
      continue
    body_start, body_end = span
    func_ranges.append((body_start + 1, body_end + 1))
    length = body_end - idx + 1
    if length > MAX_FUNC_LINES:
      errors.append(
          f"{rel}:{line_no}: Swift 函数 '{func_name}' 共 {length} 行，超过上限 {MAX_FUNC_LINES}"
      )
    depth = compute_nesting_depth(code_lines, body_start, body_end, "swift")
    if depth > MAX_NESTING_DEPTH:
      errors.append(
          f"{rel}:{line_no}: Swift 函数 '{func_name}' 控制流嵌套深度 {depth} 超过上限 {MAX_NESTING_DEPTH}"
      )
    for body_ln in range(body_start + 2, body_end + 1):
      for comment in comments_by_line.get(body_ln, []):
        if comment.kind in ("line", "block"):
          errors.append(f"{rel}:{body_ln}: Swift 函数 '{func_name}' 内部禁止出现注释")
  return func_ranges


def _check_single_swift_file(path: Path, rel: Path, errors: list[str]) -> None:
  """对单个 Swift 源文件执行全部企业级代码规范检查。"""
  filename = path.name
  if filename != "Package.swift" and not SWIFT_FILE_RE.match(filename):
    errors.append(f"{rel}: Swift 文件名必须为 UpperCamelCase ASCII，当前为 '{filename}'")
  if filename == "Package.swift":
    return
  source = path.read_text(encoding="utf-8")
  raw_lines = source.splitlines()
  if len(raw_lines) > MAX_FILE_LINES:
    errors.append(f"{rel}: Swift 文件共 {len(raw_lines)} 行，超过上限 {MAX_FILE_LINES}")
  _check_swift_file_header(rel, raw_lines, errors)
  lexed = lex_c_family(source, "swift")
  comments_by_line: dict[int, list[LineComment]] = {}
  for comment in lexed.comments:
    comments_by_line.setdefault(comment.line_no, []).append(comment)
  for idx, line in enumerate(lexed.code_lines):
    type_match = SWIFT_TYPE_RE.match(line)
    if type_match:
      type_name = type_match.group(1)
      line_no = idx + 1
      if not UPPER_CAMEL_RE.match(type_name):
        errors.append(f"{rel}:{line_no}: Swift 类型 '{type_name}' 必须使用 UpperCamelCase 命名")
      if not _has_preceding_doc_comment(raw_lines, idx):
        errors.append(f"{rel}:{line_no}: Swift 类型 '{type_name}' 缺少中文功能注释")
  func_ranges = _check_swift_functions(rel, raw_lines, lexed.code_lines, comments_by_line, errors)
  _check_swift_constants(rel, lexed.code_lines, comments_by_line, func_ranges, errors)


def check_swift_files(errors: list[str], path_prefix: str | None = None) -> int:
  """遍历并检查仓库中所有 Swift 源文件并返回检查总数。"""
  apple_dir = REPO_ROOT / "apple"
  if not apple_dir.exists():
    return 0
  checked = 0
  for path in sorted(apple_dir.rglob("*.swift")):
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel):
      continue
    if path_prefix and not rel.as_posix().startswith(path_prefix):
      continue
    checked += 1
    _check_single_swift_file(path, rel, errors)
  return checked
