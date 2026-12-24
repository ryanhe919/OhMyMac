"""面向 Swift 与 Rust 的词法剥离、注释提取及代码块定位工具。"""

from __future__ import annotations

from dataclasses import dataclass
import re

SWIFT_CONTROL_RE = re.compile(r"\b(if|guard|for|while|switch|repeat|do|catch)\b")  # Swift 控制流关键字模式
RUST_CONTROL_RE = re.compile(r"\b(if|for|while|loop|match)\b")  # Rust 控制流关键字模式
ELSE_IF_RE = re.compile(r"^\s*\}\s*else\s+if\b|^\s*else\s+if\b")  # 链式条件分支模式


@dataclass(frozen=True)
class LineComment:
  """记录单行中的注释类型与文本内容。"""

  line_no: int
  kind: str
  text: str


@dataclass(frozen=True)
class LexedSource:
  """保存剥离注释与字符串后的代码行及提取出的注释列表。"""

  code_lines: list[str]
  comments: list[LineComment]


def _scan_rust_raw_string(text: str, pos: int) -> tuple[int, str] | None:
  """识别 Rust 原始字符串字面量并返回结束位置与占位文本。"""
  n = len(text)
  prefix = 0
  if text[pos] == "b" and pos + 1 < n and text[pos + 1] == "r":
    prefix = 2
  elif text[pos] == "r":
    prefix = 1
  else:
    return None
  hashes = 0
  idx = pos + prefix
  while idx < n and text[idx] == "#":
    hashes += 1
    idx += 1
  if idx >= n or text[idx] != '"':
    return None
  closing = '"' + "#" * hashes
  end = text.find(closing, idx + 1)
  if end == -1:
    return None
  stop = end + len(closing)
  masked = "".join("\n" if ch == "\n" else " " for ch in text[pos:stop])
  return stop, masked


def _scan_line_comment(text: str, pos: int, line_no: int) -> tuple[int, str, LineComment]:
  """扫描单行注释并返回结束偏移、空白占位及注释对象。"""
  end = text.find("\n", pos)
  if end == -1:
    end = len(text)
  raw = text[pos:end]
  if raw.startswith("//!"):
    kind = "file_doc"
  elif raw.startswith("///"):
    kind = "doc"
  else:
    kind = "line"
  return end, " " * len(raw), LineComment(line_no=line_no, kind=kind, text=raw)


def _scan_block_comment(text: str, pos: int, line_no: int) -> tuple[int, int, str, LineComment]:
  """扫描嵌套块注释并返回结束位置、新行号、占位文本与注释对象。"""
  n = len(text)
  idx = pos + 2
  depth = 1
  cur_line = line_no
  out = [" ", " "]
  while idx < n and depth > 0:
    ch = text[idx]
    nxt = text[idx + 1] if idx + 1 < n else ""
    if ch == "/" and nxt == "*":
      depth += 1
      out.extend([" ", " "])
      idx += 2
    elif ch == "*" and nxt == "/":
      depth -= 1
      out.extend([" ", " "])
      idx += 2
    else:
      if ch == "\n":
        cur_line += 1
        out.append("\n")
      else:
        out.append(" ")
      idx += 1
  comment = LineComment(line_no=line_no, kind="block", text=text[pos:idx])
  return idx, cur_line, "".join(out), comment


def _scan_quoted(text: str, pos: int, quote: str, multiline: bool) -> tuple[int, int, str]:
  """扫描单行或多行字符串字面量并返回结束偏移、换行增量及空白占位。"""
  n = len(text)
  step = 3 if multiline else 1
  delim = quote * step
  idx = pos + step
  newlines = 0
  out = [" "] * step
  while idx < n:
    if multiline and text[idx : idx + 3] == delim:
      out.extend([" "] * 3)
      return idx + 3, newlines, "".join(out)
    ch = text[idx]
    if not multiline and ch == quote:
      out.append(" ")
      return idx + 1, newlines, "".join(out)
    if ch == "\\" and idx + 1 < n:
      nxt = text[idx + 1]
      out.append(" ")
      out.append("\n" if nxt == "\n" else " ")
      newlines += 1 if nxt == "\n" else 0
      idx += 2
      continue
    if ch == "\n":
      newlines += 1
      out.append("\n")
    else:
      out.append(" ")
    idx += 1
  return n, newlines, "".join(out)


def _is_rust_char_literal(text: str, pos: int) -> int | None:
  """判断 Rust 字符字面量并返回结束位置以区分生命周期符号。"""
  n = len(text)
  if pos + 2 >= n or text[pos] != "'":
    return None
  if text[pos + 1] == "\\" and pos + 3 < n:
    end = text.find("'", pos + 3)
    if end != -1 and end - pos <= 10 and "\n" not in text[pos:end]:
      return end + 1
    return None
  if text[pos + 2] == "'" and text[pos + 1] != "\n":
    return pos + 3
  return None


def lex_c_family(text: str, language: str) -> LexedSource:
  """对 Swift 或 Rust 源码执行词法剥离并收集全部注释。"""
  out: list[str] = []
  comments: list[LineComment] = []
  idx = 0
  n = len(text)
  line_no = 1
  while idx < n:
    ch = text[idx]
    nxt = text[idx + 1] if idx + 1 < n else ""
    if ch == "/" and nxt == "/":
      idx, masked, comment = _scan_line_comment(text, idx, line_no)
      out.append(masked)
      comments.append(comment)
      continue
    if ch == "/" and nxt == "*":
      idx, line_no, masked, comment = _scan_block_comment(text, idx, line_no)
      out.append(masked)
      comments.append(comment)
      continue
    if language == "rust" and ch in ("r", "b"):
      raw = _scan_rust_raw_string(text, idx)
      if raw is not None:
        idx, masked = raw
        line_no += masked.count("\n")
        out.append(masked)
        continue
    if language == "rust" and ch == "'":
      char_end = _is_rust_char_literal(text, idx)
      if char_end is not None:
        out.append(" " * (char_end - idx))
        idx = char_end
        continue
    if language == "swift" and text[idx : idx + 3] == '"""':
      idx, added, masked = _scan_quoted(text, idx, '"', True)
      line_no += added
      out.append(masked)
      continue
    if ch == '"':
      idx, added, masked = _scan_quoted(text, idx, '"', False)
      line_no += added
      out.append(masked)
      continue
    if ch == "\n":
      line_no += 1
    out.append(ch)
    idx += 1
  return LexedSource(code_lines="".join(out).splitlines(), comments=comments)


def find_block_span(code_lines: list[str], start_idx: int) -> tuple[int, int] | None:
  """从声明起始行定位其完整花括号代码块的起止行索引。"""
  depth = 0
  paren = 0
  bracket = 0
  body_start = -1
  for idx in range(start_idx, len(code_lines)):
    for ch in code_lines[idx]:
      if body_start == -1:
        if ch == "(":
          paren += 1
        elif ch == ")" and paren > 0:
          paren -= 1
        elif ch == "[":
          bracket += 1
        elif ch == "]" and bracket > 0:
          bracket -= 1
        elif ch == ";" and paren == 0 and bracket == 0:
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


def compute_nesting_depth(code_lines: list[str], body_start: int, body_end: int, language: str) -> int:
  """计算函数体内的最大控制流嵌套深度。"""
  pattern = SWIFT_CONTROL_RE if language == "swift" else RUST_CONTROL_RE
  stack: list[int] = []
  max_depth = 0
  current_control = 0
  for idx in range(body_start + 1, body_end):
    line = code_lines[idx]
    is_else_if = bool(ELSE_IF_RE.match(line))
    is_control = bool(pattern.search(line)) and not is_else_if
    opened_control = False
    for ch in line:
      if ch == "{":
        inc = 1 if (is_control and not opened_control) else 0
        opened_control = opened_control or (inc == 1)
        stack.append(inc)
        current_control += inc
        if current_control > max_depth:
          max_depth = current_control
      elif ch == "}" and stack:
        current_control -= stack.pop()
  return max_depth


def count_signature_params(code_lines: list[str], start_idx: int, language: str) -> int:
  """统计函数签名参数列表中的顶层参数个数。"""
  joined = "\n".join(code_lines[start_idx : min(len(code_lines), start_idx + 12)])
  open_idx = joined.find("(")
  if open_idx == -1:
    return 0
  depth = 0
  angle_depth = 0
  bracket_depth = 0
  buf: list[str] = []
  for ch in joined[open_idx + 1 :]:
    if ch == "(" and angle_depth == 0:
      depth += 1
    elif ch == ")" and angle_depth == 0:
      if depth == 0:
        break
      depth -= 1
    elif ch == "<":
      angle_depth += 1
    elif ch == ">" and angle_depth > 0:
      angle_depth -= 1
    elif ch == "[":
      bracket_depth += 1
    elif ch == "]" and bracket_depth > 0:
      bracket_depth -= 1
    elif ch == "," and depth == 0 and angle_depth == 0 and bracket_depth == 0:
      buf.append("\x00")
      continue
    buf.append(ch)
  raw_params = [p.strip() for p in "".join(buf).split("\x00") if p.strip()]
  if language == "rust":
    raw_params = [p for p in raw_params if not re.match(r"^(&\s*(mut\s+)?)?(mut\s+)?self\b", p)]
  return len(raw_params)
