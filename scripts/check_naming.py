#!/usr/bin/env python3
"""Enforces Google open-source file and symbol naming conventions across OhMyMac.

Checks:
  - Swift (Google Swift Style Guide):
      * File names: UpperCamelCase.swift or Type+Category.swift (ASCII only).
      * Types (struct/class/enum/protocol/actor/typealias): UpperCamelCase.
      * Functions (func): lowerCamelCase (excluding operator overloads).
  - Rust (Google / Official Rust Style Guide):
      * File names: snake_case.rs.
      * Crate directories under rust/crates and rust/tools: kebab-case.
      * Functions: snake_case; Types: UpperCamelCase.
  - Shell (Google Shell Style Guide):
      * Script file names: lowercase kebab-case or snake_case .sh.
      * Shebang (`#!/usr/bin/env bash`) and strict mode (`set -euo pipefail`).
      * Function names: snake_case.
  - Python (Google Python Style Guide):
      * Script file names: snake_case.py.
      * Classes: UpperCamelCase; Functions/methods: snake_case.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent

EXCLUDED_DIRS = {
    ".git",
    ".build",
    ".swiftpm",
    "DerivedData",
    "Frameworks",
    "Generated",
    "build",
    "dist",
    "node_modules",
    "target",
}

SWIFT_FILE_RE = re.compile(r"^[A-Z][A-Za-z0-9]*(\+[A-Za-z0-9]+)?\.swift$")
UPPER_CAMEL_RE = re.compile(r"^[A-Z][A-Za-z0-9]*$")
LOWER_CAMEL_RE = re.compile(r"^[a-z][A-Za-z0-9]*$")
SNAKE_CASE_RE = re.compile(r"^[a-z][a-z0-9_]*$")
PYTHON_FUNC_RE = re.compile(r"^(_?[a-z][a-z0-9_]*|__[a-z][a-z0-9_]*__)$")
KEBAB_CASE_RE = re.compile(r"^[a-z][a-z0-9-]*$")
SHELL_FILE_RE = re.compile(r"^[a-z][a-z0-9_-]*\.sh$")

SWIFT_TYPE_DECL_RE = re.compile(
    r"^\s*(?:(?:public|internal|fileprivate|private|open|final|indirect|nonisolated|"
    r"distributed)\s+)*"
    r"(?:struct|class|enum|protocol|actor|typealias)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
SWIFT_FUNC_DECL_RE = re.compile(
    r"^\s*(?:(?:public|internal|fileprivate|private|open|static|class|final|override|"
    r"mutating|nonmutating|nonisolated|consuming|borrowing|distributed)\s+)*"
    r"func\s+(?:`([^`]+)`|([^\s<(]+))"
)
SWIFT_OPERATOR_CHARS = set("=+-*/%!<>^&|~?.:")

RUST_FUNC_DECL_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?"
    r"(?:unsafe\s+)?(?:extern(?:\s+\"[^\"]*\")?\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
RUST_TYPE_DECL_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?"
    r"(?:struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)

SHELL_FUNC_DECL_RE = re.compile(
    r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*\(\)\s*\{"
)


def is_excluded(path: Path) -> bool:
  """Returns True if any path segment is inside an excluded build/generated directory."""
  return any(part in EXCLUDED_DIRS for part in path.parts)


def strip_c_style_comments_and_strings(text: str) -> list[str]:
  """Replaces comments and string literals with spaces while preserving line structure."""
  out: list[str] = []
  i = 0
  n = len(text)
  in_line_comment = False
  block_comment_depth = 0
  in_string = False
  in_multiline_string = False

  while i < n:
    ch = text[i]
    nxt = text[i + 1] if i + 1 < n else ""
    tri = text[i : i + 3]

    if in_line_comment:
      if ch == "\n":
        in_line_comment = False
        out.append("\n")
      else:
        out.append(" ")
      i += 1
      continue

    if block_comment_depth > 0:
      if ch == "/" and nxt == "*":
        block_comment_depth += 1
        out.extend([" ", " "])
        i += 2
      elif ch == "*" and nxt == "/":
        block_comment_depth -= 1
        out.extend([" ", " "])
        i += 2
      else:
        out.append("\n" if ch == "\n" else " ")
        i += 1
      continue

    if in_multiline_string:
      if tri == '"""':
        in_multiline_string = False
        out.extend([" ", " ", " "])
        i += 3
      else:
        out.append("\n" if ch == "\n" else " ")
        i += 1
      continue

    if in_string:
      if ch == "\\" and i + 1 < n:
        out.extend([" ", " "])
        i += 2
      elif ch == '"':
        in_string = False
        out.append(" ")
        i += 1
      else:
        out.append("\n" if ch == "\n" else " ")
        i += 1
      continue

    if ch == "/" and nxt == "/":
      in_line_comment = True
      out.extend([" ", " "])
      i += 2
    elif ch == "/" and nxt == "*":
      block_comment_depth = 1
      out.extend([" ", " "])
      i += 2
    elif tri == '"""':
      in_multiline_string = True
      out.extend([" ", " ", " "])
      i += 3
    elif ch == '"':
      in_string = True
      out.append(" ")
      i += 1
    else:
      out.append(ch)
      i += 1

  return "".join(out).splitlines()


def check_swift(errors: list[str]) -> int:
  """Validates Swift file, type, and function naming against Google Swift Style Guide."""
  apple_dir = REPO_ROOT / "apple"
  if not apple_dir.exists():
    return 0

  checked = 0
  for path in sorted(apple_dir.rglob("*.swift")):
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel):
      continue
    checked += 1

    filename = path.name
    if filename != "Package.swift" and not SWIFT_FILE_RE.match(filename):
      errors.append(
          f"{rel}: Swift file name must be UpperCamelCase ASCII "
          f"(e.g. MyType.swift or MyType+Ext.swift), got '{filename}'"
      )

    if filename == "Package.swift":
      continue

    lines = strip_c_style_comments_and_strings(path.read_text(encoding="utf-8"))
    for line_no, line in enumerate(lines, start=1):
      type_match = SWIFT_TYPE_DECL_RE.match(line)
      if type_match:
        type_name = type_match.group(1)
        if not UPPER_CAMEL_RE.match(type_name):
          errors.append(
              f"{rel}:{line_no}: Swift type '{type_name}' must be UpperCamelCase"
          )

      func_match = SWIFT_FUNC_DECL_RE.match(line)
      if func_match:
        func_name = func_match.group(1) or func_match.group(2)
        if not func_name:
          continue
        if all(ch in SWIFT_OPERATOR_CHARS for ch in func_name):
          continue
        if not LOWER_CAMEL_RE.match(func_name):
          errors.append(
              f"{rel}:{line_no}: Swift function '{func_name}' must be lowerCamelCase"
          )

  return checked


def check_rust(errors: list[str]) -> int:
  """Validates Rust crate directories, file names, types, and functions."""
  rust_dir = REPO_ROOT / "rust"
  if not rust_dir.exists():
    return 0

  for parent_name in ("crates", "tools"):
    parent = rust_dir / parent_name
    if not parent.exists():
      continue
    for crate_dir in sorted(p for p in parent.iterdir() if p.is_dir()):
      if not KEBAB_CASE_RE.match(crate_dir.name):
        rel = crate_dir.relative_to(REPO_ROOT)
        errors.append(
            f"{rel}: Rust crate directory must be kebab-case, got '{crate_dir.name}'"
        )

  checked = 0
  for path in sorted(rust_dir.rglob("*.rs")):
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel):
      continue
    checked += 1

    if not SNAKE_CASE_RE.match(path.stem):
      errors.append(
          f"{rel}: Rust file name must be snake_case.rs, got '{path.name}'"
      )

    lines = strip_c_style_comments_and_strings(path.read_text(encoding="utf-8"))
    for line_no, line in enumerate(lines, start=1):
      type_match = RUST_TYPE_DECL_RE.match(line)
      if type_match:
        type_name = type_match.group(1)
        if not UPPER_CAMEL_RE.match(type_name):
          errors.append(
              f"{rel}:{line_no}: Rust type '{type_name}' must be UpperCamelCase"
          )

      func_match = RUST_FUNC_DECL_RE.match(line)
      if func_match:
        func_name = func_match.group(1)
        if not SNAKE_CASE_RE.match(func_name):
          errors.append(
              f"{rel}:{line_no}: Rust function '{func_name}' must be snake_case"
          )

  return checked


def check_shell(errors: list[str]) -> int:
  """Validates shell scripts under scripts/ against Google Shell Style Guide."""
  scripts_dir = REPO_ROOT / "scripts"
  if not scripts_dir.exists():
    return 0

  checked = 0
  for path in sorted(scripts_dir.rglob("*.sh")):
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel):
      continue
    checked += 1

    if not SHELL_FILE_RE.match(path.name):
      errors.append(
          f"{rel}: Shell script name must be lowercase kebab-case or snake_case .sh, "
          f"got '{path.name}'"
      )

    content = path.read_text(encoding="utf-8")
    lines = content.splitlines()
    if not lines or lines[0].strip() != "#!/usr/bin/env bash":
      errors.append(f"{rel}:1: Shell script must start with '#!/usr/bin/env bash'")
    if "set -euo pipefail" not in content:
      errors.append(f"{rel}: Shell script must enable 'set -euo pipefail'")

    for line_no, line in enumerate(lines, start=1):
      stripped = line.lstrip()
      if stripped.startswith("#"):
        continue
      func_match = SHELL_FUNC_DECL_RE.match(line)
      if func_match:
        func_name = func_match.group(1)
        if not SNAKE_CASE_RE.match(func_name):
          errors.append(
              f"{rel}:{line_no}: Shell function '{func_name}' must be snake_case"
          )

  return checked


def check_python(errors: list[str]) -> int:
  """Validates Python scripts under scripts/ against Google Python Style Guide."""
  scripts_dir = REPO_ROOT / "scripts"
  if not scripts_dir.exists():
    return 0

  checked = 0
  for path in sorted(scripts_dir.rglob("*.py")):
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel):
      continue
    checked += 1

    if not SNAKE_CASE_RE.match(path.stem):
      errors.append(
          f"{rel}: Python file name must be snake_case.py, got '{path.name}'"
      )

    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(rel))
    for node in ast.walk(tree):
      if isinstance(node, ast.ClassDef):
        if not UPPER_CAMEL_RE.match(node.name):
          errors.append(
              f"{rel}:{node.lineno}: Python class '{node.name}' must be UpperCamelCase"
          )
      elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if not PYTHON_FUNC_RE.match(node.name):
          errors.append(
              f"{rel}:{node.lineno}: Python function '{node.name}' must be snake_case"
          )

  return checked


def main() -> int:
  """Runs all naming checks and prints a concise summary."""
  errors: list[str] = []
  swift_count = check_swift(errors)
  rust_count = check_rust(errors)
  shell_count = check_shell(errors)
  python_count = check_python(errors)

  if errors:
    print("Google open-source naming violations found:", file=sys.stderr)
    for err in errors:
      print(f"  - {err}", file=sys.stderr)
    return 1

  print(
      "Naming check passed "
      f"(Swift: {swift_count}, Rust: {rust_count}, "
      f"Shell: {shell_count}, Python: {python_count})."
  )
  return 0


if __name__ == "__main__":
  sys.exit(main())
