"""静态代码质量门禁的全局阈值、路径与正则常量定义。"""

from __future__ import annotations

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parent.parent.parent  # 仓库根目录路径

MAX_FILE_LINES = 600  # 单文件允许的最大行数
MAX_FUNC_LINES = 100  # 单函数允许的最大行数
MAX_NESTING_DEPTH = 4  # 单函数允许的最大控制流嵌套深度
MAX_FUNC_PARAMS = 6  # 单函数允许的最大参数数量

EXCLUDED_DIRS = {  # 静态扫描排除的构建与生成目录
    ".git",
    ".build",
    ".swiftpm",
    "DerivedData",
    "Frameworks",
    "Generated",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "target",
}

CHINESE_RE = re.compile(r"[\u4e00-\u9fff]")  # 中文字符匹配模式
SWIFT_FILE_RE = re.compile(r"^[A-Z][A-Za-z0-9]*(\+[A-Za-z0-9]+)?\.swift$")  # Swift 文件名模式
UPPER_CAMEL_RE = re.compile(r"^[A-Z][A-Za-z0-9]*$")  # 大驼峰标识符模式
LOWER_CAMEL_RE = re.compile(r"^[a-z][A-Za-z0-9]*$")  # 小驼峰标识符模式
SNAKE_CASE_RE = re.compile(r"^[a-z][a-z0-9_]*$")  # 蛇形标识符模式
PYTHON_FUNC_RE = re.compile(r"^(_?[a-z][a-z0-9_]*|__[a-z][a-z0-9_]*__)$")  # Python 函数名模式
KEBAB_CASE_RE = re.compile(r"^[a-z][a-z0-9-]*$")  # 短横线目录名模式
SHELL_FILE_RE = re.compile(r"^[a-z][a-z0-9_-]*\.sh$")  # Shell 脚本名模式
UPPER_CONST_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")  # 大写常量名模式

SWIFT_OPERATOR_CHARS = set("=+-*/%!<>^&|~?.:")  # Swift 运算符字符集合


def is_excluded(path: Path) -> bool:
  """判断相对路径是否位于构建或生成排除目录中。"""
  return any(part in EXCLUDED_DIRS for part in path.parts)


def has_chinese(text: str) -> bool:
  """判断文本中是否包含中文字符。"""
  return bool(CHINESE_RE.search(text))
