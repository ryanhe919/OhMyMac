"""静态安全扫描、密钥防泄露、权限配置不变量与工作流最小权限校验。"""

from __future__ import annotations

from pathlib import Path
import re

from quality.constants import REPO_ROOT, is_excluded
from quality.lexer import lex_c_family

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (  # 硬编码密钥与凭证正则列表
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

FORBIDDEN_ENTITLEMENTS: tuple[str, ...] = (  # 禁止出现在应用权限文件中的高危项
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-executable-page-protection",
)

SCAN_EXTENSIONS = {".swift", ".rs", ".py", ".sh", ".yml", ".yaml", ".toml", ".plist"}  # 密钥扫描覆盖的文件后缀


def _check_secrets(errors: list[str]) -> None:
  """扫描仓库源码与配置文件以防止硬编码密钥或私钥泄露。"""
  for path in sorted(REPO_ROOT.rglob("*")):
    if not path.is_file() or path.suffix not in SCAN_EXTENSIONS:
      continue
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel) or rel.as_posix() == "scripts/quality/rules_security.py":
      continue
    text = path.read_text(encoding="utf-8", errors="ignore")
    for label, pattern in SECRET_PATTERNS:
      for match in pattern.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        errors.append(f"{rel}:{line_no}: 检测到疑似硬编码敏感凭证 ({label})")


def _check_swift_unsafe_ops(errors: list[str]) -> None:
  """校验非测试 Swift 源码中禁止出现强制尝试或强制类型转换。"""
  apple_dir = REPO_ROOT / "apple"
  if not apple_dir.exists():
    return
  for path in sorted(apple_dir.rglob("*.swift")):
    rel = path.relative_to(REPO_ROOT)
    if is_excluded(rel) or "Tests" in rel.parts or path.name == "Package.swift":
      continue
    lexed = lex_c_family(path.read_text(encoding="utf-8"), "swift")
    for idx, line in enumerate(lexed.code_lines, start=1):
      if re.search(r"\b(?:try|as)!", line):
        errors.append(f"{rel}:{idx}: 非测试 Swift 代码禁止使用 try! 或 as!")


def _check_apple_security_manifests(errors: list[str]) -> None:
  """校验主应用与特权助手的 Entitlements 与 Info.plist 满足最小权限及传输安全基线。"""
  entitlement_paths = (
      REPO_ROOT / "apple/OhMyMacApp/Resources/OhMyMac.entitlements",
      REPO_ROOT / "apple/OhMyMacPrivilegedHelper/Resources/OhMyMacPrivilegedHelper.entitlements",
  )
  for ent_path in entitlement_paths:
    if not ent_path.exists():
      continue
    rel = ent_path.relative_to(REPO_ROOT)
    content = ent_path.read_text(encoding="utf-8")
    for key in FORBIDDEN_ENTITLEMENTS:
      if key in content:
        errors.append(f"{rel}: 禁止启用高危权限 '{key}'")
    if ent_path.name == "OhMyMacPrivilegedHelper.entitlements":
      if "com.apple.security.get-task-allow" in content:
        errors.append(f"{rel}: 特权 XPC 助手禁止启用调试权限 'com.apple.security.get-task-allow'")
  info_plist_paths = (
      REPO_ROOT / "apple/OhMyMacApp/Resources/Info.plist",
      REPO_ROOT / "apple/OhMyMacPrivilegedHelper/Resources/Info.plist",
  )
  for plist_path in info_plist_paths:
    if not plist_path.exists():
      continue
    rel = plist_path.relative_to(REPO_ROOT)
    if "NSAllowsArbitraryLoads" in plist_path.read_text(encoding="utf-8"):
      errors.append(f"{rel}: 禁止全局禁用 ATS (NSAllowsArbitraryLoads)")


def _check_workflow_permissions(errors: list[str]) -> None:
  """校验所有 GitHub Actions 工作流均显式声明最小权限配置。"""
  wf_dir = REPO_ROOT / ".github/workflows"
  if not wf_dir.exists():
    return
  for wf in sorted(wf_dir.glob("*.yml")):
    rel = wf.relative_to(REPO_ROOT)
    content = wf.read_text(encoding="utf-8")
    if not re.search(r"^permissions:\s*$", content, re.MULTILINE):
      errors.append(f"{rel}: GitHub Workflow 必须显式声明顶层 permissions 最小权限块")


def check_security(errors: list[str]) -> None:
  """执行全仓静态安全扫描、权限配置核查与工作流安全校验。"""
  _check_secrets(errors)
  _check_swift_unsafe_ops(errors)
  _check_apple_security_manifests(errors)
  _check_workflow_permissions(errors)
