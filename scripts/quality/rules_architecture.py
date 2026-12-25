"""架构分层边界、Rust 依赖方向与未使用依赖及国际化键值完整性检查。"""

from __future__ import annotations

from pathlib import Path
import re

from quality.constants import REPO_ROOT, is_excluded

SWIFT_FORBIDDEN_IMPORTS: dict[str, set[str]] = {  # 各 Swift 模块禁止导入的越界依赖
    "OhMyMacUI": {
        "OhMyMacCore",
        "OhMyMacCoreBindings",
        "FeatureSoftware",
        "FeatureCleanup",
        "FeatureClutter",
        "FeatureSmartCare",
        "FeaturePerformance",
        "FeatureProtection",
        "FeatureSpaceLens",
        "FeatureCloudEmail",
        "FeatureMenuBar",
        "OhMyMacShell",
    },
    "FeatureSoftware": {
        "OhMyMacCoreBindings",
        "FeatureCleanup",
        "FeatureClutter",
        "FeatureSmartCare",
        "FeaturePerformance",
        "FeatureProtection",
        "FeatureSpaceLens",
        "FeatureCloudEmail",
        "FeatureMenuBar",
        "OhMyMacShell",
    },
    "FeatureCleanup": {
        "OhMyMacCoreBindings",
        "FeatureSoftware",
        "FeatureClutter",
        "FeatureSmartCare",
        "FeaturePerformance",
        "FeatureProtection",
        "FeatureSpaceLens",
        "FeatureCloudEmail",
        "FeatureMenuBar",
        "OhMyMacShell",
    },
    "FeatureClutter": {
        "OhMyMacCoreBindings",
        "FeatureSoftware",
        "FeatureCleanup",
        "FeatureSmartCare",
        "FeaturePerformance",
        "FeatureProtection",
        "FeatureSpaceLens",
        "FeatureCloudEmail",
        "FeatureMenuBar",
        "OhMyMacShell",
    },
    "FeatureSmartCare": {
        "OhMyMacCoreBindings",
        "FeatureSoftware",
        "FeatureCleanup",
        "FeatureClutter",
        "FeaturePerformance",
        "FeatureProtection",
        "FeatureSpaceLens",
        "FeatureCloudEmail",
        "FeatureMenuBar",
        "OhMyMacShell",
    },
    "FeaturePerformance": {
        "OhMyMacCoreBindings",
        "FeatureSoftware",
        "FeatureCleanup",
        "FeatureClutter",
        "FeatureSmartCare",
        "FeatureProtection",
        "FeatureSpaceLens",
        "FeatureCloudEmail",
        "FeatureMenuBar",
        "OhMyMacShell",
    },
    "FeatureProtection": {
        "OhMyMacCoreBindings",
        "FeatureSoftware",
        "FeatureCleanup",
        "FeatureClutter",
        "FeatureSmartCare",
        "FeaturePerformance",
        "FeatureSpaceLens",
        "FeatureCloudEmail",
        "FeatureMenuBar",
        "OhMyMacShell",
    },
    "FeatureSpaceLens": {
        "OhMyMacCoreBindings",
        "FeatureSoftware",
        "FeatureCleanup",
        "FeatureSmartCare",
        "FeaturePerformance",
        "FeatureProtection",
        "FeatureClutter",
        "FeatureCloudEmail",
        "FeatureMenuBar",
        "OhMyMacShell",
    },
    "FeatureCloudEmail": {
        "OhMyMacCoreBindings",
        "FeatureSoftware",
        "FeatureCleanup",
        "FeatureClutter",
        "FeatureSmartCare",
        "FeaturePerformance",
        "FeatureProtection",
        "FeatureSpaceLens",
        "FeatureMenuBar",
        "OhMyMacShell",
    },
    "FeatureMenuBar": {
        "OhMyMacCoreBindings",
        "FeatureSoftware",
        "FeatureCleanup",
        "FeatureClutter",
        "FeatureSmartCare",
        "FeaturePerformance",
        "FeatureProtection",
        "FeatureSpaceLens",
        "FeatureCloudEmail",
        "OhMyMacShell",
    },
    "OhMyMacShell": {"OhMyMacCoreBindings"},
    "OhMyMacApp": {"OhMyMacCoreBindings"},
    "OhMyMacPrivilegedHelper": {
        "OhMyMacCore",
        "OhMyMacCoreBindings",
        "OhMyMacUI",
        "OhMyMacShell",
        "AppKit",
        "SwiftUI",
        "FeatureSoftware",
        "FeatureCleanup",
        "FeatureClutter",
        "FeatureSmartCare",
        "FeaturePerformance",
        "FeatureProtection",
        "FeatureSpaceLens",
        "FeatureCloudEmail",
        "FeatureMenuBar",
    },
}

RUST_ALLOWED_INTERNAL_DEPS: dict[str, set[str]] = {  # Rust 各 crate 允许的内部单向依赖白名单
    "omm-domain": set(),
    "omm-scanner": {"omm-domain"},
    "omm-storage": {"omm-domain"},
    "omm-providers": {"omm-domain", "omm-scanner"},
    "omm-uninstaller": {"omm-domain", "omm-scanner"},
    "omm-cleanup": {"omm-domain", "omm-scanner"},
    "omm-cloud": {"omm-domain", "omm-scanner"},
    "omm-mail": {"omm-domain", "omm-scanner"},
    "omm-extensions": {"omm-domain", "omm-scanner"},
    "omm-maintenance": {"omm-domain", "omm-scanner"},
    "omm-protection": {"omm-domain", "omm-scanner"},
    "omm-space": {"omm-domain", "omm-scanner"},
    "omm-engine": {
        "omm-domain",
        "omm-scanner",
        "omm-storage",
        "omm-providers",
        "omm-uninstaller",
        "omm-cleanup",
        "omm-cloud",
        "omm-mail",
        "omm-extensions",
        "omm-maintenance",
        "omm-protection",
        "omm-space",
    },
    "omm-ffi": {"omm-domain", "omm-engine"},
    "omm-cli": {"omm-domain", "omm-engine"},
}

SWIFT_IMPORT_RE = re.compile(r"^\s*(?:@testable\s+)?import\s+([A-Za-z_][A-Za-z0-9_]*)\b")  # Swift import 匹配模式
L10N_KEY_RE = re.compile(r'^\s*"([^"]+)"\s*=')  # Localizable.strings 键名匹配模式


def _check_swift_layering(errors: list[str]) -> None:
  """校验 Swift 各模块仅按架构分层方向导入依赖。"""
  pkg_root = REPO_ROOT / "apple/Packages"
  standalone_dirs = {
      "OhMyMacApp": REPO_ROOT / "apple/OhMyMacApp",
      "OhMyMacPrivilegedHelper": REPO_ROOT / "apple/OhMyMacPrivilegedHelper",
  }
  for pkg_name, forbidden in SWIFT_FORBIDDEN_IMPORTS.items():
    src_dir = standalone_dirs.get(pkg_name, pkg_root / pkg_name / "Sources")
    if not src_dir.exists():
      continue
    for path in sorted(src_dir.rglob("*.swift")):
      rel = path.relative_to(REPO_ROOT)
      if is_excluded(rel):
        continue
      for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        match = SWIFT_IMPORT_RE.match(line)
        if match and match.group(1) in forbidden:
          errors.append(f"{rel}:{line_no}: 违反分层边界，{pkg_name} 禁止导入 {match.group(1)}")


def _parse_cargo_deps(cargo_path: Path) -> list[str]:
  """提取 Cargo.toml 中常规依赖段声明的依赖 crate 名称列表。"""
  deps: list[str] = []
  in_deps = False
  for line in cargo_path.read_text(encoding="utf-8").splitlines():
    stripped = line.strip()
    if stripped.startswith("["):
      in_deps = stripped == "[dependencies]"
      continue
    if in_deps and "=" in stripped and not stripped.startswith("#"):
      dep = stripped.split("=", 1)[0].strip().split(".", 1)[0].strip()
      deps.append(dep)
  return deps


def _check_rust_architecture(errors: list[str]) -> None:
  """校验 Rust crate 单向依赖图以及是否存在未使用的 Cargo 依赖。"""
  crates_dir = REPO_ROOT / "rust/crates"
  if not crates_dir.exists():
    return
  for cargo_path in sorted(crates_dir.glob("*/Cargo.toml")):
    crate = cargo_path.parent.name
    deps = _parse_cargo_deps(cargo_path)
    allowed = RUST_ALLOWED_INTERNAL_DEPS.get(crate)
    if allowed is not None:
      for dep in deps:
        if dep.startswith("omm-") and dep not in allowed:
          errors.append(f"rust/crates/{crate}/Cargo.toml: 违反架构依赖方向，禁止依赖 {dep}")
    src_text = "\n".join(
        p.read_text(encoding="utf-8") for p in (cargo_path.parent / "src").rglob("*.rs")
    )
    for dep in deps:
      mod = dep.replace("-", "_")
      if not re.search(rf"\b{re.escape(mod)}\b", src_text):
        errors.append(f"rust/crates/{crate}/Cargo.toml: 检测到未使用的依赖 '{dep}'")


def _parse_strings_keys(path: Path) -> set[str]:
  """解析 macOS Localizable.strings 文件中的全部键名集合。"""
  keys: set[str] = set()
  for line in path.read_text(encoding="utf-8").splitlines():
    match = L10N_KEY_RE.match(line)
    if match:
      keys.add(match.group(1))
  return keys


def _check_localization_integrity(errors: list[str]) -> None:
  """校验中英文本地化资源键集合一致且无废弃未引用键值。"""
  swift_sources = "\n".join(
      p.read_text(encoding="utf-8")
      for p in (REPO_ROOT / "apple").rglob("*.swift")
      if not is_excluded(p.relative_to(REPO_ROOT)) and "Tests" not in str(p)
  )
  bundles = [
      REPO_ROOT / "apple/Packages/OhMyMacCore/Sources/OhMyMacCore/Resources",
      REPO_ROOT / "apple/Packages/OhMyMacUI/Sources/OhMyMacUI/Resources",
  ]
  for res_dir in bundles:
    zh_path = res_dir / "zh-Hans.lproj/Localizable.strings"
    en_path = res_dir / "en.lproj/Localizable.strings"
    if not zh_path.exists() or not en_path.exists():
      errors.append(f"{res_dir.relative_to(REPO_ROOT)}: 缺少 zh-Hans 或 en 本地化资源文件")
      continue
    zh_keys = _parse_strings_keys(zh_path)
    en_keys = _parse_strings_keys(en_path)
    for missing in sorted(zh_keys - en_keys):
      errors.append(f"{en_path.relative_to(REPO_ROOT)}: 缺少英文本地化键 '{missing}'")
    for missing in sorted(en_keys - zh_keys):
      errors.append(f"{zh_path.relative_to(REPO_ROOT)}: 缺少中文本地化键 '{missing}'")
    for key in sorted(zh_keys):
      if f'"{key}"' not in swift_sources:
        errors.append(f"{zh_path.relative_to(REPO_ROOT)}: 检测到未使用的本地化键 '{key}'")


def check_architecture(errors: list[str]) -> None:
  """执行全仓架构边界、依赖图与本地化资源完整性校验。"""
  _check_swift_layering(errors)
  _check_rust_architecture(errors)
  _check_localization_integrity(errors)
