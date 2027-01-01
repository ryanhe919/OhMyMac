#!/usr/bin/env python3
"""运行全量企业级门禁与五大类测试并输出分类耗时报告。"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
import time

REPO_ROOT = Path(__file__).resolve().parent.parent  # 仓库根目录路径
REPORT_DIR = REPO_ROOT / "build"  # 测试报告输出目录
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")  # 终端 ANSI 颜色与控制转义序列正则


@dataclass(frozen=True)
class SuiteSpec:
  """描述单个可独立计时的验证或测试套件定义。"""

  category: str
  name: str
  cmd: list[str]
  cwd: str


@dataclass(frozen=True)
class SuiteResult:
  """保存单个测试套件的执行状态、耗时与用例计数。"""

  category: str
  name: str
  status: str
  duration_sec: float
  passed_count: int
  failed_count: int


def build_suite_matrix(include_app_build: bool) -> list[SuiteSpec]:
  """构造按质量维度分类的完整企业级测试与构建矩阵。"""
  suites = [
      SuiteSpec("Static Gate", "企业级质量/注释/架构/安全门禁", ["python3", "scripts/check_code_quality.py"], "."),
      SuiteSpec("Static Gate", "完整风格与 Clippy/ShellCheck 门禁", ["./scripts/check-style.sh"], "."),
      SuiteSpec("Unit (Extension)", "Chromium Browser Care MV3 扩展单元测试", ["node", "--test", "extensions/browser-care/tests/browser_care.test.mjs"], "."),
      SuiteSpec("Unit (Rust)", "Rust 全工作区 lib 单元测试", ["cargo", "test", "--workspace", "--lib"], "rust"),
      SuiteSpec("Unit (Rust)", "Rust 集成单元测试 (unit_*)", ["cargo", "test", "--workspace", "--test", "unit_*"], "rust"),
      SuiteSpec("Security (Rust)", "Rust 安全对抗测试 (security_*)", ["cargo", "test", "--workspace", "--test", "security_*"], "rust"),
      SuiteSpec("Stress (Rust)", "Rust 压力与性能测试 (stress_*)", ["cargo", "test", "--workspace", "--test", "stress_*"], "rust"),
      SuiteSpec("E2E (Rust)", "Rust omm CLI 黑盒 E2E (e2e_*)", ["cargo", "test", "--workspace", "--test", "e2e_*"], "rust"),
      SuiteSpec("FFI Build", "Rust UniFFI XCFramework 构建", ["./scripts/build-rust-core.sh"], "."),
      SuiteSpec("Unit (Swift)", "OhMyMacUI 单元测试", ["swift", "test"], "apple/Packages/OhMyMacUI"),
      SuiteSpec(
          "Unit (Swift)",
          "OhMyMacCore 单元测试",
          [
              "swift",
              "test",
              "--filter",
              "AppUpdateTests|IndependentUpdaterTests|SparkleUpdaterTests|CoreServicesTests|IndexedApplicationTests|LocalizationTests|CoreMetricsUnitTests|ScreenCleaningUnitTests|MenuBarServicesUnitTests|RealtimeProtectionUnitTests|BackgroundDaemonUnitTests|RemoteCloudAPIClientTests|MailCleanupUnitTests|AIReviewCoreTests|WorkspaceMutationSyncTests|OhMyMacCoreTests\\.OhMyMacCoreTests",
          ],
          "apple/Packages/OhMyMacCore",
      ),
      SuiteSpec(
          "Security (Swift)",
          "OhMyMacCore 安全对抗测试",
          [
              "swift",
              "test",
              "--filter",
              "CoreSecurityTests|ICloudEvictionSecurityTests|PrivilegedHelperSecurityTests|RealtimeProtectionSecurityTests|BackgroundDaemonSecurityTests|RemoteCloudOAuthSecurityTests|RemoteCloudHardeningSecurityTests|MailCleanupSecurityTests|MailCleanupProtocolAndOAuthTests|AIReviewSecurityTests",
          ],
          "apple/Packages/OhMyMacCore",
      ),
      SuiteSpec("E2E (Swift)", "OhMyMacCore UniFFI E2E 测试", ["swift", "test", "--filter", "CoreE2ETests"], "apple/Packages/OhMyMacCore"),
      SuiteSpec("Stress (Swift)", "OhMyMacCore 压力与并发测试", ["swift", "test", "--filter", "CoreStressTests"], "apple/Packages/OhMyMacCore"),
      SuiteSpec("Unit (Swift)", "FeatureSoftware 单元测试", ["swift", "test", "--filter", "SoftwareStoreUnitTests|SoftwareAIReviewUnitTests|SoftwareStoreUpdateSyncTests"], "apple/Packages/FeatureSoftware"),
      SuiteSpec("Stress (Swift)", "FeatureSoftware 高容量压测", ["swift", "test", "--filter", "SoftwareStoreStressTests"], "apple/Packages/FeatureSoftware"),
      SuiteSpec("Unit (Swift)", "FeatureCleanup 单元测试", ["swift", "test", "--filter", "CleanupStoreUnitTests|CleanupAIReviewUnitTests"], "apple/Packages/FeatureCleanup"),
      SuiteSpec("Stress (Swift)", "FeatureCleanup 高容量压测", ["swift", "test", "--filter", "CleanupStoreStressTests"], "apple/Packages/FeatureCleanup"),
      SuiteSpec("Unit (Swift)", "FeatureClutter 单元测试", ["swift", "test", "--filter", "ClutterStoreUnitTests|SimilarImagesUnitTests|ClutterAIReviewUnitTests"], "apple/Packages/FeatureClutter"),
      SuiteSpec("Stress (Swift)", "FeatureClutter 高容量压测", ["swift", "test", "--filter", "ClutterStoreStressTests|SimilarImagesStressTests"], "apple/Packages/FeatureClutter"),
      SuiteSpec("Unit (Swift)", "FeatureSmartCare 单元测试", ["swift", "test", "--filter", "SmartCareStoreUnitTests|SmartCareAIReviewUnitTests|SmartCareUpdateSyncTests"], "apple/Packages/FeatureSmartCare"),
      SuiteSpec("Stress (Swift)", "FeatureSmartCare 高容量压测", ["swift", "test", "--filter", "SmartCareStoreStressTests"], "apple/Packages/FeatureSmartCare"),
      SuiteSpec("E2E (Swift)", "FeatureSmartCare 闭环端到端测试", ["swift", "test", "--filter", "SmartCareE2ETests"], "apple/Packages/FeatureSmartCare"),
      SuiteSpec("Unit (Swift)", "FeaturePerformance 单元测试", ["swift", "test", "--filter", "PerformanceStoreUnitTests|PerformanceAIReviewUnitTests"], "apple/Packages/FeaturePerformance"),
      SuiteSpec("Stress (Swift)", "FeaturePerformance 高容量压测", ["swift", "test", "--filter", "PerformanceStoreStressTests"], "apple/Packages/FeaturePerformance"),
      SuiteSpec("Unit (Swift)", "FeatureProtection 单元测试", ["swift", "test", "--filter", "PermissionsAuditUnitTests|PrivacyTracesUnitTests|MalwareUnitTests|RealtimeProtectionStoreTests|ProtectionAIReviewUnitTests"], "apple/Packages/FeatureProtection"),
      SuiteSpec("Security (Swift)", "FeatureProtection 安全对抗测试", ["swift", "test", "--filter", "PermissionsAuditSecurityTests|MalwareSecurityTests"], "apple/Packages/FeatureProtection"),
      SuiteSpec("Unit (Swift)", "FeatureSpaceLens 单元测试", ["swift", "test", "--filter", "SpaceLensUnitTests|ShredderUnitTests|SpaceLensAIReviewUnitTests"], "apple/Packages/FeatureSpaceLens"),
      SuiteSpec("Stress (Swift)", "FeatureSpaceLens 高容量压测", ["swift", "test", "--filter", "SpaceLensStressTests"], "apple/Packages/FeatureSpaceLens"),
      SuiteSpec("Unit (Swift)", "FeatureCloudEmail 单元测试", ["swift", "test", "--filter", "CloudCleanupStoreUnitTests|RemoteCloudStoreUnitTests|MailCleanupStoreUnitTests|CloudEmailAIReviewUnitTests"], "apple/Packages/FeatureCloudEmail"),
      SuiteSpec("Security (Swift)", "FeatureCloudEmail 安全对抗测试", ["swift", "test", "--filter", "RemoteCloudStoreSecurityTests|MailCleanupStoreSecurityTests"], "apple/Packages/FeatureCloudEmail"),
      SuiteSpec("Stress (Swift)", "FeatureCloudEmail 高容量压测", ["swift", "test", "--filter", "CloudCleanupStoreStressTests|RemoteCloudStoreStressTests|MailCleanupStoreStressTests"], "apple/Packages/FeatureCloudEmail"),
      SuiteSpec("Unit (Swift)", "FeatureMenuBar 单元测试", ["swift", "test", "--filter", "MenuBarStoreUnitTests|MenuBarDaemonAlertsTests|MenuBarAIReviewUnitTests"], "apple/Packages/FeatureMenuBar"),
      SuiteSpec("Stress (Swift)", "FeatureMenuBar 并发压测", ["swift", "test", "--filter", "MenuBarStoreStressTests"], "apple/Packages/FeatureMenuBar"),
      SuiteSpec("Visual (Swift)", "OhMyMacShell 视觉场景与稳定性测试", ["swift", "test", "--filter", "OhMyMacVisualTests\\.OhMyMacVisualTests"], "apple/Packages/OhMyMacShell"),
      SuiteSpec("Visual (Swift)", "OhMyMacShell 严格像素与指纹回归测试", ["swift", "test", "--filter", "VisualRegressionTests"], "apple/Packages/OhMyMacShell"),
  ]
  if include_app_build:
    suites.append(
        SuiteSpec(
            "E2E (App)",
            "XcodeGen + OhMyMac.app 构建与产物冒烟校验",
            [
                "bash",
                "-euo",
                "pipefail",
                "-c",
                "xcodegen generate --spec project.yml && "
                "xcodebuild -project OhMyMac.xcodeproj -scheme OhMyMac -configuration Debug "
                "-destination 'platform=macOS,arch=arm64' -derivedDataPath build/DerivedData "
                "CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build >/dev/null && "
                "./scripts/verify-app-bundle.sh build/DerivedData/Build/Products/Debug/OhMyMac.app",
            ],
            ".",
        )
    )
  return suites


def extract_test_counts(output: str) -> tuple[int, int]:
  """从 Cargo、Swift Testing 或 Node 内置测试输出文本中解析通过与失败的用例总数。"""
  clean = ANSI_ESCAPE_RE.sub("", output)
  passed = 0
  failed = 0
  for match in re.finditer(r"test result:.*?(\d+) passed;\s*(\d+) failed", clean):
    passed += int(match.group(1))
    failed += int(match.group(2))
  for match in re.finditer(r"Test run with (\d+) tests? in \d+ suites? passed", clean):
    passed += int(match.group(1))
  for match in re.finditer(r"Test run with (\d+) tests? in \d+ suites? failed with (\d+)", clean):
    failed += int(match.group(2))
  for match in re.finditer(r"^\s*(?:ℹ|#)\s*pass\s+(\d+)\s*$", clean, re.MULTILINE):
    passed += int(match.group(1))
  for match in re.finditer(r"^\s*(?:ℹ|#)\s*fail\s+(\d+)\s*$", clean, re.MULTILINE):
    failed += int(match.group(1))
  return passed, failed


def run_suite(spec: SuiteSpec) -> SuiteResult:
  """执行单个套件并采集退出状态、精确耗时与解析后的用例统计。"""
  t0 = time.monotonic()
  proc = subprocess.run(
      spec.cmd,
      cwd=REPO_ROOT / spec.cwd,
      capture_output=True,
      text=True,
      check=False,
  )
  elapsed = time.monotonic() - t0
  combined = f"{proc.stdout}\n{proc.stderr}"
  passed, failed = extract_test_counts(combined)
  status = "PASS" if proc.returncode == 0 else f"FAIL({proc.returncode})"
  print(f"[{spec.category:16s}] {spec.name:34s} {status:8s} {elapsed:7.2f}s (pass={passed}, fail={failed})")
  if proc.returncode != 0:
    print(combined[-1200:], file=sys.stderr)
  return SuiteResult(
      category=spec.category,
      name=spec.name,
      status=status,
      duration_sec=round(elapsed, 3),
      passed_count=passed,
      failed_count=failed,
  )


def write_reports(results: list[SuiteResult]) -> None:
  """将全部套件的执行耗时与统计数据写入 JSON 和 Markdown 报告文件。"""
  REPORT_DIR.mkdir(parents=True, exist_ok=True)
  total_sec = sum(r.duration_sec for r in results)
  total_pass = sum(r.passed_count for r in results)
  total_fail = sum(r.failed_count for r in results)
  json_payload = {
      "total_duration_sec": round(total_sec, 3),
      "total_passed_tests": total_pass,
      "total_failed_tests": total_fail,
      "suites": [asdict(r) for r in results],
  }
  (REPORT_DIR / "test-report.json").write_text(
      json.dumps(json_payload, ensure_ascii=False, indent=2),
      encoding="utf-8",
  )
  lines = [
      "# OhMyMac 企业级全量测试与耗时报告",
      "",
      "| 分类 | 套件 | 状态 | 耗时 (s) | 通过用例 | 失败用例 |",
      "| :--- | :--- | :--- | ---: | ---: | ---: |",
  ]
  for r in results:
    lines.append(
        f"| {r.category} | {r.name} | {r.status} | {r.duration_sec:.2f} | {r.passed_count} | {r.failed_count} |"
    )
  lines.extend(
      [
          "",
          f"- **串行总耗时**：`{total_sec:.2f}s`",
          f"- **累计通过用例**：`{total_pass}`（失败：`{total_fail}`）",
      ]
  )
  (REPORT_DIR / "test-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_args(argv: list[str]) -> argparse.Namespace:
  """解析命令行参数以控制是否包含完整 Xcode 应用构建验证。"""
  parser = argparse.ArgumentParser(description="OhMyMac 全量测试与耗时统计运行器")
  parser.add_argument("--skip-app-build", action="store_true", help="跳过 Xcode App 构建步骤")
  return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
  """顺序执行企业级测试矩阵、生成报告并返回整体退出码。"""
  args = parse_args(sys.argv[1:] if argv is None else argv)
  suites = build_suite_matrix(include_app_build=not args.skip_app_build)
  results = [run_suite(spec) for spec in suites]
  write_reports(results)
  failed = [r for r in results if r.status != "PASS"]
  total_sec = sum(r.duration_sec for r in results)
  print(f"\nReport written to build/test-report.md (total={total_sec:.2f}s, failed_suites={len(failed)})")
  return 1 if failed else 0


if __name__ == "__main__":
  sys.exit(main())
