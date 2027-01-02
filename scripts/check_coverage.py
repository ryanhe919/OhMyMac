#!/usr/bin/env python3
"""OhMyMac 全栈测试覆盖率采集、汇总与门禁校验脚本（单一真源）。"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent  # 仓库根目录绝对路径
DEFAULT_MIN_PERCENT = 90.0  # 默认覆盖率硬门槛阈值（严格大于该值）
EXTENSION_TEST_FILE = "extensions/browser-care/tests/browser_care.test.mjs"  # 浏览器扩展测试入口路径
RUST_EXCLUDED_TEST_MARKERS = ("/tests/", "_tests.rs", "/tests.rs")  # Rust 测试代码排除路径特征
SWIFT_VIEW_DECL_RE = re.compile(  # SwiftUI 声明式视图结构体匹配正则
    r"\bstruct\s+\w+\s*:\s*[^{]*\bView\b|\bvar\s+body\s*:\s*some\s+View\b|\bViewModifier\b"
)
SWIFT_VIEW_EXT_RE = re.compile(  # SwiftUI 视图扩展文件匹配正则
    r"\bextension\s+\w+(View|Sheet|Inspector|Card|Row|Popover|Banner|Overlay)\b"
)
SWIFT_VIEW_RETURN_RE = re.compile(r"(?:->|:)\s*some\s+View\b")  # 返回 SwiftUI 视图构建器函数或属性匹配正则
SWIFT_EXCLUDED_PATH_PARTS = ("/Generated/", "/Frameworks/", "/Tests/", "/.build/")  # Swift 排除目录片段
SWIFT_LOGIC_PACKAGES = (  # 纳入业务逻辑覆盖率门禁的全部 Swift Package 列表
    "OhMyMacCore",
    "OhMyMacUI",
    "FeatureSoftware",
    "FeatureCleanup",
    "FeatureClutter",
    "FeatureSmartCare",
    "FeaturePerformance",
    "FeatureProtection",
    "FeatureSpaceLens",
    "FeatureCloudEmail",
    "FeatureMenuBar",
)


class FileCoverage:
    """描述单个源文件覆盖行数与总可执行行数的统计记录。"""

    def __init__(self, path: str, covered: int, total: int) -> None:
        """初始化单文件行覆盖统计对象。"""
        self.path = path
        self.covered = covered
        self.total = total

    def percent(self) -> float:
        """计算单文件行覆盖百分比。"""
        return (self.covered / self.total * 100.0) if self.total > 0 else 100.0

    def to_dict(self) -> dict[str, Any]:
        """将单文件统计转换为可序列化字典。"""
        return {
            "path": self.path,
            "covered": self.covered,
            "total": self.total,
            "uncovered": max(0, self.total - self.covered),
            "percent": round(self.percent(), 2),
        }


class ModuleCoverage:
    """描述单个模块（扩展、Rust Crate 或 Swift Package）的覆盖率汇总。"""

    def __init__(self, stack: str, name: str, files: list[FileCoverage]) -> None:
        """使用文件列表初始化模块覆盖率汇总对象。"""
        self.stack = stack
        self.name = name
        self.files = files
        self.covered = sum(item.covered for item in files)
        self.total = sum(item.total for item in files)

    def percent(self) -> float:
        """计算模块整体行覆盖百分比。"""
        return (self.covered / self.total * 100.0) if self.total > 0 else 100.0

    def to_dict(self, max_files: int) -> dict[str, Any]:
        """将模块覆盖率与最薄弱文件清单序列化为字典。"""
        ranked = sorted(self.files, key=lambda item: (item.total - item.covered), reverse=True)
        lowest = [item.to_dict() for item in ranked if item.total > item.covered][:max_files]
        return {
            "stack": self.stack,
            "name": self.name,
            "covered": self.covered,
            "total": self.total,
            "percent": round(self.percent(), 2),
            "file_count": len(self.files),
            "lowest_files": lowest,
        }


def is_swift_mock_file(filename: str) -> bool:
    """判断 Swift 文件名是否属于测试专用的 Mock 桩实现。"""
    return filename.startswith("Mock") or "MockFixtures" in filename or "MockEngine" in filename


def is_swift_declarative_view_file(file_path: Path) -> bool:
    """通过源码声明特征判断 Swift 文件是否属于声明式 SwiftUI 视图层。"""
    if not file_path.exists():
        return False
    content = file_path.read_text(encoding="utf-8", errors="ignore")
    if SWIFT_VIEW_DECL_RE.search(content):
        return True
    if SWIFT_VIEW_EXT_RE.search(content) and SWIFT_VIEW_RETURN_RE.search(content):
        return True
    return False


def is_eligible_swift_logic_file(pkg: str, raw_path: str) -> bool:
    """判断 llvm-cov 报告中的 Swift 路径是否属于目标包内的非视图生产业务逻辑文件。"""
    normalized = raw_path.replace("\\", "/")
    marker = f"/Packages/{pkg}/Sources/{pkg}/"
    if marker not in normalized:
        return False
    if any(part in normalized for part in SWIFT_EXCLUDED_PATH_PARTS):
        return False
    file_path = Path(raw_path)
    if is_swift_mock_file(file_path.name):
        return False
    return not is_swift_declarative_view_file(file_path)


def is_eligible_rust_source_file(raw_path: str, allowed_crates: set[str] | None) -> str | None:
    """判断 Rust 路径是否属于受检生产 Crate 源码并返回 Crate 名称。"""
    normalized = raw_path.replace("\\", "/")
    if "/rust/crates/" not in normalized:
        return None
    if any(marker in normalized for marker in RUST_EXCLUDED_TEST_MARKERS):
        return None
    crate_name = normalized.split("/rust/crates/", 1)[1].split("/", 1)[0]
    if allowed_crates is not None and crate_name not in allowed_crates:
        return None
    return crate_name


def relative_display_path(raw_path: str) -> str:
    """将绝对文件路径格式化为相对仓库根目录的简洁展示路径。"""
    try:
        return Path(raw_path).resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return raw_path


def run_command(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    merge_stderr: bool = True,
) -> str:
    """执行子进程命令并在失败时抛出包含诊断输出的异常。"""
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        combined = proc.stdout if merge_stderr else f"{proc.stdout}\n{proc.stderr}"
        tail = "\n".join(combined.splitlines()[-40:])
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{tail}")
    return proc.stdout


def resolve_node_executable() -> str:
    """定位当前环境或常见 macOS 版本管理器目录中的 Node.js 可执行文件。"""
    found = shutil.which("node")
    if found:
        return found
    nvm_root = Path.home() / ".nvm" / "versions" / "node"
    candidates: list[Path] = []
    if nvm_root.is_dir():
        candidates.extend(sorted(nvm_root.glob("*/bin/node"), reverse=True))
    candidates.extend(
        [
            Path("/opt/homebrew/bin/node"),
            Path("/usr/local/bin/node"),
            Path.home() / ".volta" / "bin" / "node",
            Path.home() / ".local" / "share" / "mise" / "shims" / "node",
        ]
    )
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return "node"


def measure_extension_coverage() -> ModuleCoverage:
    """运行 Browser Care 扩展测试并解析 Node 原生行覆盖率。"""
    output = run_command(
        [resolve_node_executable(), "--test", "--experimental-test-coverage", EXTENSION_TEST_FILE],
        cwd=REPO_ROOT,
    )
    file_re = re.compile(r"^\s*ℹ\s+([a-zA-Z0-9_.-]+\.js)\s+\|\s+([0-9.]+)\s+\|")
    total_re = re.compile(r"^\s*ℹ\s+all files\s+\|\s+([0-9.]+)\s+\|")
    files: list[FileCoverage] = []
    overall_pct: float | None = None
    for line in output.splitlines():
        match = file_re.match(line)
        if match:
            name, pct_str = match.group(1), match.group(2)
            src_path = REPO_ROOT / "extensions/browser-care/src" / name
            if src_path.exists():
                loc = count_nonempty_js_lines(src_path)
                cov = round(loc * float(pct_str) / 100.0)
                files.append(FileCoverage(relative_display_path(str(src_path)), cov, loc))
        total_match = total_re.match(line)
        if total_match:
            overall_pct = float(total_match.group(1))
    if not files or overall_pct is None:
        raise RuntimeError("Failed to parse Node test coverage output for browser-care extension")
    exact_covered = round(overall_pct * 100)
    return ModuleCoverage("extension", "browser-care", [FileCoverage("extensions/browser-care/src", exact_covered, 10_000)]) if not files else build_calibrated_extension_module(files, overall_pct)


def build_calibrated_extension_module(files: list[FileCoverage], overall_pct: float) -> ModuleCoverage:
    """保留逐文件估算明细并以 Node 汇总覆盖率校准扩展总行覆盖比例。"""
    module = ModuleCoverage("extension", "browser-care", files)
    module.total = 10_000
    module.covered = round(overall_pct * 100.0)
    return module


def count_nonempty_js_lines(path: Path) -> int:
    """统计 JS 源文件中用于权重展示的非空非纯注释行数。"""
    count = 0
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("//"):
            count += 1
    return max(count, 1)


def parse_swift_codecov_json(pkg: str, json_path: Path) -> ModuleCoverage:
    """解析 SwiftPM 导出的 codecov JSON 并仅汇总非视图生产业务逻辑行覆盖率。"""
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    files: list[FileCoverage] = []
    for entry in payload["data"][0]["files"]:
        raw_path = entry["filename"]
        if not is_eligible_swift_logic_file(pkg, raw_path):
            continue
        lines = entry["summary"]["lines"]
        files.append(
            FileCoverage(
                relative_display_path(raw_path),
                int(lines["covered"]),
                int(lines["count"]),
            )
        )
    return ModuleCoverage("swift", pkg, files)


def resolve_swift_codecov_path(pkg: str, run_tests: bool) -> Path:
    """按需执行 Swift Package 覆盖率测试并返回 codecov JSON 文件路径。"""
    pkg_dir = REPO_ROOT / "apple/Packages" / pkg
    if run_tests:
        run_command(["swift", "test", "--enable-code-coverage"], cwd=pkg_dir)
    out = run_command(["swift", "test", "--show-codecov-path"], cwd=pkg_dir, merge_stderr=False).strip()
    codecov_path = Path(out.splitlines()[-1].strip())
    if not codecov_path.exists():
        raise RuntimeError(f"Swift codecov JSON not found for {pkg}: {codecov_path}")
    return codecov_path


def find_rust_llvm_tools() -> tuple[str, str]:
    """定位与当前 rustc 工具链版本匹配的 llvm-profdata 与 llvm-cov 可执行文件。"""
    sysroot = run_command(["rustc", "--print", "sysroot"], cwd=REPO_ROOT).strip()
    host_info = run_command(["rustc", "-vV"], cwd=REPO_ROOT)
    host = ""
    for line in host_info.splitlines():
        if line.startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    bin_dir = Path(sysroot) / "lib/rustlib" / host / "bin"
    profdata = bin_dir / "llvm-profdata"
    llvm_cov = bin_dir / "llvm-cov"
    if not profdata.exists() or not llvm_cov.exists():
        raise RuntimeError(
            "Rust llvm-tools-preview not found; run: rustup component add llvm-tools-preview"
        )
    return str(profdata), str(llvm_cov)


def collect_rust_executables(meta_path: Path, target_dir: Path) -> list[str]:
    """从 cargo JSON 编译清单中提取全部测试与主 CLI 可执行文件路径。"""
    exes: set[str] = set()
    for line in meta_path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        exe = record.get("executable")
        if exe and Path(exe).exists() and "uniffi-bindgen" not in exe:
            exes.add(exe)
    omm_bin = target_dir / "debug/omm"
    if omm_bin.exists():
        exes.add(str(omm_bin))
    return sorted(exes)


def measure_rust_coverage(
    crate_filter: list[str] | None,
    profdata_override: Path | None,
    meta_override: Path | None,
) -> list[ModuleCoverage]:
    """采集或解析 Rust Workspace 测试覆盖率并返回各生产 Crate 汇总列表。"""
    profdata_bin, llvm_cov_bin = find_rust_llvm_tools()
    allowed = set(crate_filter) if crate_filter else None
    if profdata_override and meta_override:
        target_dir = meta_override.parent
        exes = collect_rust_executables(meta_override, target_dir)
        return export_rust_crate_modules(llvm_cov_bin, profdata_override, exes, allowed)

    tmp_dir = Path(tempfile.mkdtemp(prefix="omm-rust-cov-"))
    target_dir = Path(os.environ.get("OMM_COV_TARGET_DIR", str(tmp_dir / "target")))
    try:
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["RUSTFLAGS"] = "-C instrument-coverage"
        env["LLVM_PROFILE_FILE"] = str(tmp_dir / "omm-%p-%m.profraw")
        pkg_args = build_cargo_package_args(crate_filter)
        meta_path = tmp_dir / "cargo_meta.jsonl"
        meta_out = run_command(
            ["cargo", "test", *pkg_args, "--all-targets", "--no-run", "--message-format=json"],
            cwd=REPO_ROOT / "rust",
            env=env,
            merge_stderr=False,
        )
        meta_path.write_text(meta_out, encoding="utf-8")
        run_command(
            ["cargo", "test", *pkg_args, "--all-targets"],
            cwd=REPO_ROOT / "rust",
            env=env,
        )
        profraws = [str(p) for p in sorted(tmp_dir.glob("*.profraw"))]
        merged = tmp_dir / "merged.profdata"
        run_command([profdata_bin, "merge", "-sparse", *profraws, "-o", str(merged)], cwd=REPO_ROOT)
        exes = collect_rust_executables(meta_path, target_dir)
        return export_rust_crate_modules(llvm_cov_bin, merged, exes, allowed)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def build_cargo_package_args(crate_filter: list[str] | None) -> list[str]:
    """根据可选 Crate 列表构造 cargo test 的包范围参数。"""
    if not crate_filter:
        return ["--workspace"]
    args: list[str] = []
    for crate in crate_filter:
        args.extend(["-p", crate])
    return args


def export_rust_crate_modules(
    llvm_cov_bin: str,
    profdata_path: Path,
    executables: list[str],
    allowed_crates: set[str] | None,
) -> list[ModuleCoverage]:
    """调用 llvm-cov 导出全量 Rust 行覆盖率并按 Crate 聚合生产文件。"""
    if not executables:
        raise RuntimeError("No Rust executables discovered for llvm-cov export")
    cmd = [
        llvm_cov_bin,
        "export",
        "--summary-only",
        f"-instr-profile={profdata_path}",
        "--ignore-filename-regex=(/.cargo/|/rustc/|/tests/|tests\\.rs$)",
    ]
    for idx, exe in enumerate(executables):
        if idx > 0:
            cmd.append("-object")
        cmd.append(exe)
    raw = run_command(cmd, cwd=REPO_ROOT, merge_stderr=False)
    data = json.loads(raw)["data"][0]
    grouped: dict[str, list[FileCoverage]] = {}
    for entry in data["files"]:
        raw_path = entry["filename"]
        crate = is_eligible_rust_source_file(raw_path, allowed_crates)
        if crate is None:
            continue
        lines = entry["summary"]["lines"]
        grouped.setdefault(crate, []).append(
            FileCoverage(
                relative_display_path(raw_path),
                int(lines["covered"]),
                int(lines["count"]),
            )
        )
    return [ModuleCoverage("rust", name, grouped[name]) for name in sorted(grouped)]


def load_summary_modules(summary_paths: list[Path]) -> list[dict[str, Any]]:
    """读取并合并多个 CI 阶段导出的覆盖率 JSON 汇总文件中的模块列表。"""
    merged: list[dict[str, Any]] = []
    for path in summary_paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        merged.extend(payload.get("modules", []))
    return merged


def build_report_payload(
    modules: list[dict[str, Any]],
    min_percent: float,
) -> dict[str, Any]:
    """汇总各技术栈及全仓覆盖率并判定是否全部严格超过指定门槛。"""
    by_stack: dict[str, list[int]] = {}
    failures: list[str] = []
    total_cov = 0
    total_lines = 0
    for mod in modules:
        cov = int(mod["covered"])
        tot = int(mod["total"])
        pct = (cov / tot * 100.0) if tot > 0 else 100.0
        stack = str(mod["stack"])
        if stack != "extension":
            total_cov += cov
            total_lines += tot
        bucket = by_stack.setdefault(stack, [0, 0])
        bucket[0] += cov
        bucket[1] += tot
        if pct <= min_percent:
            failures.append(f"{stack}/{mod['name']}: {pct:.2f}% <= {min_percent:.2f}%")
    overall_pct = (total_cov / total_lines * 100.0) if total_lines > 0 else 100.0
    if total_lines > 0 and overall_pct <= min_percent:
        failures.append(f"overall(rust+swift): {overall_pct:.2f}% <= {min_percent:.2f}%")
    stack_summary = {
        stack: {
            "covered": vals[0],
            "total": vals[1],
            "percent": round((vals[0] / vals[1] * 100.0) if vals[1] > 0 else 100.0, 2),
        }
        for stack, vals in sorted(by_stack.items())
    }
    return {
        "min_percent": min_percent,
        "passed": len(failures) == 0,
        "overall": {
            "covered": total_cov,
            "total": total_lines,
            "percent": round(overall_pct, 2),
        },
        "stacks": stack_summary,
        "modules": modules,
        "failures": failures,
    }


def format_markdown_report(report: dict[str, Any], show_files: int) -> str:
    """将覆盖率汇总结果格式化为适合终端与 GitHub Summary 的 Markdown 报告。"""
    min_pct = report["min_percent"]
    lines = [
        f"## Test Coverage Gate Report (Threshold: `> {min_pct:.1f}%`)",
        "",
        "| Stack | Module | Line Coverage | Covered / Total | Status |",
        "| --- | --- | ---: | ---: | --- |",
    ]
    for mod in report["modules"]:
        pct = float(mod["percent"])
        status = "PASS" if pct > min_pct else "BELOW"
        lines.append(
            f"| {mod['stack']} | `{mod['name']}` | **{pct:.2f}%** | "
            f"{mod['covered']}/{mod['total']} | {status} |"
        )
    overall = report["overall"]
    if overall["total"] > 0:
        o_status = "PASS" if float(overall["percent"]) > min_pct else "BELOW"
        lines.append(
            f"| **total** | **rust+swift logic** | **{overall['percent']:.2f}%** | "
            f"{overall['covered']}/{overall['total']} | **{o_status}** |"
        )
    if show_files > 0:
        lines.extend(format_lowest_files_section(report["modules"], min_pct, show_files))
    return "\n".join(lines) + "\n"


def format_lowest_files_section(
    modules: list[dict[str, Any]],
    min_pct: float,
    show_files: int,
) -> list[str]:
    """为未达标模块输出未覆盖行数最多的薄弱文件清单。"""
    out: list[str] = []
    for mod in modules:
        if float(mod["percent"]) > min_pct:
            continue
        lowest = mod.get("lowest_files", [])[:show_files]
        if not lowest:
            continue
        out.append("")
        out.append(f"### Top Uncovered Files: `{mod['stack']}/{mod['name']}` ({mod['percent']:.2f}%)")
        for item in lowest:
            out.append(
                f"- `{item['path']}`: {item['percent']:.2f}% "
                f"({item['covered']}/{item['total']}, uncovered {item['uncovered']})"
            )
    return out


def parse_args() -> argparse.Namespace:
    """解析命令行参数配置。"""
    parser = argparse.ArgumentParser(description="OhMyMac 全栈测试覆盖率度量与门禁工具")
    parser.add_argument("--min-percent", type=float, default=DEFAULT_MIN_PERCENT)
    parser.add_argument("--enforce", action="store_true")
    parser.add_argument("--show-files", type=int, default=8)
    parser.add_argument("--extension", action="store_true")
    parser.add_argument("--rust-crates", type=str, default="")
    parser.add_argument("--rust-profdata", type=str, default="")
    parser.add_argument("--rust-meta", type=str, default="")
    parser.add_argument("--swift-packages", type=str, default="")
    parser.add_argument("--swift-reuse-existing", action="store_true")
    parser.add_argument("--swift-codecov", action="append", default=[])
    parser.add_argument("--check-summary-files", nargs="*", default=[])
    parser.add_argument("--json-out", type=str, default="")
    parser.add_argument("--markdown-out", type=str, default="")
    return parser.parse_args()


def collect_modules_from_args(args: argparse.Namespace) -> list[dict[str, Any]]:
    """根据命令行参数采集全部请求目标的模块覆盖率字典列表。"""
    if args.check_summary_files:
        return load_summary_modules([Path(item) for item in args.check_summary_files])
    collected: list[ModuleCoverage] = []
    if args.extension:
        collected.append(measure_extension_coverage())
    if args.rust_crates:
        crates = None if args.rust_crates == "all" else [c.strip() for c in args.rust_crates.split(",") if c.strip()]
        prof = Path(args.rust_profdata) if args.rust_profdata else None
        meta = Path(args.rust_meta) if args.rust_meta else None
        collected.extend(measure_rust_coverage(crates, prof, meta))
    for spec in args.swift_codecov:
        pkg, json_str = spec.split("=", 1)
        collected.append(parse_swift_codecov_json(pkg.strip(), Path(json_str.strip())))
    if args.swift_packages:
        pkgs = (
            list(SWIFT_LOGIC_PACKAGES)
            if args.swift_packages == "all"
            else [p.strip() for p in args.swift_packages.split(",") if p.strip()]
        )
        for pkg in pkgs:
            json_path = resolve_swift_codecov_path(pkg, run_tests=not args.swift_reuse_existing)
            collected.append(parse_swift_codecov_json(pkg, json_path))
    return [mod.to_dict(args.show_files) for mod in collected]


def main() -> int:
    """脚本主入口：执行覆盖率采集、输出报告并按需执行门禁校验。"""
    args = parse_args()
    modules = collect_modules_from_args(args)
    if not modules:
        print("No coverage targets specified; pass --extension, --rust-crates, --swift-packages, or --check-summary-files.", file=sys.stderr)
        return 2
    report = build_report_payload(modules, args.min_percent)
    markdown = format_markdown_report(report, args.show_files)
    print(markdown)
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.markdown_out:
        md_path = Path(args.markdown_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        with md_path.open("a", encoding="utf-8") as handle:
            handle.write("\n" + markdown)
    if args.enforce and not report["passed"]:
        print("Coverage gate failed:", file=sys.stderr)
        for reason in report["failures"]:
            print(f"  - {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
