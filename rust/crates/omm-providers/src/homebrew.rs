//! Homebrew 软件包与 Mac App Store 清单扫描提供者。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use omm_domain::{
    BinaryArchitecture, CodeSignStatus, DomainError, InstallSource, NotarizationStatus,
    SoftwareItem, SoftwareProvider, compare_versions,
};
use rayon::prelude::*;
use serde_json::Value;

const DEFAULT_BREW_PREFIX: &str = "/opt/homebrew"; // Apple Silicon 默认 Homebrew 安装前缀
const INTEL_BREW_PREFIX: &str = "/usr/local"; // Intel 平台兼容 Homebrew 安装前缀
const BREW_BINARY_CANDIDATES: &[&str] = &[
    // Homebrew 主程序候选路径列表
    "/opt/homebrew/bin/brew",
    "/usr/local/bin/brew",
];
const MAS_BINARY_CANDIDATES: &[&str] = &[
    // Mac App Store 命令行工具候选路径列表
    "/opt/homebrew/bin/mas",
    "/usr/local/bin/mas",
];
const ADMIN_DELETE_PREFIXES: &[&str] = &[
    // 升级或卸载时需要管理员权限的系统目录前缀
    "/Library/",
    "/usr/",
    "/etc/",
];

/// Homebrew Cask 安装回执中提取的元数据信息。
#[derive(Debug, Clone, Default)]
pub struct CaskReceiptMetadata {
    pub token: String,
    pub tap: Option<String>,
    pub version: Option<String>,
    pub installed_on_request: Option<bool>,
    pub app_names: Vec<String>,
    pub zap_paths: Vec<String>,
    pub arch: BinaryArchitecture,
    pub requires_admin_upgrade: bool,
}

/// 扫描 Homebrew Formula 与 Cask 安装记录的软件包数据提供者。
#[derive(Debug, Clone)]
pub struct HomebrewProvider {
    prefixes: Vec<PathBuf>,
}

impl HomebrewProvider {
    /// 创建适配 Apple Silicon 与 Intel 双前缀的默认 Homebrew 提供者。
    pub fn default_apple_silicon() -> Self {
        let mut prefixes = Vec::new();
        let arm = PathBuf::from(DEFAULT_BREW_PREFIX);
        let intel = PathBuf::from(INTEL_BREW_PREFIX);
        if arm.exists() {
            prefixes.push(arm);
        }
        if intel.join("Cellar").exists() || intel.join("Caskroom").exists() {
            prefixes.push(intel);
        }
        if prefixes.is_empty() {
            prefixes.push(PathBuf::from(DEFAULT_BREW_PREFIX));
        }
        Self { prefixes }
    }

    /// 使用指定安装前缀创建 Homebrew 提供者实例。
    pub fn with_prefix(prefix: PathBuf) -> Self {
        Self {
            prefixes: vec![prefix],
        }
    }

    /// 查找本机已安装的 Homebrew 主程序路径。
    pub fn find_brew_binary() -> Option<PathBuf> {
        find_first_existing_file(BREW_BINARY_CANDIDATES)
    }

    /// 查找本机已安装的 Mac App Store 命令行工具路径。
    pub fn find_mas_binary() -> Option<PathBuf> {
        find_first_existing_file(MAS_BINARY_CANDIDATES)
    }

    /// 获取本机已安装的 Mac App Store 应用名称到应用标识的映射表。
    pub fn list_mas_installed_map() -> HashMap<String, u64> {
        let Some(mas_bin) = Self::find_mas_binary() else {
            return HashMap::new();
        };
        let Ok(output) = std::process::Command::new(mas_bin).arg("list").output() else {
            return HashMap::new();
        };
        if !output.status.success() {
            return HashMap::new();
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_mas_list_output(&stdout)
    }

    /// 收集已固定版本的 Homebrew 软件包名称集合。
    fn detect_pinned_names(prefixes: &[PathBuf]) -> HashSet<String> {
        let mut pinned = HashSet::new();
        for prefix in prefixes {
            let pinned_dir = prefix.join("var/homebrew/pinned");
            let Ok(entries) = fs::read_dir(pinned_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    pinned.insert(name.to_ascii_lowercase());
                }
            }
        }
        pinned
    }
}

#[async_trait]
impl SoftwareProvider for HomebrewProvider {
    /// 返回 Homebrew 提供者的唯一标识。
    fn id(&self) -> &'static str {
        "homebrew"
    }

    /// 返回 Homebrew 提供者的界面展示名称。
    fn display_name(&self) -> &'static str {
        "Homebrew (Formula & Cask)"
    }

    /// 扫描已安装的 Homebrew Formula 与 Cask 软件包条目。
    async fn scan(&self) -> Result<Vec<SoftwareItem>, DomainError> {
        let prefixes = self.prefixes.clone();
        let items = tokio::task::spawn_blocking(move || {
            let entries = collect_prefix_entries(&prefixes);
            let pinned_set = Self::detect_pinned_names(&prefixes);

            let formula_items: Vec<SoftwareItem> = entries
                .formulae_dirs
                .into_par_iter()
                .map(|(name, path)| parse_formula_item(name, path, &pinned_set))
                .collect();

            let cask_items: Vec<SoftwareItem> = entries
                .cask_dirs
                .into_par_iter()
                .map(|(token, path)| parse_cask_item(token, path, &pinned_set))
                .collect();

            let mut all = Vec::with_capacity(formula_items.len() + cask_items.len());
            all.extend(formula_items);
            all.extend(cask_items);
            all
        })
        .await
        .map_err(|err| DomainError::ProviderFailure {
            provider: self.id().to_string(),
            message: err.to_string(),
        })?;

        Ok(items)
    }
}

/// 从候选路径列表中返回首个存在的常规文件路径。
fn find_first_existing_file(candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

/// 跨安装前缀去重汇总后的 Formula 与 Cask 目录集合。
struct PrefixEntries {
    formulae_dirs: Vec<(String, PathBuf)>,
    cask_dirs: Vec<(String, PathBuf)>,
}

/// 跨前缀收集去重后的 Formula 与 Cask 子目录清单。
fn collect_prefix_entries(prefixes: &[PathBuf]) -> PrefixEntries {
    let mut formulae_dirs = Vec::new();
    let mut cask_dirs = Vec::new();
    let mut seen_formula = HashSet::new();
    let mut seen_cask = HashSet::new();

    for prefix in prefixes {
        for (name, path) in omm_scanner::list_child_directories(&prefix.join("Cellar")) {
            if seen_formula.insert(name.clone()) {
                formulae_dirs.push((name, path));
            }
        }
        for (name, path) in omm_scanner::list_child_directories(&prefix.join("Caskroom")) {
            if seen_cask.insert(name.clone()) {
                cask_dirs.push((name, path));
            }
        }
    }

    PrefixEntries {
        formulae_dirs,
        cask_dirs,
    }
}

/// 解析单个 Homebrew Formula 目录并生成软件条目。
fn parse_formula_item(
    name: String,
    cellar_path: PathBuf,
    pinned_set: &HashSet<String>,
) -> SoftwareItem {
    let mut versions = omm_scanner::list_child_directories(&cellar_path);
    versions.sort_by(|a, b| compare_versions(&a.0, &b.0));

    let (latest_version, latest_dir) = versions
        .pop()
        .map(|(v, p)| (Some(v), Some(p)))
        .unwrap_or((None, None));

    let mut installed_on_request = None;
    let mut brew_tap = None;
    let mut arch = BinaryArchitecture::AppleSilicon;
    let mut last_used = omm_scanner::file_mtime_epoch(&cellar_path);

    if let Some(ref ver_dir) = latest_dir {
        let receipt_path = ver_dir.join("INSTALL_RECEIPT.json");
        if let Ok(raw) = fs::read_to_string(&receipt_path)
            && let Ok(json) = serde_json::from_str::<Value>(&raw)
        {
            installed_on_request = json.get("installed_on_request").and_then(|v| v.as_bool());
            brew_tap = json
                .pointer("/source/tap")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            if let Some(t) = json.get("time").and_then(|v| v.as_u64()) {
                last_used = Some(t);
            }
            if let Some(a) = json.get("arch").and_then(|v| v.as_str()) {
                arch = parse_brew_arch(a);
            }
        }
    }

    let disk_usage = omm_scanner::calculate_disk_usage(&cellar_path);
    let is_pinned = pinned_set.contains(&name.to_ascii_lowercase());

    SoftwareItem {
        id: format!("brew:formula:{name}"),
        name: name.clone(),
        bundle_id: None,
        version: latest_version,
        bundle_version: None,
        source: InstallSource::HomebrewFormula,
        install_path: cellar_path.to_string_lossy().to_string(),
        resolved_path: None,
        architecture: arch,
        disk_bytes: Some(disk_usage.bytes),
        is_protected: false,
        brew_token: Some(name),
        brew_tap,
        installed_on_request,
        is_pinned,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: Vec::new(),
        last_used_epoch: last_used,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: false,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    }
}

/// 解析单个 Homebrew Cask 目录并生成软件条目。
fn parse_cask_item(
    token: String,
    cask_path: PathBuf,
    pinned_set: &HashSet<String>,
) -> SoftwareItem {
    let receipt = parse_cask_receipt(&token, &cask_path);
    let mut child_versions = omm_scanner::list_child_directories(&cask_path);
    child_versions.sort_by(|a, b| compare_versions(&a.0, &b.0));
    let fallback_version = child_versions.pop().map(|(ver, _)| ver);
    let version = receipt.version.or(fallback_version);
    let disk_usage = omm_scanner::calculate_disk_usage(&cask_path);
    let last_used = omm_scanner::file_mtime_epoch(&cask_path);
    let is_pinned = pinned_set.contains(&token.to_ascii_lowercase());

    SoftwareItem {
        id: format!("brew:cask:{token}"),
        name: token.clone(),
        bundle_id: None,
        version,
        bundle_version: None,
        source: InstallSource::HomebrewCask,
        install_path: cask_path.to_string_lossy().to_string(),
        resolved_path: receipt.app_names.first().cloned(),
        architecture: receipt.arch,
        disk_bytes: Some(disk_usage.bytes),
        is_protected: false,
        brew_token: Some(token),
        brew_tap: receipt.tap,
        installed_on_request: receipt.installed_on_request.or(Some(true)),
        is_pinned,
        mas_app_id: None,
        sparkle_feed_url: None,
        sparkle_public_ed_key: None,
        cask_zap_paths: receipt.zap_paths,
        last_used_epoch: last_used,
        app_group_ids: Vec::new(),
        requires_admin_upgrade: receipt.requires_admin_upgrade,
        code_sign_status: CodeSignStatus::Unknown,
        signing_team_id: None,
        notarization_status: NotarizationStatus::Unknown,
        is_legacy_32bit: false,
    }
}

/// 解析 Homebrew Cask 安装回执中的版本、关联应用名及官方清理路径。
pub fn parse_cask_receipt(token: &str, cask_dir: &Path) -> CaskReceiptMetadata {
    let mut info = CaskReceiptMetadata {
        token: token.to_string(),
        arch: BinaryArchitecture::Unknown,
        ..Default::default()
    };

    let receipt_path = cask_dir.join(".metadata/INSTALL_RECEIPT.json");
    let Ok(raw) = fs::read_to_string(&receipt_path) else {
        return info;
    };
    let Ok(json) = serde_json::from_str::<Value>(&raw) else {
        return info;
    };

    info.installed_on_request = json.get("installed_on_request").and_then(|v| v.as_bool());
    info.tap = json
        .pointer("/source/tap")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    info.version = json
        .pointer("/source/version")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    if let Some(arch) = json.get("arch").and_then(|v| v.as_str()) {
        info.arch = parse_brew_arch(arch);
    }

    if let Some(artifacts) = json.get("uninstall_artifacts").and_then(|v| v.as_array()) {
        for entry in artifacts {
            apply_cask_artifact_entry(entry, &mut info);
        }
    }

    let mut seen = HashSet::new();
    info.zap_paths.retain(|p| seen.insert(p.clone()));
    info
}

/// 从单条 Cask 产物描述中提取应用名、提权需求与官方清理路径。
fn apply_cask_artifact_entry(entry: &Value, info: &mut CaskReceiptMetadata) {
    let Some(obj) = entry.as_object() else {
        return;
    };
    if let Some(apps) = obj.get("app").and_then(|v| v.as_array()) {
        extract_cask_app_names(apps, &mut info.app_names);
    }
    if obj.contains_key("pkg") || obj.contains_key("installer") {
        info.requires_admin_upgrade = true;
    }
    if let Some(uninstall_entries) = obj.get("uninstall").and_then(|v| v.as_array())
        && uninstall_entries.iter().any(uninstall_entry_requires_admin)
    {
        info.requires_admin_upgrade = true;
    }
    if let Some(zap_entries) = obj.get("zap").and_then(|v| v.as_array()) {
        for zap_entry in zap_entries {
            extract_zap_paths(zap_entry, &mut info.zap_paths);
        }
    }
}

/// 从 Cask 应用产物数组中提取对应的应用包名称。
fn extract_cask_app_names(apps: &[Value], out: &mut Vec<String>) {
    for app in apps {
        if let Some(app_name) = app.as_str() {
            out.push(app_name.to_string());
        } else if let Some(pair) = app.as_array() {
            let target = pair
                .get(1)
                .and_then(|v| v.get("target"))
                .and_then(|v| v.as_str());
            let first = pair.first().and_then(|v| v.as_str());
            if let Some(name) = target.or(first) {
                out.push(name.to_string());
            }
        }
    }
}

/// 提取 JSON 字符串或字符串数组字段中的全部文本项。
fn extract_json_strings(field: &Value) -> Vec<&str> {
    match field {
        Value::String(s) => vec![s.as_str()],
        Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// 判断单条 Cask 卸载配置是否需要管理员权限。
fn uninstall_entry_requires_admin(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.contains_key("pkgutil")
        || obj.contains_key("script")
        || obj.contains_key("early_script")
        || obj.contains_key("kext")
    {
        return true;
    }
    for key in ["delete", "rmdir"] {
        let Some(field) = obj.get(key) else {
            continue;
        };
        let paths = extract_json_strings(field);
        if paths
            .iter()
            .any(|p| ADMIN_DELETE_PREFIXES.iter().any(|pref| p.starts_with(pref)))
        {
            return true;
        }
    }
    false
}

/// 提取 Cask 官方清理配置中明确标记为删除或移入废纸篓的路径列表。
fn extract_zap_paths(value: &Value, out: &mut Vec<String>) {
    let Some(obj) = value.as_object() else {
        return;
    };
    for key in ["trash", "delete"] {
        let Some(field) = obj.get(key) else {
            continue;
        };
        for path in extract_json_strings(field) {
            out.push(path.to_string());
        }
    }
}

/// 解析 Mac App Store 命令行工具输出的已安装应用清单。
pub fn parse_mas_list_output(stdout: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(id_str) = parts.next() else {
            continue;
        };
        let Ok(app_id) = id_str.parse::<u64>() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let rest = rest.trim();
        let name = match rest.rfind('(') {
            Some(idx) if rest.ends_with(')') => rest[..idx].trim(),
            _ => rest,
        };
        if !name.is_empty() {
            map.insert(name.to_ascii_lowercase(), app_id);
        }
    }
    map
}

/// 将 Homebrew 架构名称字符串映射为二进制架构枚举。
fn parse_brew_arch(raw: &str) -> BinaryArchitecture {
    match raw.to_ascii_lowercase().as_str() {
        "arm64" | "aarch64" => BinaryArchitecture::AppleSilicon,
        "x86_64" | "intel" => BinaryArchitecture::Intel,
        "universal" => BinaryArchitecture::Universal,
        "all" => BinaryArchitecture::ArchIndependent,
        _ => BinaryArchitecture::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证清理路径提取排除共享目录并正确解析商店应用清单。
    #[test]
    fn zap_extractor_excludes_shared_rmdir_and_parses_mas_list() {
        let zap: Value = serde_json::json!({
            "trash": ["~/Library/Caches/com.google.Chrome"],
            "delete": ["~/Library/Preferences/com.google.Chrome.plist"],
            "rmdir": ["~/Library/Application Support/Google"]
        });
        let mut out = Vec::new();
        extract_zap_paths(&zap, &mut out);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|p| !p.ends_with("/Google")));

        let mas =
            parse_mas_list_output("497799835  Xcode  (16.2)\n1295203466 Windows App (11.1.0)\n");
        assert_eq!(mas.get("xcode"), Some(&497799835));
        assert_eq!(mas.get("windows app"), Some(&1295203466));
    }
}
