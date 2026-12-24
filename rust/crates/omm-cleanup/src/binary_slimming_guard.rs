//! 应用瘦身执行期的路径边界安全校验、FD 目录固定与资源标识白名单解析。

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use omm_domain::{MacOsSafetyGuard, SafetyGuard};
use omm_scanner::{check_bundle_filesystem_protection, inspect_fat_binary};

use crate::binary_slimming_lang::{
    build_preserved_language_set, is_language_preserved, is_safe_bundle_relative_path,
    is_valid_lproj_dirname,
};
use crate::trash_fd::{PinnedDirectory, pin_verified_dir};

const MAX_SLIMMING_ENTRIES: usize = 128; // 单次清理请求允许处理的最大语言包或二进制文件数
const LPROJ_RESOURCE_PREFIX: &str = "lproj:"; // 语言包清理资源标识前缀
const THIN_RESOURCE_PREFIX: &str = "thin:"; // 通用二进制瘦身资源标识前缀
const PROTECTED_SYSTEM_PREFIXES: &[&str] = &[
    // 执行期强制二次拦截的系统应用目录前缀
    "/system/",
    "/library/apple/",
    "/usr/",
];

/// 保存通过 FD 固定核验的 Contents/Resources 目录及全部合法待移除语言包路径。
pub(crate) struct ValidatedLprojBatch {
    pub(crate) canon_resources: PathBuf,
    pub(crate) pinned_resources: PinnedDirectory,
    pub(crate) targets: Vec<(String, PathBuf)>,
}

/// 保存通过 FD 固定核验的单个待瘦身通用二进制路径、父目录句柄与原始长度。
pub(crate) struct ValidatedUniversalBinary {
    pub(crate) canon_path: PathBuf,
    pub(crate) file_name: String,
    pub(crate) pinned_parent: PinnedDirectory,
    pub(crate) original_size: u64,
}

/// 严格校验目标路径为非符号链接、非系统、非自身且通过安全守卫与 FD 固定的规范 .app 应用包。
pub fn validate_app_bundle_path(raw_target: &str) -> Result<PathBuf, String> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("安全护栏拦截：目标应用路径为空或包含非法空字节".to_string());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("安全护栏拦截：目标应用路径必须为不含路径穿越的绝对路径".to_string());
    }
    if !path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        return Err("安全护栏拦截：目标路径必须是标准 .app 应用程序包".to_string());
    }
    if let Err(err) = MacOsSafetyGuard.validate_removable(path) {
        return Err(format!("安全护栏拦截：{err}"));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("安全护栏拦截：无法读取目标应用包元数据（{err}）"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("安全护栏拦截：目标应用包必须为真实目录且禁止符号链接".to_string());
    }
    let canonical = fs::canonicalize(path)
        .map_err(|err| format!("安全护栏拦截：无法解析应用包规范路径（{err}）"))?;
    let canon_lower = canonical.to_string_lossy().to_ascii_lowercase();
    if PROTECTED_SYSTEM_PREFIXES
        .iter()
        .any(|prefix| canon_lower.starts_with(prefix))
    {
        return Err("安全护栏拦截：禁止修改系统内置应用目录".to_string());
    }
    if let Err(err) = MacOsSafetyGuard.validate_removable(&canonical) {
        return Err(format!("安全护栏拦截：{err}"));
    }
    if let Some(reason) = check_bundle_filesystem_protection(&canonical) {
        return Err(format!("安全护栏拦截：{reason}"));
    }
    let _pinned_app = pin_verified_dir(&canonical)?;
    let contents = canonical.join("Contents");
    let contents_meta = fs::symlink_metadata(&contents)
        .map_err(|_| "安全护栏拦截：目标应用缺少有效的 Contents 目录".to_string())?;
    if contents_meta.file_type().is_symlink() || !contents_meta.is_dir() {
        return Err("安全护栏拦截：应用 Contents 目录不得为符号链接".to_string());
    }
    let _pinned_contents = pin_verified_dir(&contents)?;
    Ok(canonical)
}

/// 严格解析并白名单校验冗余语言包资源标识，防止路径穿越与基础及保留语言误删。
pub fn parse_lproj_resource_id(
    resource_id: &str,
    protected_languages: &[String],
) -> Result<Vec<String>, String> {
    let Some(rest) = resource_id.strip_prefix(LPROJ_RESOURCE_PREFIX) else {
        return Err("安全护栏拦截：语言包清理请求缺少合法 lproj: 资源标识前缀".to_string());
    };
    let preserved = build_preserved_language_set(protected_languages, &[]);
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    for token in rest.split(',') {
        let name = token.trim();
        if !is_valid_lproj_dirname(name) {
            return Err(format!("安全护栏拦截：检测到非法的语言包目录名（{name}）"));
        }
        if is_language_preserved(name, &preserved) {
            return Err(format!(
                "安全护栏拦截：禁止删除基础、系统首选或用户配置保留语言包（{name}）"
            ));
        }
        if seen.insert(name.to_string()) {
            names.push(name.to_string());
        }
        if names.len() > MAX_SLIMMING_ENTRIES {
            return Err("安全护栏拦截：单次请求的语言包条目数超过安全上限".to_string());
        }
    }
    if names.is_empty() {
        return Err("安全护栏拦截：语言包清理请求未指定任何合法语言包".to_string());
    }
    Ok(names)
}

/// 固定打开应用 Contents/Resources 目录并经由 fstatat 校验全部待删语言包均非符号链接。
pub(crate) fn validate_lproj_targets(
    canonical_app: &Path,
    lproj_names: &[String],
) -> Result<ValidatedLprojBatch, String> {
    let resources_dir = canonical_app.join("Contents/Resources");
    let res_meta = fs::symlink_metadata(&resources_dir)
        .map_err(|_| "安全护栏拦截：应用缺少 Contents/Resources 目录".to_string())?;
    if res_meta.file_type().is_symlink() || !res_meta.is_dir() {
        return Err("安全护栏拦截：Contents/Resources 不得为符号链接".to_string());
    }
    let canon_resources = fs::canonicalize(&resources_dir)
        .map_err(|err| format!("安全护栏拦截：无法规范化 Resources 目录（{err}）"))?;
    if !canon_resources.starts_with(canonical_app) {
        return Err("安全护栏拦截：Contents/Resources 越界逃逸出目标应用包".to_string());
    }
    let pinned_resources = pin_verified_dir(&canon_resources)?;

    let mut targets = Vec::with_capacity(lproj_names.len());
    for name in lproj_names {
        if !pinned_resources.fstatat_is_real_dir(name)? {
            return Err(format!(
                "安全护栏拦截：拒绝操作符号链接或非目录语言包（{name}）"
            ));
        }
        let candidate = canon_resources.join(name);
        let canon = fs::canonicalize(&candidate)
            .map_err(|err| format!("安全护栏拦截：无法规范化语言包路径（{err}）"))?;
        if canon.parent() != Some(canon_resources.as_path()) || !canon.starts_with(canonical_app) {
            return Err(format!(
                "安全护栏拦截：语言包路径逃逸出应用包边界（{name}）"
            ));
        }
        if let Err(err) = MacOsSafetyGuard.validate_removable(&canon) {
            return Err(format!("安全护栏拦截：{err}"));
        }
        targets.push((name.clone(), canon));
    }

    Ok(ValidatedLprojBatch {
        canon_resources,
        pinned_resources,
        targets,
    })
}

/// 严格解析并校验通用二进制瘦身请求的架构白名单与包内相对路径列表。
pub fn parse_thin_resource_id(
    resource_id: &str,
    expected_host_arch: &str,
) -> Result<(String, Vec<String>), String> {
    let Some(rest) = resource_id.strip_prefix(THIN_RESOURCE_PREFIX) else {
        return Err("安全护栏拦截：二进制瘦身请求缺少合法 thin: 资源标识前缀".to_string());
    };
    let Some((arch, paths_raw)) = rest.split_once(':') else {
        return Err("安全护栏拦截：二进制瘦身资源标识格式无效".to_string());
    };
    if !matches!(arch, "arm64" | "x86_64") || arch != expected_host_arch {
        return Err(format!(
            "安全护栏拦截：目标保留架构（{arch}）与当前宿主机架构（{expected_host_arch}）不匹配"
        ));
    }

    let mut seen = HashSet::new();
    let mut rel_paths = Vec::new();
    for raw in paths_raw.split('|') {
        let rel = raw.trim();
        if !is_safe_bundle_relative_path(rel) {
            return Err(format!(
                "安全护栏拦截：检测到非法或含越界字符的二进制路径（{rel}）"
            ));
        }
        if seen.insert(rel.to_string()) {
            rel_paths.push(rel.to_string());
        }
        if rel_paths.len() > MAX_SLIMMING_ENTRIES {
            return Err("安全护栏拦截：单次请求的二进制文件数超过安全上限".to_string());
        }
    }
    if rel_paths.is_empty() {
        return Err("安全护栏拦截：二进制瘦身请求未指定任何合法二进制路径".to_string());
    }
    Ok((arch.to_string(), rel_paths))
}

/// 逐项校验并 FD 固定待瘦身二进制文件的父目录，确认严格位于包内且为可瘦身通用二进制。
pub(crate) fn validate_universal_targets(
    canonical_app: &Path,
    rel_paths: &[String],
    host_arch: &str,
) -> Result<Vec<ValidatedUniversalBinary>, String> {
    let canon_contents = fs::canonicalize(canonical_app.join("Contents"))
        .map_err(|err| format!("安全护栏拦截：无法规范化 Contents 目录（{err}）"))?;
    let _pinned_contents = pin_verified_dir(&canon_contents)?;
    let mut targets = Vec::with_capacity(rel_paths.len());

    for rel in rel_paths {
        verify_no_symlink_components(canonical_app, Path::new(rel))?;
        let full = canonical_app.join(rel);
        let parent = full
            .parent()
            .ok_or_else(|| format!("安全护栏拦截：目标二进制缺少合法父目录（{rel}）"))?;
        let file_name = full
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("安全护栏拦截：目标二进制文件名无效（{rel}）"))?
            .to_string();
        let canon_parent = fs::canonicalize(parent)
            .map_err(|err| format!("安全护栏拦截：无法规范化二进制父目录（{err}）"))?;
        if !canon_parent.starts_with(&canon_contents) {
            return Err(format!("安全护栏拦截：二进制父目录逃逸出应用边界（{rel}）"));
        }
        let pinned_parent = pin_verified_dir(&canon_parent)?;
        if !pinned_parent.fstatat_is_real_file(&file_name)? {
            return Err(format!(
                "安全护栏拦截：拒绝裁剪符号链接或非普通文件（{rel}）"
            ));
        }
        let canon = canon_parent.join(&file_name);
        if let Err(err) = MacOsSafetyGuard.validate_removable(&canon) {
            return Err(format!("安全护栏拦截：{err}"));
        }
        let info = inspect_fat_binary(&canon, host_arch)
            .filter(omm_scanner::FatBinaryInspection::is_thinnable_for_host)
            .ok_or_else(|| {
                format!("安全护栏拦截：文件并非可裁剪至 {host_arch} 的通用二进制（{rel}）")
            })?;
        targets.push(ValidatedUniversalBinary {
            canon_path: canon,
            file_name,
            pinned_parent,
            original_size: info.file_size,
        });
    }
    Ok(targets)
}

/// 沿相对路径逐级检查从应用根目录到目标文件的每个路径段均非符号链接。
fn verify_no_symlink_components(root: &Path, rel: &Path) -> Result<(), String> {
    let mut cursor = root.to_path_buf();
    for component in rel.components() {
        let Component::Normal(seg) = component else {
            return Err("安全护栏拦截：相对路径包含非法目录遍历片段".to_string());
        };
        cursor.push(seg);
        let meta = fs::symlink_metadata(&cursor)
            .map_err(|_| format!("安全护栏拦截：路径片段不存在（{}）", rel.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "安全护栏拦截：检测到路径中间或目标为符号链接（{}）",
                rel.display()
            ));
        }
    }
    Ok(())
}
