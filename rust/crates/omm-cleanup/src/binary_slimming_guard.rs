//! 应用瘦身执行期的路径边界安全校验、资源标识白名单解析与同卷备份回滚原语。

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use omm_domain::{MacOsSafetyGuard, SafetyGuard};
use omm_scanner::inspect_fat_binary;

use crate::binary_slimming_lang::{
    build_preserved_language_set, is_language_preserved, is_safe_bundle_relative_path,
    is_valid_lproj_dirname,
};

const MAX_SLIMMING_ENTRIES: usize = 128; // 单次清理请求允许处理的最大语言包或二进制文件数
const BACKUP_DIR_MODE: u32 = 0o700; // 临时同卷备份目录的私有权限掩码
const LPROJ_RESOURCE_PREFIX: &str = "lproj:"; // 语言包清理资源标识前缀
const THIN_RESOURCE_PREFIX: &str = "thin:"; // 通用二进制瘦身资源标识前缀
const PROTECTED_SYSTEM_PREFIXES: &[&str] = &[
    // 执行期强制二次拦截的系统应用目录前缀
    "/system/",
    "/library/apple/",
    "/usr/",
];

/// 托管单个瘦身事务的同卷临时备份目录与原签名备份状态。
pub(crate) struct SlimmingBackupSession {
    pub(crate) backup_root: PathBuf,
    had_code_signature: bool,
}

impl SlimmingBackupSession {
    /// 优先在应用包同卷父目录创建私有临时备份目录，不可写时回退至系统临时目录。
    pub(crate) fn create(canonical_app: &Path) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir_name = format!(".ohmymac-slimming-backup-{}-{nanos}", std::process::id());
        let backup_root = create_private_backup_dir(canonical_app, &dir_name)?;

        let sig_dir = canonical_app.join("Contents/_CodeSignature");
        let had_code_signature = sig_dir.is_dir() && !sig_dir.is_symlink();
        if had_code_signature
            && let Err(err) = copy_dir_recursive(&sig_dir, &backup_root.join("_CodeSignature"))
        {
            let _ = fs::remove_dir_all(&backup_root);
            return Err(format!("无法备份应用原始代码签名目录：{err}"));
        }

        Ok(Self {
            backup_root,
            had_code_signature,
        })
    }

    /// 将应用包内的 _CodeSignature 目录恢复至修改前的原始状态。
    pub(crate) fn restore_code_signature(&self, canonical_app: &Path) {
        let sig_dir = canonical_app.join("Contents/_CodeSignature");
        if sig_dir.exists() || sig_dir.is_symlink() {
            let _ = fs::remove_dir_all(&sig_dir);
        }
        if self.had_code_signature {
            let backup_sig = self.backup_root.join("_CodeSignature");
            if backup_sig.is_dir() {
                let _ = move_or_copy_dir(&backup_sig, &sig_dir);
            }
        }
    }

    /// 清理临时备份目录及其全部暂存文件。
    pub(crate) fn cleanup(self) {
        let _ = fs::remove_dir_all(&self.backup_root);
    }
}

/// 严格校验目标路径为非符号链接、非系统且通过安全守卫的规范 .app 应用包。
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
    let contents = canonical.join("Contents");
    let contents_meta = fs::symlink_metadata(&contents)
        .map_err(|_| "安全护栏拦截：目标应用缺少有效的 Contents 目录".to_string())?;
    if contents_meta.file_type().is_symlink() || !contents_meta.is_dir() {
        return Err("安全护栏拦截：应用 Contents 目录不得为符号链接".to_string());
    }
    Ok(canonical)
}

/// 严格解析并白名单校验冗余语言包资源标识，防止路径穿越与基础语言误删。
pub fn parse_lproj_resource_id(
    resource_id: &str,
    system_preferred_languages: &[String],
) -> Result<Vec<String>, String> {
    let Some(rest) = resource_id.strip_prefix(LPROJ_RESOURCE_PREFIX) else {
        return Err("安全护栏拦截：语言包清理请求缺少合法 lproj: 资源标识前缀".to_string());
    };
    let preserved = build_preserved_language_set(system_preferred_languages, &[]);
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    for token in rest.split(',') {
        let name = token.trim();
        if !is_valid_lproj_dirname(name) {
            return Err(format!("安全护栏拦截：检测到非法的语言包目录名（{name}）"));
        }
        if is_language_preserved(name, &preserved) {
            return Err(format!(
                "安全护栏拦截：禁止删除基础或系统首选语言包（{name}）"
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

/// 校验每个待移除语言包均为应用 Contents/Resources 下的真实非符号链接直接子目录。
pub(crate) fn validate_lproj_targets(
    canonical_app: &Path,
    lproj_names: &[String],
) -> Result<(PathBuf, Vec<(String, PathBuf)>), String> {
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

    let mut targets = Vec::with_capacity(lproj_names.len());
    for name in lproj_names {
        let candidate = canon_resources.join(name);
        let meta = fs::symlink_metadata(&candidate)
            .map_err(|_| format!("安全护栏拦截：目标语言包不存在（{name}）"))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "安全护栏拦截：拒绝操作符号链接或非目录语言包（{name}）"
            ));
        }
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
    Ok((canon_resources, targets))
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

/// 逐项校验待瘦身二进制文件沿途无符号链接、严格位于应用包内且确为可瘦身通用二进制。
pub(crate) fn validate_universal_targets(
    canonical_app: &Path,
    rel_paths: &[String],
    host_arch: &str,
) -> Result<Vec<(PathBuf, u64)>, String> {
    let canon_contents = fs::canonicalize(canonical_app.join("Contents"))
        .map_err(|err| format!("安全护栏拦截：无法规范化 Contents 目录（{err}）"))?;
    let mut targets = Vec::with_capacity(rel_paths.len());

    for rel in rel_paths {
        verify_no_symlink_components(canonical_app, Path::new(rel))?;
        let full = canonical_app.join(rel);
        let meta = fs::symlink_metadata(&full)
            .map_err(|_| format!("安全护栏拦截：目标二进制文件不存在（{rel}）"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "安全护栏拦截：拒绝裁剪符号链接或非普通文件（{rel}）"
            ));
        }
        let canon = fs::canonicalize(&full)
            .map_err(|err| format!("安全护栏拦截：无法规范化目标二进制路径（{err}）"))?;
        if !canon.starts_with(&canon_contents) {
            return Err(format!(
                "安全护栏拦截：二进制路径逃逸出应用 Contents 边界（{rel}）"
            ));
        }
        if let Err(err) = MacOsSafetyGuard.validate_removable(&canon) {
            return Err(format!("安全护栏拦截：{err}"));
        }
        let info = inspect_fat_binary(&canon, host_arch)
            .filter(omm_scanner::FatBinaryInspection::is_thinnable_for_host)
            .ok_or_else(|| {
                format!("安全护栏拦截：文件并非可裁剪至 {host_arch} 的通用二进制（{rel}）")
            })?;
        targets.push((canon, info.file_size));
    }
    Ok(targets)
}

/// 回滚已移动的全部语言包目录及原始代码签名目录并清理备份。
pub(crate) fn rollback_lprojs(
    moved: &[(PathBuf, PathBuf)],
    backup: SlimmingBackupSession,
    canonical_app: &Path,
) {
    for (orig_path, backup_path) in moved.iter().rev() {
        if backup_path.exists() {
            let _ = move_or_copy_dir(backup_path, orig_path);
        }
    }
    backup.restore_code_signature(canonical_app);
    backup.cleanup();
}

/// 回滚已替换的全部二进制文件及原始代码签名目录并清理备份。
pub(crate) fn rollback_binaries(
    replaced: &[(PathBuf, PathBuf)],
    backup: SlimmingBackupSession,
    canonical_app: &Path,
) {
    for (orig_path, backup_file) in replaced.iter().rev() {
        if backup_file.is_file() {
            let _ = atomic_replace_file(backup_file, orig_path);
        }
    }
    backup.restore_code_signature(canonical_app);
    backup.cleanup();
}

/// 优先同卷原子重命名移动目录，跨卷时回退至递归复制加原目录清理。
pub(crate) fn move_or_copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    copy_dir_recursive(src, dst)?;
    fs::remove_dir_all(src)
}

/// 优先同卷原子重命名替换目标文件，跨卷时经由目标同目录临时文件原子切换。
pub(crate) fn atomic_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    let parent = dst.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent directory")
    })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging = parent.join(format!(".ohmymac-thin-{}-{nanos}.tmp", std::process::id()));
    let copy_res = fs::copy(src, &staging);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&staging);
        return Err(err);
    }
    if let Ok(meta) = fs::metadata(src) {
        let _ = fs::set_permissions(&staging, meta.permissions());
    }
    if let Err(err) = fs::rename(&staging, dst) {
        let _ = fs::remove_file(&staging);
        return Err(err);
    }
    let _ = fs::remove_file(src);
    Ok(())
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

/// 递归复制普通目录树与文件权限且拒绝跟随符号链接。
fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    if let Ok(meta) = fs::symlink_metadata(src) {
        let _ = fs::set_permissions(dst, meta.permissions());
    }
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let child_src = entry.path();
        let child_dst = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&child_src)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_dir_recursive(&child_src, &child_dst)?;
        } else if meta.is_file() {
            fs::copy(&child_src, &child_dst)?;
            let _ = fs::set_permissions(&child_dst, meta.permissions());
        }
    }
    Ok(())
}

/// 优先在应用同卷父目录创建 0700 临时备份目录，不可写时回退至系统临时目录。
fn create_private_backup_dir(canonical_app: &Path, dir_name: &str) -> Result<PathBuf, String> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(BACKUP_DIR_MODE);
    if let Some(parent) = canonical_app.parent() {
        let sibling = parent.join(dir_name);
        if builder.create(&sibling).is_ok() {
            return Ok(sibling);
        }
    }
    let fallback = std::env::temp_dir().join(dir_name);
    builder
        .create(&fallback)
        .map_err(|err| format!("无法创建临时备份目录：{err}"))?;
    Ok(fallback)
}
