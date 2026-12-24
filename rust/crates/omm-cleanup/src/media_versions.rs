//! 扫描照片图库可重建衍生缓存与系统文档历史版本只读空间提示。

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use omm_domain::{
    CleanupActionKind, CleanupCategory, CleanupConfig, CleanupItem, CleanupRiskLevel,
    MacOsSafetyGuard, SafetyGuard,
};
use omm_scanner::{calculate_path_size_bytes, days_since, mtime_epoch_secs, now_epoch_secs};

const MIN_MEDIA_CACHE_BYTES: u64 = 20 * 1_048_576; // 照片与媒体缓存纳入扫描的最小体积阈值
const MIN_DOC_REVISIONS_BYTES: u64 = 50 * 1_048_576; // 系统文档历史版本提醒触发的最小体积阈值
const PHOTOS_FDA_RESOURCE_ID: &str = "media:photos_fda_required"; // 照片图库缺乏完全磁盘访问权限提示的资源标识
const DOC_REVISIONS_RESOURCE_ID: &str = "advisory:document_revisions"; // 系统文档历史版本提示的资源标识

const PHOTOS_FORBIDDEN_COMPONENTS: &[&str] = &[
    // 照片图库绝对禁止触碰的原片与核心数据库目录段
    "originals",
    "masters",
    "database",
    "scopes",
    "cpl",
];

/// 描述照片图库内部允许扫描的单个可重建衍生缓存目录规则。
struct PhotosCacheRule {
    id: &'static str,
    rel_path: &'static str,
    title: &'static str,
    reason: &'static str,
}

const PHOTOS_REBUILDABLE_CACHE_RULES: &[PhotosCacheRule] = &[
    // 照片图库白名单内的可重建衍生缓存目录列表
    PhotosCacheRule {
        id: "photos_resources_caches",
        rel_path: "resources/caches",
        title: "照片图库缩略图与渲染缓存",
        reason: "仅包含照片图库可重建缩略图缓存（严格排除 originals/masters 原片与 database），关闭「照片」应用后可按需清理",
    },
    PhotosCacheRule {
        id: "photos_analysis_caches",
        rel_path: "private/com.apple.photoanalysisd/caches",
        title: "照片分析引擎临时缓存",
        reason: "照片图库后台分析引擎的可重建临时缓存，不影响任何原片与相册数据",
    },
    PhotosCacheRule {
        id: "photos_libraryd_caches",
        rel_path: "private/com.apple.photolibraryd/caches",
        title: "照片图库守护进程缓存",
        reason: "照片图库后台服务的临时缓存目录，不影响任何用户照片原片与数据库",
    },
];

/// 封装照片缓存与文档版本扫描产出的清理项和权限告警列表。
#[derive(Debug, Default)]
pub struct MediaVersionsScanOutput {
    pub items: Vec<CleanupItem>,
    pub warnings: Vec<String>,
}

/// 扫描当前用户的照片可重建缓存与系统文档历史版本提示。
pub fn scan_media_and_versions(config: &CleanupConfig) -> MediaVersionsScanOutput {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return MediaVersionsScanOutput::default();
    };
    let doc_roots = [
        PathBuf::from("/.DocumentRevisions-V100"),
        PathBuf::from("/System/Volumes/Data/.DocumentRevisions-V100"),
    ];
    scan_media_and_versions_in(
        &home,
        &doc_roots,
        config,
        MIN_MEDIA_CACHE_BYTES,
        MIN_DOC_REVISIONS_BYTES,
    )
}

/// 在显式主目录、文档版本目录与阈值下扫描照片衍生缓存和媒体只读提示。
pub fn scan_media_and_versions_in(
    home: &Path,
    doc_revision_roots: &[PathBuf],
    config: &CleanupConfig,
    min_media_bytes: u64,
    min_doc_rev_bytes: u64,
) -> MediaVersionsScanOutput {
    let now = now_epoch_secs();
    let mut output = scan_photos_rebuildable_caches(home, config, min_media_bytes, now);
    if let Some(doc_item) =
        scan_document_revisions_advisory(doc_revision_roots, config, min_doc_rev_bytes)
    {
        output.items.push(doc_item);
    }
    output.items.extend(scan_imovie_render_advisories(
        home,
        config,
        min_media_bytes,
        now,
    ));

    output.items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    output
}

/// 扫描照片图库内白名单限定的可重建缓存并严格隔离原片与数据库目录。
fn scan_photos_rebuildable_caches(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> MediaVersionsScanOutput {
    let library_root = home.join("Pictures/Photos Library.photoslibrary");
    let Ok(lib_meta) = fs::symlink_metadata(&library_root) else {
        return MediaVersionsScanOutput::default();
    };
    if lib_meta.file_type().is_symlink() || !lib_meta.is_dir() {
        return MediaVersionsScanOutput::default();
    }

    if let Err(err) = fs::read_dir(&library_root) {
        if err.kind() == ErrorKind::PermissionDenied {
            return build_photos_fda_restricted_output(&library_root, config);
        }
        return MediaVersionsScanOutput::default();
    }

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut reported_fda = false;

    for rule in PHOTOS_REBUILDABLE_CACHE_RULES {
        let candidate = library_root.join(rule.rel_path);
        match inspect_photos_cache_rule(&library_root, &candidate, rule, config, min_bytes, now) {
            PhotosProbeOutcome::Found(item) => items.push(*item),
            PhotosProbeOutcome::PermissionDenied if !reported_fda => {
                reported_fda = true;
                let restricted = build_photos_fda_restricted_output(&library_root, config);
                items.extend(restricted.items);
                warnings.extend(restricted.warnings);
            }
            PhotosProbeOutcome::PermissionDenied | PhotosProbeOutcome::Skipped => {}
        }
    }

    MediaVersionsScanOutput { items, warnings }
}

/// 表示单条照片图库缓存规则的探测结果状态。
enum PhotosProbeOutcome {
    Found(Box<CleanupItem>),
    PermissionDenied,
    Skipped,
}

/// 对单条照片缓存规则执行安全红线校验、权限探测与清理项构建。
fn inspect_photos_cache_rule(
    library_root: &Path,
    candidate: &Path,
    rule: &PhotosCacheRule,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> PhotosProbeOutcome {
    if !is_safe_photos_cache_target(library_root, candidate) {
        return PhotosProbeOutcome::Skipped;
    }
    let path_str = candidate.to_string_lossy().to_string();
    if config.is_ignored(&path_str) {
        return PhotosProbeOutcome::Skipped;
    }
    if let Err(err) = fs::read_dir(candidate) {
        if err.kind() == ErrorKind::PermissionDenied {
            return PhotosProbeOutcome::PermissionDenied;
        }
        return PhotosProbeOutcome::Skipped;
    }
    let size_bytes = calculate_path_size_bytes(candidate);
    if size_bytes < min_bytes {
        return PhotosProbeOutcome::Skipped;
    }
    let mtime = mtime_epoch_secs(candidate);

    PhotosProbeOutcome::Found(Box::new(CleanupItem {
        id: format!("media:{}", rule.id),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "照片可重建缓存".to_string(),
        title: rule.title.to_string(),
        target_path: path_str.clone(),
        resource_id: path_str,
        size_bytes,
        last_modified_epoch_secs: mtime,
        inactive_days: mtime.map(|ts| days_since(ts, now)),
        risk: CleanupRiskLevel::ReviewRequired,
        action: CleanupActionKind::MoveToTrash,
        recommended_selected: false,
        reason: rule.reason.to_string(),
        rebuild_hint: Some(
            "移入废纸篓可撤销；重新打开「照片」应用后会自动重建衍生缓存".to_string(),
        ),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: None,
        metadata_notes: vec![
            "安全红线：绝不触碰 originals/masters 原片与 database 数据库".to_string(),
            format!("子目录：{}", rule.rel_path),
        ],
    }))
}

/// 校验照片图库缓存路径不含符号链接逃逸且绝对不触碰原片或核心数据库。
pub(crate) fn is_safe_photos_cache_target(library_root: &Path, candidate: &Path) -> bool {
    let Ok(rel) = candidate.strip_prefix(library_root) else {
        return false;
    };
    if rel.as_os_str().is_empty() || contains_forbidden_photos_segment(rel) {
        return false;
    }
    let mut cursor = library_root.to_path_buf();
    for component in rel.components() {
        cursor.push(component);
        let Ok(meta) = fs::symlink_metadata(&cursor) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
    }
    let Ok(canon_root) = fs::canonicalize(library_root) else {
        return false;
    };
    let Ok(canon_target) = fs::canonicalize(candidate) else {
        return false;
    };
    let Ok(canon_rel) = canon_target.strip_prefix(&canon_root) else {
        return false;
    };
    if contains_forbidden_photos_segment(canon_rel) {
        return false;
    }
    MacOsSafetyGuard.validate_removable(candidate).is_ok()
}

/// 检查相对路径是否包含任意禁止触碰的照片图库核心目录段。
fn contains_forbidden_photos_segment(rel: &Path) -> bool {
    for component in rel.components() {
        if let Component::Normal(seg) = component {
            let lower = seg.to_string_lossy().to_ascii_lowercase();
            if PHOTOS_FORBIDDEN_COMPONENTS.contains(&lower.as_str()) {
                return true;
            }
        }
    }
    false
}

/// 构造无完全磁盘访问权限读取照片图库时的只读提示与告警记录。
fn build_photos_fda_restricted_output(
    library_root: &Path,
    config: &CleanupConfig,
) -> MediaVersionsScanOutput {
    let root_str = library_root.to_string_lossy().to_string();
    if config.is_ignored(PHOTOS_FDA_RESOURCE_ID) || config.is_ignored(&root_str) {
        return MediaVersionsScanOutput::default();
    }
    let warning = "无权读取照片图库缓存（~/Pictures/Photos Library.photoslibrary），授予「完全磁盘访问权限」后可扫描可重建衍生缓存".to_string();
    let advisory = CleanupItem {
        id: PHOTOS_FDA_RESOURCE_ID.to_string(),
        category: CleanupCategory::SystemAndAppCaches,
        subcategory: "照片可重建缓存".to_string(),
        title: "照片图库受完全磁盘访问权限保护".to_string(),
        target_path: root_str,
        resource_id: PHOTOS_FDA_RESOURCE_ID.to_string(),
        size_bytes: 0,
        last_modified_epoch_secs: None,
        inactive_days: None,
        risk: CleanupRiskLevel::Protected,
        action: CleanupActionKind::AdvisoryOnly,
        recommended_selected: false,
        reason: "macOS 隐私保护阻止读取照片图库缓存目录；授权后仅扫描可重建衍生缓存，绝不触碰原片与数据库".to_string(),
        rebuild_hint: Some("请在「系统设置 › 隐私与安全性 › 完全磁盘访问权限」中启用 OhMyMac".to_string()),
        group_id: None,
        group_title: None,
        is_group_primary: false,
        project_root: None,
        protection_reason: Some("缺少「完全磁盘访问权限」，已安全跳过照片图库".to_string()),
        metadata_notes: vec!["所需权限：完全磁盘访问权限 (FDA)".to_string()],
    };
    MediaVersionsScanOutput {
        items: vec![advisory],
        warnings: vec![warning],
    }
}

/// 以完全只读方式探测 macOS 文档历史版本存储并在可读且超阈值时生成提示项。
fn scan_document_revisions_advisory(
    doc_revision_roots: &[PathBuf],
    config: &CleanupConfig,
    min_bytes: u64,
) -> Option<CleanupItem> {
    if config.is_ignored(DOC_REVISIONS_RESOURCE_ID) {
        return None;
    }
    for root in doc_revision_roots {
        let Ok(meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let path_str = root.to_string_lossy().to_string();
        if config.is_ignored(&path_str) {
            continue;
        }
        if fs::read_dir(root).is_err() {
            continue;
        }
        let size_bytes = calculate_path_size_bytes(root);
        if size_bytes < min_bytes {
            continue;
        }
        return Some(CleanupItem {
            id: DOC_REVISIONS_RESOURCE_ID.to_string(),
            category: CleanupCategory::SystemAndAppCaches,
            subcategory: "文档历史版本".to_string(),
            title: "macOS 文档历史版本存储 (.DocumentRevisions-V100)".to_string(),
            target_path: path_str,
            resource_id: DOC_REVISIONS_RESOURCE_ID.to_string(),
            size_bytes,
            last_modified_epoch_secs: None,
            inactive_days: None,
            risk: CleanupRiskLevel::Protected,
            action: CleanupActionKind::AdvisoryOnly,
            recommended_selected: false,
            reason: "macOS 自动保存的文档历史版本数据库，仅作只读空间提示，请在对应应用「文件 › 复原到」中管理历史版本".to_string(),
            rebuild_hint: Some("受系统完整性保护的文档版本存储，禁止直接删除底层目录".to_string()),
            group_id: None,
            group_title: None,
            is_group_primary: false,
            project_root: None,
            protection_reason: Some("系统受保护文档版本库（只读提示，不执行删除）".to_string()),
            metadata_notes: vec!["类型：只读文档版本空间提示".to_string()],
        });
    }
    None
}

/// 只读探测 iMovie 图库中占用较大的可重建渲染缓存并生成提示项。
fn scan_imovie_render_advisories(
    home: &Path,
    config: &CleanupConfig,
    min_bytes: u64,
    now: i64,
) -> Vec<CleanupItem> {
    let lib_root = home.join("Movies/iMovie Library.imovielibrary");
    let Ok(entries) = fs::read_dir(&lib_root) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in entries.flatten() {
        let render_dir = entry.path().join("Render Files");
        let Ok(meta) = fs::symlink_metadata(&render_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let path_str = render_dir.to_string_lossy().to_string();
        let event_name = entry.file_name().to_string_lossy().to_string();
        let resource_id = format!("advisory:imovie_render:{event_name}");
        if config.is_ignored(&path_str) || config.is_ignored(&resource_id) {
            continue;
        }
        let size_bytes = calculate_path_size_bytes(&render_dir);
        if size_bytes < min_bytes {
            continue;
        }
        let mtime = mtime_epoch_secs(&render_dir);
        items.push(CleanupItem {
            id: format!("advisory:imovie_render:{path_str}"),
            category: CleanupCategory::SystemAndAppCaches,
            subcategory: "媒体渲染缓存提示".to_string(),
            title: format!("iMovie 渲染缓存 · {event_name}"),
            target_path: path_str,
            resource_id,
            size_bytes,
            last_modified_epoch_secs: mtime,
            inactive_days: mtime.map(|ts| days_since(ts, now)),
            risk: CleanupRiskLevel::Protected,
            action: CleanupActionKind::AdvisoryOnly,
            recommended_selected: false,
            reason:
                "iMovie 工程的衍生渲染缓存，建议在 iMovie 设置中点击「删除渲染文件」安全释放空间"
                    .to_string(),
            rebuild_hint: Some(
                "只读提示：通过 iMovie 应用内管理渲染文件可避免破坏工程元数据".to_string(),
            ),
            group_id: None,
            group_title: None,
            is_group_primary: false,
            project_root: None,
            protection_reason: Some("媒体工程内部渲染缓存，建议在 iMovie 设置中清理".to_string()),
            metadata_notes: vec![format!("事件目录：{event_name}")],
        });
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::os::unix::fs::{PermissionsExt, symlink};

    type TestResult = Result<(), Box<dyn Error>>;

    /// 验证照片缓存扫描仅识别白名单可重建缓存且绝对不触碰原片与数据库目录。
    #[test]
    fn photos_scan_includes_rebuildable_caches_and_never_touches_originals_or_database()
    -> TestResult {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let photos_lib = home.join("Pictures/Photos Library.photoslibrary");
        let originals = photos_lib.join("originals");
        let masters = photos_lib.join("masters");
        let database = photos_lib.join("database");
        let caches = photos_lib.join("resources/caches");
        let analysis = photos_lib.join("private/com.apple.photoanalysisd/caches");
        fs::create_dir_all(&originals)?;
        fs::create_dir_all(&masters)?;
        fs::create_dir_all(&database)?;
        fs::create_dir_all(&caches)?;
        fs::create_dir_all(&analysis)?;

        fs::write(originals.join("IMG_0001.HEIC"), vec![1u8; 16_384])?;
        fs::write(masters.join("IMG_0002.JPG"), vec![2u8; 16_384])?;
        fs::write(database.join("Photos.sqlite"), vec![3u8; 16_384])?;
        fs::write(caches.join("thumb.cache"), vec![4u8; 8_192])?;
        fs::write(analysis.join("model.tmp"), vec![5u8; 8_192])?;

        let doc_rev = tmp.path().join("SyntheticDocRevisions");
        fs::create_dir_all(&doc_rev)?;
        fs::write(doc_rev.join("chunk.bin"), vec![6u8; 8_192])?;

        let cfg = CleanupConfig::default_macos();
        let output = scan_media_and_versions_in(&home, &[doc_rev], &cfg, 1024, 1024);
        assert!(output.warnings.is_empty());
        assert_eq!(output.items.len(), 3);

        for item in &output.items {
            assert!(!item.target_path.contains("/originals"));
            assert!(!item.target_path.contains("/masters"));
            assert!(!item.target_path.contains("/database"));
        }

        let cache_items: Vec<&CleanupItem> = output
            .items
            .iter()
            .filter(|i| i.subcategory == "照片可重建缓存")
            .collect();
        assert_eq!(cache_items.len(), 2);
        for item in cache_items {
            assert_eq!(item.risk, CleanupRiskLevel::ReviewRequired);
            assert!(!item.recommended_selected);
            assert_eq!(item.action, CleanupActionKind::MoveToTrash);
        }

        let doc_item = output
            .items
            .iter()
            .find(|i| i.subcategory == "文档历史版本")
            .ok_or("missing document revisions advisory")?;
        assert_eq!(doc_item.action, CleanupActionKind::AdvisoryOnly);
        assert_eq!(doc_item.risk, CleanupRiskLevel::Protected);
        Ok(())
    }

    /// 验证照片缓存目录为指向原片目录的符号链接时被严格拦截。
    #[test]
    fn photos_scan_blocks_symlink_redirect_to_originals() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let photos_lib = home.join("Pictures/Photos Library.photoslibrary");
        let originals = photos_lib.join("originals");
        fs::create_dir_all(&originals)?;
        fs::create_dir_all(photos_lib.join("resources"))?;
        fs::write(originals.join("secret.heic"), vec![9u8; 8_192])?;
        symlink(&originals, photos_lib.join("resources/caches"))?;

        let cfg = CleanupConfig::default_macos();
        let output = scan_media_and_versions_in(&home, &[], &cfg, 1, 1);
        assert!(output.items.is_empty());
        Ok(())
    }

    /// 验证忽略照片权限提示资源标识不会在授权后隐藏真实的可重建缓存目录。
    #[test]
    fn photos_fda_advisory_ignore_suppresses_prompt_without_hiding_real_caches() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let home = fs::canonicalize(tmp.path())?;
        let photos_lib = home.join("Pictures/Photos Library.photoslibrary");
        let caches = photos_lib.join("resources/caches");
        fs::create_dir_all(&caches)?;
        fs::write(caches.join("thumb.cache"), vec![1u8; 4_096])?;
        fs::set_permissions(&photos_lib, fs::Permissions::from_mode(0o000))?;

        let mut ignored_cfg = CleanupConfig::default_macos();
        ignored_cfg
            .ignored_paths
            .push(PHOTOS_FDA_RESOURCE_ID.to_string());
        let suppressed = scan_media_and_versions_in(&home, &[], &ignored_cfg, 1, 1);
        assert!(suppressed.items.is_empty());
        assert!(suppressed.warnings.is_empty());

        fs::set_permissions(&photos_lib, fs::Permissions::from_mode(0o755))?;
        let unlocked = scan_media_and_versions_in(&home, &[], &ignored_cfg, 1, 1);
        assert_eq!(unlocked.items.len(), 1);
        assert_eq!(unlocked.items[0].action, CleanupActionKind::MoveToTrash);
        Ok(())
    }
}
