//! 面向 Swift 宿主暴露的空间透镜目录树节点、卷空间构成与单层视图 FFI 模型定义。

/// 跨 FFI 传输的空间透镜节点分类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSpaceNodeKind {
    Directory,
    File,
    AppBundle,
    OtherAggregated,
}

/// 跨 FFI 传输的空间透镜单个目录树节点记录。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiSpaceLensNode {
    pub id: String,
    pub name: String,
    pub path: String,
    pub parent_path: Option<String>,
    pub kind: FfiSpaceNodeKind,
    pub size_bytes: u64,
    pub apparent_size_bytes: u64,
    pub item_count: u64,
    pub share_of_parent: f64,
    pub is_protected: bool,
    pub protection_reason: Option<String>,
    pub is_restricted: bool,
    pub has_children: bool,
    pub modified_epoch_secs: Option<i64>,
}

/// 跨 FFI 传输的目标磁盘卷空间构成统计记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSpaceVolumeBreakdown {
    pub volume_path: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub purgeable_bytes: u64,
    pub user_bytes: u64,
    pub apps_bytes: u64,
    pub system_bytes: u64,
}

/// 跨 FFI 传输的空间透镜扫描会话汇总记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSpaceLensSessionSummary {
    pub session_id: String,
    pub root_path: String,
    pub total_scanned_bytes: u64,
    pub total_files: u64,
    pub total_directories: u64,
    pub restricted_dir_count: u32,
    pub hardlink_dedup_count: u64,
    pub duration_ms: u64,
    pub volume_breakdown: FfiSpaceVolumeBreakdown,
    pub scanned_at_epoch_secs: i64,
}

/// 跨 FFI 传输的空间透镜面包屑导航条目记录。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSpaceLensBreadcrumb {
    pub name: String,
    pub path: String,
}

/// 跨 FFI 传输的空间透镜单层 Top-N 懒加载视图记录。
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiSpaceLensLevelView {
    pub session_id: String,
    pub current_path: String,
    pub parent_path: Option<String>,
    pub breadcrumbs: Vec<FfiSpaceLensBreadcrumb>,
    pub total_bytes: u64,
    pub nodes: Vec<FfiSpaceLensNode>,
}
