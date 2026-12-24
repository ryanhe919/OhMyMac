//! 空间透镜领域模型与跨语言 FFI 传输模型之间的转换实现。

use omm_domain::{
    SpaceLensBreadcrumb, SpaceLensLevelView, SpaceLensNode, SpaceLensSessionSummary, SpaceNodeKind,
    SpaceVolumeBreakdown,
};

use crate::models_space_lens::{
    FfiSpaceLensBreadcrumb, FfiSpaceLensLevelView, FfiSpaceLensNode, FfiSpaceLensSessionSummary,
    FfiSpaceNodeKind, FfiSpaceVolumeBreakdown,
};

impl From<SpaceNodeKind> for FfiSpaceNodeKind {
    /// 将领域空间节点分类枚举转换为 FFI 枚举。
    fn from(value: SpaceNodeKind) -> Self {
        match value {
            SpaceNodeKind::Directory => Self::Directory,
            SpaceNodeKind::File => Self::File,
            SpaceNodeKind::AppBundle => Self::AppBundle,
            SpaceNodeKind::OtherAggregated => Self::OtherAggregated,
        }
    }
}

impl From<SpaceLensNode> for FfiSpaceLensNode {
    /// 将领域空间透镜节点转换为 FFI 节点记录。
    fn from(value: SpaceLensNode) -> Self {
        Self {
            id: value.id,
            name: value.name,
            path: value.path,
            parent_path: value.parent_path,
            kind: value.kind.into(),
            size_bytes: value.size_bytes,
            apparent_size_bytes: value.apparent_size_bytes,
            item_count: value.item_count,
            share_of_parent: value.share_of_parent,
            is_protected: value.is_protected,
            protection_reason: value.protection_reason,
            is_restricted: value.is_restricted,
            has_children: value.has_children,
            modified_epoch_secs: value.modified_epoch_secs,
        }
    }
}

impl From<SpaceVolumeBreakdown> for FfiSpaceVolumeBreakdown {
    /// 将领域卷空间构成统计转换为 FFI 记录。
    fn from(value: SpaceVolumeBreakdown) -> Self {
        Self {
            volume_path: value.volume_path,
            total_bytes: value.total_bytes,
            used_bytes: value.used_bytes,
            available_bytes: value.available_bytes,
            purgeable_bytes: value.purgeable_bytes,
            user_bytes: value.user_bytes,
            apps_bytes: value.apps_bytes,
            system_bytes: value.system_bytes,
        }
    }
}

impl From<SpaceLensSessionSummary> for FfiSpaceLensSessionSummary {
    /// 将领域空间透镜扫描会话摘要转换为 FFI 记录。
    fn from(value: SpaceLensSessionSummary) -> Self {
        Self {
            session_id: value.session_id,
            root_path: value.root_path,
            total_scanned_bytes: value.total_scanned_bytes,
            total_files: value.total_files,
            total_directories: value.total_directories,
            restricted_dir_count: value.restricted_dir_count,
            hardlink_dedup_count: value.hardlink_dedup_count,
            duration_ms: value.duration_ms,
            volume_breakdown: value.volume_breakdown.into(),
            scanned_at_epoch_secs: value.scanned_at_epoch_secs,
        }
    }
}

impl From<SpaceLensBreadcrumb> for FfiSpaceLensBreadcrumb {
    /// 将领域面包屑条目转换为 FFI 记录。
    fn from(value: SpaceLensBreadcrumb) -> Self {
        Self {
            name: value.name,
            path: value.path,
        }
    }
}

impl From<SpaceLensLevelView> for FfiSpaceLensLevelView {
    /// 将领域空间透镜单层视图转换为 FFI 记录。
    fn from(value: SpaceLensLevelView) -> Self {
        Self {
            session_id: value.session_id,
            current_path: value.current_path,
            parent_path: value.parent_path,
            breadcrumbs: value.breadcrumbs.into_iter().map(Into::into).collect(),
            total_bytes: value.total_bytes,
            nodes: value.nodes.into_iter().map(Into::into).collect(),
        }
    }
}
