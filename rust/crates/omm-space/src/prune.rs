//! 提供空间透镜路径合法性校验、面包屑构造与废纸篓移除后的目录树即时剪枝重算能力。

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use omm_domain::{DomainError, SpaceLensBreadcrumb, SpaceLensSessionSummary, SpaceNodeKind};

use crate::tree_index::{NO_NODE, SpaceTreeIndex};

/// 描述一次剪枝移除操作后的最新会话摘要与释放统计。
#[derive(Debug, Clone)]
pub struct PruneOutcome {
    /// 剪枝并重算后的最新会话统计摘要。
    pub summary: SpaceLensSessionSummary,
    /// 本次实际从目录树中剪枝移除的物理字节数。
    pub pruned_bytes: u64,
    /// 本次实际从目录树中剪枝移除的顶层路径数量。
    pub pruned_count: u32,
}

impl SpaceTreeIndex {
    /// 将用户已移入废纸篓的路径列表从内存目录树中剪枝并即时向上重算各级目录与卷占用。
    pub fn prune_paths(&mut self, removed_paths: &[String]) -> Result<PruneOutcome, DomainError> {
        let targets = self.collect_deduped_prune_targets(removed_paths)?;
        let mut pruned_bytes: u64 = 0;
        let mut pruned_app_bytes: u64 = 0;
        let mut pruned_files: u64 = 0;
        let mut pruned_dirs: u64 = 0;
        let mut pruned_count: u32 = 0;

        for idx in targets {
            if self.is_node_removed(idx) || idx == 0 {
                continue;
            }
            let (size_bytes, apparent_bytes, item_count) = self.node_metrics(idx);
            let ancestor_in_app = self.has_app_bundle_ancestor(idx);
            let (sub_files, sub_dirs, sub_app_bytes) =
                self.mark_subtree_removed(idx, ancestor_in_app);
            self.subtract_from_ancestors(idx, size_bytes, apparent_bytes, item_count);

            pruned_bytes = pruned_bytes.saturating_add(size_bytes);
            pruned_app_bytes = pruned_app_bytes.saturating_add(sub_app_bytes);
            pruned_files = pruned_files.saturating_add(sub_files);
            pruned_dirs = pruned_dirs.saturating_add(sub_dirs);
            pruned_count = pruned_count.saturating_add(1);
        }

        self.apply_prune_summary_delta(pruned_bytes, pruned_app_bytes, pruned_files, pruned_dirs);

        Ok(PruneOutcome {
            summary: self.summary().clone(),
            pruned_bytes,
            pruned_count,
        })
    }

    /// 校验、去重并剔除已被祖先覆盖的待剪枝节点索引集合。
    fn collect_deduped_prune_targets(
        &self,
        removed_paths: &[String],
    ) -> Result<Vec<u32>, DomainError> {
        let mut candidates = HashSet::new();
        for raw in removed_paths {
            let path = Path::new(raw);
            validate_clean_absolute_path(path)?;
            let normalized = normalize_clean_path(path);
            if let Some(idx) = self.resolve_node_by_path(&normalized)
                && idx != 0
                && !self.is_node_removed(idx)
            {
                candidates.insert(idx);
            }
        }
        let mut filtered: Vec<u32> = candidates
            .iter()
            .copied()
            .filter(|&idx| !self.has_ancestor_in_set(idx, &candidates))
            .collect();
        filtered.sort_unstable();
        Ok(filtered)
    }

    /// 判断节点是否存在任一祖先已包含于给定待剪枝集合中。
    fn has_ancestor_in_set(&self, node_idx: u32, set: &HashSet<u32>) -> bool {
        let mut parent = self.node_parent(node_idx);
        while parent != NO_NODE {
            if set.contains(&parent) {
                return true;
            }
            parent = self.node_parent(parent);
        }
        false
    }

    /// 判断目标节点是否位于某个外层 `.app` 应用包祖先目录内部。
    fn has_app_bundle_ancestor(&self, node_idx: u32) -> bool {
        let mut parent = self.node_parent(node_idx);
        while parent != NO_NODE {
            if self.node_kind(parent) == SpaceNodeKind::AppBundle {
                return true;
            }
            parent = self.node_parent(parent);
        }
        false
    }

    /// 使用显式栈将目标子树标记为已移除并统计文件数、目录数及不重复计数的顶层应用包字节数。
    fn mark_subtree_removed(&mut self, root_idx: u32, ancestor_in_app: bool) -> (u64, u64, u64) {
        let mut stack = vec![(root_idx, ancestor_in_app)];
        let mut files: u64 = 0;
        let mut dirs: u64 = 0;
        let mut app_bytes: u64 = 0;

        while let Some((idx, inside_app)) = stack.pop() {
            if self.is_node_removed(idx) {
                continue;
            }
            let (kind, size_bytes, first_child) = self.mark_single_node_removed(idx);
            let next_inside_app = inside_app || kind == SpaceNodeKind::AppBundle;
            match kind {
                SpaceNodeKind::File => files = files.saturating_add(1),
                SpaceNodeKind::Directory => {
                    dirs = dirs.saturating_add(1);
                    files = files.saturating_add(self.folded_stats_for_node(idx).file_count);
                }
                SpaceNodeKind::AppBundle => {
                    dirs = dirs.saturating_add(1);
                    files = files.saturating_add(self.folded_stats_for_node(idx).file_count);
                    if !inside_app {
                        app_bytes = app_bytes.saturating_add(size_bytes);
                    }
                }
                SpaceNodeKind::OtherAggregated => {}
            }
            let mut child = first_child;
            while child != NO_NODE {
                stack.push((child, next_inside_app));
                child = self.node_next_sibling(child);
            }
        }
        (files, dirs, app_bytes)
    }
}

/// 校验路径为合法绝对路径且不含空字节或相对目录穿越段。
pub fn validate_clean_absolute_path(path: &Path) -> Result<(), DomainError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(DomainError::InvalidArgument(
            "space lens path must not be empty".to_string(),
        ));
    }
    if raw.contains('\0') {
        return Err(DomainError::InvalidArgument(
            "space lens path must not contain NUL bytes".to_string(),
        ));
    }
    if !path.is_absolute() {
        return Err(DomainError::InvalidArgument(format!(
            "space lens path must be absolute: {raw}"
        )));
    }
    if raw.split('/').any(|seg| seg == "." || seg == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(DomainError::ProtectedPath {
            path: path.to_path_buf(),
            reason: "path traversal (. or ..) is not allowed in space lens".to_string(),
        });
    }
    Ok(())
}

/// 折叠路径中多余的尾部斜杠以生成统一标准绝对路径。
pub(crate) fn normalize_clean_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        PathBuf::from("/")
    } else {
        PathBuf::from(trimmed)
    }
}

/// 构造从扫描根目录延伸至当前浏览目录的有序面包屑导航列表。
pub(crate) fn build_breadcrumbs(root_path: &Path, current_path: &Path) -> Vec<SpaceLensBreadcrumb> {
    let root_name = root_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();
    let mut crumbs = vec![SpaceLensBreadcrumb {
        name: root_name,
        path: root_path.to_string_lossy().to_string(),
    }];

    let Ok(rel) = current_path.strip_prefix(root_path) else {
        return crumbs;
    };
    let mut cursor = root_path.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cursor.push(seg);
        crumbs.push(SpaceLensBreadcrumb {
            name: seg.to_string_lossy().to_string(),
            path: cursor.to_string_lossy().to_string(),
        });
    }
    crumbs
}
