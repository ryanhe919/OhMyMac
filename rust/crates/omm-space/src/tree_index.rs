//! 提供紧凑连续数组（Arena）目录树索引、单层 Top-N 懒加载查询与移入废纸篓后的即时剪枝能力。

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use omm_domain::{
    DomainError, MacOsSafetyGuard, SafetyGuard, SpaceLensBreadcrumb, SpaceLensLevelView,
    SpaceLensNode, SpaceLensSessionSummary, SpaceNodeKind,
};

pub const DEFAULT_LEVEL_LIMIT: usize = 40; // 单层懒加载默认返回的最大子节点数
pub const MAX_LEVEL_LIMIT: usize = 200; // 单层懒加载允许返回的最大子节点上限
const NO_NODE: u32 = u32::MAX; // 缺失父级或兄弟节点时的哨兵索引值

/// 表示并行扫描阶段产出的临时子树节点结构，随后将扁平化写入紧凑连续数组。
#[derive(Debug)]
pub(crate) struct RawSubtree {
    pub(crate) name: Box<str>,
    pub(crate) kind: SpaceNodeKind,
    pub(crate) size_bytes: u64,
    pub(crate) apparent_size_bytes: u64,
    pub(crate) item_count: u64,
    pub(crate) is_restricted: bool,
    pub(crate) modified_epoch_secs: Option<i64>,
    pub(crate) children: Vec<RawSubtree>,
}

/// 存储于连续内存数组中的单个目录树索引槽位。
#[derive(Debug)]
struct IndexedNode {
    parent: u32,
    first_child: u32,
    next_sibling: u32,
    name: Box<str>,
    kind: SpaceNodeKind,
    size_bytes: u64,
    apparent_size_bytes: u64,
    item_count: u64,
    modified_epoch_secs: Option<i64>,
    is_restricted: bool,
    removed: bool,
}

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

/// 持有扁平连续数组目录树索引与会话摘要的空间透镜核心数据结构。
#[derive(Debug)]
pub struct SpaceTreeIndex {
    session_id: String,
    root_path: PathBuf,
    nodes: Vec<IndexedNode>,
    summary: SpaceLensSessionSummary,
}

impl SpaceTreeIndex {
    /// 将扫描产出的临时子树迭代扁平化为紧凑连续数组目录树索引。
    pub(crate) fn from_raw_tree(
        root_path: PathBuf,
        raw_root: RawSubtree,
        summary: SpaceLensSessionSummary,
    ) -> Self {
        let estimated = (summary.total_files + summary.total_directories + 1) as usize;
        let mut nodes = Vec::with_capacity(estimated.min(2_000_000));
        let root_idx = push_indexed_node(&mut nodes, NO_NODE, &raw_root);
        let mut stack: Vec<(u32, Vec<RawSubtree>)> = vec![(root_idx, raw_root.children)];

        while let Some((parent_idx, children)) = stack.pop() {
            let mut prev_sibling = NO_NODE;
            for child in children {
                let child_idx = push_indexed_node(&mut nodes, parent_idx, &child);
                if prev_sibling == NO_NODE {
                    nodes[parent_idx as usize].first_child = child_idx;
                } else {
                    nodes[prev_sibling as usize].next_sibling = child_idx;
                }
                prev_sibling = child_idx;
                if !child.children.is_empty() {
                    stack.push((child_idx, child.children));
                }
            }
        }

        Self {
            session_id: summary.session_id.clone(),
            root_path,
            nodes,
            summary,
        }
    }

    /// 返回当前目录树索引对应的扫描会话标识。
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// 返回当前目录树索引规范化后的扫描根目录路径。
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// 返回当前目录树索引维护的会话统计摘要。
    pub fn summary(&self) -> &SpaceLensSessionSummary {
        &self.summary
    }

    /// 返回连续数组索引中保存的节点总数。
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// 按目标目录路径懒加载单层 Top-N 子节点与面包屑链，并在超出上限时生成聚合尾部节点。
    pub fn query_level(
        &self,
        target_path: &Path,
        limit: usize,
    ) -> Result<SpaceLensLevelView, DomainError> {
        validate_clean_absolute_path(target_path)?;
        let normalized_target = normalize_clean_path(target_path);
        let node_idx = self
            .resolve_node_by_path(&normalized_target)
            .ok_or_else(|| {
                DomainError::InvalidArgument(format!(
                    "path is outside active space lens session or does not exist: {}",
                    normalized_target.display()
                ))
            })?;
        let current = &self.nodes[node_idx as usize];
        if current.removed {
            return Err(DomainError::InvalidArgument(format!(
                "path has already been removed from session: {}",
                normalized_target.display()
            )));
        }

        let effective_limit = clamp_level_limit(limit);
        let mut active_children = self.collect_active_children(node_idx);
        active_children.sort_by(|&a, &b| {
            let na = &self.nodes[a as usize];
            let nb = &self.nodes[b as usize];
            nb.size_bytes
                .cmp(&na.size_bytes)
                .then_with(|| na.name.cmp(&nb.name))
        });

        let total_bytes = current.size_bytes;
        let current_path_str = normalized_target.to_string_lossy().to_string();
        let parent_path = if node_idx == 0 {
            None
        } else {
            normalized_target
                .parent()
                .map(|p| p.to_string_lossy().to_string())
        };
        let breadcrumbs = build_breadcrumbs(&self.root_path, &normalized_target);
        let nodes = self.materialize_level_nodes(
            &current_path_str,
            &normalized_target,
            &active_children,
            effective_limit,
            total_bytes,
        );

        Ok(SpaceLensLevelView {
            session_id: self.session_id.clone(),
            current_path: current_path_str,
            parent_path,
            breadcrumbs,
            total_bytes,
            nodes,
        })
    }

    /// 将用户已移入废纸篓的路径列表从内存目录树中剪枝并即时向上重算各级目录与卷占用。
    pub fn prune_paths(&mut self, removed_paths: &[String]) -> Result<PruneOutcome, DomainError> {
        let targets = self.collect_deduped_prune_targets(removed_paths)?;
        let mut pruned_bytes: u64 = 0;
        let mut pruned_app_bytes: u64 = 0;
        let mut pruned_files: u64 = 0;
        let mut pruned_dirs: u64 = 0;
        let mut pruned_count: u32 = 0;

        for idx in targets {
            if self.nodes[idx as usize].removed || idx == 0 {
                continue;
            }
            let size_bytes = self.nodes[idx as usize].size_bytes;
            let apparent_bytes = self.nodes[idx as usize].apparent_size_bytes;
            let item_count = self.nodes[idx as usize].item_count;
            let is_app = self.nodes[idx as usize].kind == SpaceNodeKind::AppBundle;

            let (sub_files, sub_dirs, sub_app_bytes) = self.mark_subtree_removed(idx);
            self.subtract_from_ancestors(idx, size_bytes, apparent_bytes, item_count);

            pruned_bytes = pruned_bytes.saturating_add(size_bytes);
            pruned_app_bytes =
                pruned_app_bytes.saturating_add(if is_app { size_bytes } else { sub_app_bytes });
            pruned_files = pruned_files.saturating_add(sub_files);
            pruned_dirs = pruned_dirs.saturating_add(sub_dirs);
            pruned_count = pruned_count.saturating_add(1);
        }

        self.apply_prune_summary_delta(pruned_bytes, pruned_app_bytes, pruned_files, pruned_dirs);

        Ok(PruneOutcome {
            summary: self.summary.clone(),
            pruned_bytes,
            pruned_count,
        })
    }

    /// 收集单层全部未被剪枝的直接子节点索引。
    fn collect_active_children(&self, parent_idx: u32) -> Vec<u32> {
        let mut children = Vec::new();
        let mut cursor = self.nodes[parent_idx as usize].first_child;
        while cursor != NO_NODE {
            let node = &self.nodes[cursor as usize];
            if !node.removed {
                children.push(cursor);
            }
            cursor = node.next_sibling;
        }
        children
    }

    /// 将排序后的直接子节点列表实例化为 Top-N 领域节点与可选尾部聚合节点。
    fn materialize_level_nodes(
        &self,
        current_path_str: &str,
        current_path: &Path,
        sorted_children: &[u32],
        limit: usize,
        total_bytes: u64,
    ) -> Vec<SpaceLensNode> {
        let guard = MacOsSafetyGuard;
        let visible_count = sorted_children.len().min(limit);
        let mut out = Vec::with_capacity(visible_count + 1);

        for &child_idx in &sorted_children[..visible_count] {
            let child = &self.nodes[child_idx as usize];
            let child_path = current_path.join(child.name.as_ref());
            let child_path_str = child_path.to_string_lossy().to_string();
            let (is_protected, protection_reason) = evaluate_node_protection(&guard, &child_path);
            let has_children = self.has_active_children(child_idx);
            let share = compute_share(child.size_bytes, total_bytes);

            out.push(SpaceLensNode {
                id: format!("node:{child_path_str}"),
                name: child.name.to_string(),
                path: child_path_str,
                parent_path: Some(current_path_str.to_string()),
                kind: child.kind,
                size_bytes: child.size_bytes,
                apparent_size_bytes: child.apparent_size_bytes,
                item_count: child.item_count,
                share_of_parent: share,
                is_protected,
                protection_reason,
                is_restricted: child.is_restricted,
                has_children,
                modified_epoch_secs: child.modified_epoch_secs,
            });
        }

        if sorted_children.len() > visible_count {
            out.push(self.build_other_aggregated_node(
                current_path_str,
                &sorted_children[visible_count..],
                total_bytes,
            ));
        }
        out
    }

    /// 将超出单层展示上限的尾部子节点汇总为“其他较小项目”虚拟聚合节点。
    fn build_other_aggregated_node(
        &self,
        current_path_str: &str,
        tail_indices: &[u32],
        total_bytes: u64,
    ) -> SpaceLensNode {
        let mut tail_size: u64 = 0;
        let mut tail_apparent: u64 = 0;
        let mut any_restricted = false;
        for &idx in tail_indices {
            let node = &self.nodes[idx as usize];
            tail_size = tail_size.saturating_add(node.size_bytes);
            tail_apparent = tail_apparent.saturating_add(node.apparent_size_bytes);
            any_restricted |= node.is_restricted;
        }
        let tail_count = tail_indices.len() as u64;
        SpaceLensNode {
            id: format!("other:{current_path_str}"),
            name: format!("Other ({tail_count} items)"),
            path: current_path_str.to_string(),
            parent_path: Some(current_path_str.to_string()),
            kind: SpaceNodeKind::OtherAggregated,
            size_bytes: tail_size,
            apparent_size_bytes: tail_apparent,
            item_count: tail_count,
            share_of_parent: compute_share(tail_size, total_bytes),
            is_protected: false,
            protection_reason: None,
            is_restricted: any_restricted,
            has_children: false,
            modified_epoch_secs: None,
        }
    }

    /// 判断目标节点是否至少包含一个未被移除的直接子节点。
    fn has_active_children(&self, node_idx: u32) -> bool {
        let mut cursor = self.nodes[node_idx as usize].first_child;
        while cursor != NO_NODE {
            let child = &self.nodes[cursor as usize];
            if !child.removed {
                return true;
            }
            cursor = child.next_sibling;
        }
        false
    }

    /// 通过从会话根目录逐段匹配路径分量定位节点索引。
    fn resolve_node_by_path(&self, target_path: &Path) -> Option<u32> {
        let rel = target_path.strip_prefix(&self.root_path).ok()?;
        let mut cursor: u32 = 0;
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                continue;
            };
            let seg_str = seg.to_string_lossy();
            cursor = self.find_child_by_name(cursor, &seg_str)?;
        }
        Some(cursor)
    }

    /// 在指定父节点的兄弟链表中按名称查找直接子节点索引。
    fn find_child_by_name(&self, parent_idx: u32, name: &str) -> Option<u32> {
        let mut cursor = self.nodes[parent_idx as usize].first_child;
        while cursor != NO_NODE {
            let child = &self.nodes[cursor as usize];
            if child.name.as_ref() == name {
                return Some(cursor);
            }
            cursor = child.next_sibling;
        }
        None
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
                && !self.nodes[idx as usize].removed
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
        let mut parent = self.nodes[node_idx as usize].parent;
        while parent != NO_NODE {
            if set.contains(&parent) {
                return true;
            }
            parent = self.nodes[parent as usize].parent;
        }
        false
    }

    /// 使用显式栈将目标子树标记为已移除并统计受影响的文件数、目录数与应用包字节数。
    fn mark_subtree_removed(&mut self, root_idx: u32) -> (u64, u64, u64) {
        let mut stack = vec![root_idx];
        let mut files: u64 = 0;
        let mut dirs: u64 = 0;
        let mut app_bytes: u64 = 0;

        while let Some(idx) = stack.pop() {
            let node = &mut self.nodes[idx as usize];
            if node.removed {
                continue;
            }
            node.removed = true;
            match node.kind {
                SpaceNodeKind::File => files = files.saturating_add(1),
                SpaceNodeKind::Directory => dirs = dirs.saturating_add(1),
                SpaceNodeKind::AppBundle => {
                    dirs = dirs.saturating_add(1);
                    app_bytes = app_bytes.saturating_add(node.size_bytes);
                }
                SpaceNodeKind::OtherAggregated => {}
            }
            let mut child = node.first_child;
            while child != NO_NODE {
                stack.push(child);
                child = self.nodes[child as usize].next_sibling;
            }
        }
        (files, dirs, app_bytes)
    }

    /// 沿父指针链向上扣减被剪枝节点的物理占用、逻辑大小与条目数。
    fn subtract_from_ancestors(
        &mut self,
        node_idx: u32,
        size_bytes: u64,
        apparent_bytes: u64,
        item_count: u64,
    ) {
        let mut parent = self.nodes[node_idx as usize].parent;
        while parent != NO_NODE {
            let ancestor = &mut self.nodes[parent as usize];
            ancestor.size_bytes = ancestor.size_bytes.saturating_sub(size_bytes);
            ancestor.apparent_size_bytes =
                ancestor.apparent_size_bytes.saturating_sub(apparent_bytes);
            ancestor.item_count = ancestor.item_count.saturating_sub(item_count);
            parent = ancestor.parent;
        }
    }

    /// 将剪枝扣减量同步回写至会话总统计与卷空间构成摘要。
    fn apply_prune_summary_delta(
        &mut self,
        pruned_bytes: u64,
        pruned_app_bytes: u64,
        pruned_files: u64,
        pruned_dirs: u64,
    ) {
        self.summary.total_scanned_bytes = self
            .summary
            .total_scanned_bytes
            .saturating_sub(pruned_bytes);
        self.summary.total_files = self.summary.total_files.saturating_sub(pruned_files);
        self.summary.total_directories = self.summary.total_directories.saturating_sub(pruned_dirs);

        let breakdown = &mut self.summary.volume_breakdown;
        let reclaimed_used = pruned_bytes.min(breakdown.used_bytes);
        breakdown.used_bytes = breakdown.used_bytes.saturating_sub(reclaimed_used);
        breakdown.available_bytes = breakdown
            .available_bytes
            .saturating_add(reclaimed_used)
            .min(breakdown.total_bytes);
        let app_delta = pruned_app_bytes.min(breakdown.apps_bytes);
        breakdown.apps_bytes = breakdown.apps_bytes.saturating_sub(app_delta);
        let non_app_delta = reclaimed_used.saturating_sub(app_delta);
        let user_delta = non_app_delta.min(breakdown.user_bytes);
        breakdown.user_bytes = breakdown.user_bytes.saturating_sub(user_delta);
        let sys_delta = non_app_delta.saturating_sub(user_delta);
        breakdown.system_bytes = breakdown.system_bytes.saturating_sub(sys_delta);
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
fn normalize_clean_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        PathBuf::from("/")
    } else {
        PathBuf::from(trimmed)
    }
}

/// 将单层节点上限裁剪至允许区间内。
fn clamp_level_limit(limit: usize) -> usize {
    if limit == 0 {
        DEFAULT_LEVEL_LIMIT
    } else {
        limit.min(MAX_LEVEL_LIMIT)
    }
}

/// 计算子节点占父目录总容量的归一化比例。
fn compute_share(size_bytes: u64, total_bytes: u64) -> f64 {
    if total_bytes == 0 {
        0.0
    } else {
        ((size_bytes as f64) / (total_bytes as f64)).clamp(0.0, 1.0)
    }
}

/// 评估目标节点路径是否受系统安全护栏保护并提取只读原因。
fn evaluate_node_protection(guard: &MacOsSafetyGuard, path: &Path) -> (bool, Option<String>) {
    match guard.validate_removable(path) {
        Ok(()) => (false, None),
        Err(DomainError::ProtectedPath { reason, .. }) => (true, Some(reason)),
        Err(err) => (true, Some(err.to_string())),
    }
}

/// 构造从扫描根目录延伸至当前浏览目录的有序面包屑导航列表。
fn build_breadcrumbs(root_path: &Path, current_path: &Path) -> Vec<SpaceLensBreadcrumb> {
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

/// 将单个临时子树节点的标量元数据压入连续索引数组并返回新索引。
fn push_indexed_node(nodes: &mut Vec<IndexedNode>, parent: u32, raw: &RawSubtree) -> u32 {
    let idx = nodes.len() as u32;
    nodes.push(IndexedNode {
        parent,
        first_child: NO_NODE,
        next_sibling: NO_NODE,
        name: raw.name.clone(),
        kind: raw.kind,
        size_bytes: raw.size_bytes,
        apparent_size_bytes: raw.apparent_size_bytes,
        item_count: raw.item_count,
        modified_epoch_secs: raw.modified_epoch_secs,
        is_restricted: raw.is_restricted,
        removed: false,
    });
    idx
}
