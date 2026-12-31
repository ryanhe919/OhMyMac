//! 提供紧凑连续数组（Arena）目录树索引与单层 Top-N 懒加载查询能力。

use std::path::{Component, Path, PathBuf};

use omm_domain::{
    DomainError, MacOsSafetyGuard, SafetyGuard, SpaceLensLevelView, SpaceLensNode,
    SpaceLensSessionSummary, SpaceNodeKind,
};

use crate::prune::{build_breadcrumbs, normalize_clean_path, validate_clean_absolute_path};

pub const DEFAULT_LEVEL_LIMIT: usize = 40; // 单层懒加载默认返回的最大子节点数
pub const MAX_LEVEL_LIMIT: usize = 200; // 单层懒加载允许返回的最大子节点上限
pub(crate) const NO_NODE: u32 = u32::MAX; // 缺失父级或兄弟节点时的哨兵索引值
const NO_MTIME_SENTINEL: i64 = i64::MIN; // 缺失修改时间戳时的紧凑哨兵值
const FLAG_RESTRICTED: u8 = 0x01; // 节点存在权限受限子目录的位标志
const FLAG_REMOVED: u8 = 0x02; // 节点已被剪枝移除的位标志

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

/// 存储于连续内存数组中的紧凑目录树索引槽位，节点名称统一切片引用扁平字符串缓冲区以消除百万级堆分配。
#[derive(Debug)]
struct IndexedNode {
    parent: u32,
    first_child: u32,
    next_sibling: u32,
    name_offset: u32,
    name_len: u16,
    kind: SpaceNodeKind,
    flags: u8,
    size_bytes: u64,
    apparent_size_bytes: u64,
    item_count: u64,
    modified_epoch_secs: i64,
}

/// 持有扁平连续数组目录树索引、统一字符串池与会话摘要的空间透镜核心数据结构。
#[derive(Debug)]
pub struct SpaceTreeIndex {
    session_id: String,
    root_path: PathBuf,
    nodes: Vec<IndexedNode>,
    names_arena: String,
    summary: SpaceLensSessionSummary,
}

impl SpaceTreeIndex {
    /// 将扫描产出的临时子树迭代扁平化为紧凑连续数组目录树索引与扁平字符串池，彻底消除每节点独立堆分配。
    pub(crate) fn from_raw_tree(
        root_path: PathBuf,
        raw_root: RawSubtree,
        summary: SpaceLensSessionSummary,
    ) -> Self {
        let estimated = (summary.total_files + summary.total_directories + 1) as usize;
        let capped = estimated.min(2_000_000);
        let mut nodes = Vec::with_capacity(capped);
        let mut names_arena =
            String::with_capacity(capped.saturating_mul(20).min(64 * 1024 * 1024));
        let (root_idx, root_children) =
            push_indexed_node(&mut nodes, &mut names_arena, NO_NODE, raw_root);
        let mut stack: Vec<(u32, Vec<RawSubtree>)> = vec![(root_idx, root_children)];

        while let Some((parent_idx, children)) = stack.pop() {
            let mut prev_sibling = NO_NODE;
            for child in children {
                let (child_idx, grand_children) =
                    push_indexed_node(&mut nodes, &mut names_arena, parent_idx, child);
                if prev_sibling == NO_NODE {
                    nodes[parent_idx as usize].first_child = child_idx;
                } else {
                    nodes[prev_sibling as usize].next_sibling = child_idx;
                }
                prev_sibling = child_idx;
                if !grand_children.is_empty() {
                    stack.push((child_idx, grand_children));
                }
            }
        }

        Self {
            session_id: summary.session_id.clone(),
            root_path,
            nodes,
            names_arena,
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
        if (current.flags & FLAG_REMOVED) != 0 {
            return Err(DomainError::InvalidArgument(format!(
                "path has already been removed from session: {}",
                normalized_target.display()
            )));
        }

        let effective_limit = clamp_level_limit(limit);
        let mut active_children = self.collect_active_children(node_idx);
        let cmp_children = |&a: &u32, &b: &u32| {
            let na = &self.nodes[a as usize];
            let nb = &self.nodes[b as usize];
            nb.size_bytes
                .cmp(&na.size_bytes)
                .then_with(|| self.node_name(na).cmp(self.node_name(nb)))
        };
        if active_children.len() > effective_limit {
            active_children.select_nth_unstable_by(effective_limit, cmp_children);
            active_children[..effective_limit].sort_by(cmp_children);
        } else {
            active_children.sort_by(cmp_children);
        }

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

    /// 供同 crate 剪枝模块查询指定节点是否已被标记移除。
    pub(crate) fn is_node_removed(&self, idx: u32) -> bool {
        (self.nodes[idx as usize].flags & FLAG_REMOVED) != 0
    }

    /// 供同 crate 剪枝模块读取节点的父索引。
    pub(crate) fn node_parent(&self, idx: u32) -> u32 {
        self.nodes[idx as usize].parent
    }

    /// 供同 crate 剪枝模块读取节点的下一个兄弟索引。
    pub(crate) fn node_next_sibling(&self, idx: u32) -> u32 {
        self.nodes[idx as usize].next_sibling
    }

    /// 供同 crate 剪枝模块读取节点的类型分类。
    pub(crate) fn node_kind(&self, idx: u32) -> SpaceNodeKind {
        self.nodes[idx as usize].kind
    }

    /// 供同 crate 剪枝模块读取节点的物理大小、逻辑大小与条目数。
    pub(crate) fn node_metrics(&self, idx: u32) -> (u64, u64, u64) {
        let node = &self.nodes[idx as usize];
        (node.size_bytes, node.apparent_size_bytes, node.item_count)
    }

    /// 供同 crate 剪枝模块将单个节点置为已移除并返回其分类、大小及首子节点索引。
    pub(crate) fn mark_single_node_removed(&mut self, idx: u32) -> (SpaceNodeKind, u64, u32) {
        let node = &mut self.nodes[idx as usize];
        node.flags |= FLAG_REMOVED;
        (node.kind, node.size_bytes, node.first_child)
    }

    /// 沿父指针链向上扣减被剪枝节点的物理占用、逻辑大小与条目数。
    pub(crate) fn subtract_from_ancestors(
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
    pub(crate) fn apply_prune_summary_delta(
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

    /// 通过从会话根目录逐段匹配路径分量定位节点索引。
    pub(crate) fn resolve_node_by_path(&self, target_path: &Path) -> Option<u32> {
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

    /// 收集单层全部未被剪枝的直接子节点索引。
    fn collect_active_children(&self, parent_idx: u32) -> Vec<u32> {
        let mut children = Vec::new();
        let mut cursor = self.nodes[parent_idx as usize].first_child;
        while cursor != NO_NODE {
            let node = &self.nodes[cursor as usize];
            if (node.flags & FLAG_REMOVED) == 0 {
                children.push(cursor);
            }
            cursor = node.next_sibling;
        }
        children
    }

    /// 从扁平字符串池零分配借用单个节点的 UTF-8 短名称切片。
    fn node_name(&self, node: &IndexedNode) -> &str {
        let start = node.name_offset as usize;
        let end = start.saturating_add(usize::from(node.name_len));
        self.names_arena.get(start..end).unwrap_or("")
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
            let child_name = self.node_name(child);
            let child_path = current_path.join(child_name);
            let child_path_str = child_path.to_string_lossy().to_string();
            let (is_protected, protection_reason) = evaluate_node_protection(&guard, &child_path);
            let has_children = self.has_active_children(child_idx);
            let share = compute_share(child.size_bytes, total_bytes);
            let modified_epoch_secs = (child.modified_epoch_secs != NO_MTIME_SENTINEL)
                .then_some(child.modified_epoch_secs);

            out.push(SpaceLensNode {
                id: format!("node:{child_path_str}"),
                name: child_name.to_string(),
                path: child_path_str,
                parent_path: Some(current_path_str.to_string()),
                kind: child.kind,
                size_bytes: child.size_bytes,
                apparent_size_bytes: child.apparent_size_bytes,
                item_count: child.item_count,
                share_of_parent: share,
                is_protected,
                protection_reason,
                is_restricted: (child.flags & FLAG_RESTRICTED) != 0,
                has_children,
                modified_epoch_secs,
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
            any_restricted |= (node.flags & FLAG_RESTRICTED) != 0;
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
            if (child.flags & FLAG_REMOVED) == 0 {
                return true;
            }
            cursor = child.next_sibling;
        }
        false
    }

    /// 在指定父节点的兄弟链表中按名称查找直接子节点索引。
    fn find_child_by_name(&self, parent_idx: u32, name: &str) -> Option<u32> {
        let mut cursor = self.nodes[parent_idx as usize].first_child;
        while cursor != NO_NODE {
            let child = &self.nodes[cursor as usize];
            if self.node_name(child) == name {
                return Some(cursor);
            }
            cursor = child.next_sibling;
        }
        None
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

/// 将单个临时子树节点的名称追加至扁平字符串池并写入紧凑索引槽位，返回新索引与子节点列表。
fn push_indexed_node(
    nodes: &mut Vec<IndexedNode>,
    names_arena: &mut String,
    parent: u32,
    raw: RawSubtree,
) -> (u32, Vec<RawSubtree>) {
    let idx = nodes.len() as u32;
    let RawSubtree {
        name,
        kind,
        size_bytes,
        apparent_size_bytes,
        item_count,
        is_restricted,
        modified_epoch_secs,
        children,
    } = raw;
    let (name_offset, name_len) = append_arena_name(names_arena, &name);
    let flags = if is_restricted { FLAG_RESTRICTED } else { 0 };
    nodes.push(IndexedNode {
        parent,
        first_child: NO_NODE,
        next_sibling: NO_NODE,
        name_offset,
        name_len,
        kind,
        flags,
        size_bytes,
        apparent_size_bytes,
        item_count,
        modified_epoch_secs: modified_epoch_secs.unwrap_or(NO_MTIME_SENTINEL),
    });
    (idx, children)
}

/// 向扁平字符串池追加 UTF-8 节点短名称并返回安全的 `(offset, len)` 切片坐标。
fn append_arena_name(arena: &mut String, name: &str) -> (u32, u16) {
    let truncated = if name.len() <= usize::from(u16::MAX) {
        name
    } else {
        let mut end = usize::from(u16::MAX);
        while end > 0 && !name.is_char_boundary(end) {
            end -= 1;
        }
        &name[..end]
    };
    let Ok(offset) = u32::try_from(arena.len()) else {
        return (0, 0);
    };
    arena.push_str(truncated);
    (offset, truncated.len() as u16)
}
