//! 提供空间透镜有界叶子文件折叠桶、扁平子树连续内存构建器与零扩容精确合并能力。

use std::cmp::Ordering;

use omm_domain::SpaceNodeKind;

use crate::tree_index::{
    FLAG_HAS_FOLDED, FLAG_RESTRICTED, IndexedNode, MAX_LEVEL_LIMIT, NO_NODE, append_arena_name,
};

pub const MAX_RETAINED_FILES_PER_DIR: usize = MAX_LEVEL_LIMIT; // 单目录直接保留的最大叶子文件节点数上限
const SHALLOW_FULL_KEEP_DEPTH: usize = 2; // 始终按每目录全额上限保留叶子文件的浅层目录深度阈值
const SCAN_SOFT_LEAF_BUDGET: u64 = 150_000; // 触发深层极小文件软折叠的全局已保留叶子数阈值
const SCAN_HARD_LEAF_BUDGET: u64 = 300_000; // 触发深层小文件全折叠的全局已保留叶子数阈值
const SCAN_EXTREME_LEAF_BUDGET: u64 = 500_000; // 触发超大磁盘高体积保留门槛的全局已保留叶子数阈值
const PRESSURE_SMALL_FILES_PER_DIR: usize = 4; // 软预算压力下单个深层目录保留的最大小文件数量
const SIGNIFICANT_FILE_BYTES: u64 = 1_048_576; // 全局压力下深层目录仍全额保留的显著大文件字节下限
const EXTREME_FILE_BYTES: u64 = 16_777_216; // 极端体量下深层目录仍保留的超大文件字节下限

/// 记录单个目录中已被折叠合并的尾部极小叶子文件总数与字节占用统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FoldedLeafStats {
    pub(crate) file_count: u64,
    pub(crate) size_bytes: u64,
    pub(crate) apparent_size_bytes: u64,
}

impl FoldedLeafStats {
    /// 判断当前目录是否存在被折叠合并的尾部叶子文件。
    pub(crate) fn is_empty(self) -> bool {
        self.file_count == 0
    }

    /// 将单个被折叠叶子文件的物理占用与逻辑大小累计至目录折叠统计中。
    pub(crate) fn add_file(&mut self, size_bytes: u64, apparent_size_bytes: u64) {
        self.file_count = self.file_count.saturating_add(1);
        self.size_bytes = self.size_bytes.saturating_add(size_bytes);
        self.apparent_size_bytes = self.apparent_size_bytes.saturating_add(apparent_size_bytes);
    }
}

/// 表示通过目录筛选并保留为独立索引槽位的单个叶子文件轻量记录。
#[derive(Debug)]
pub(crate) struct RetainedFile {
    pub(crate) name: Box<str>,
    pub(crate) size_bytes: u64,
    pub(crate) apparent_size_bytes: u64,
    pub(crate) modified_epoch_secs: i64,
}

/// 定义单个目录在当前深度与全局叶子预算下的叶子文件保留上限与体积门槛策略。
#[derive(Debug, Clone, Copy)]
pub(crate) struct LeafRetentionPolicy {
    max_retained: usize,
    min_full_bytes: u64,
    max_small_retained: usize,
}

impl LeafRetentionPolicy {
    /// 根据当前目录深度与全局已保留叶子数量计算自适应的叶子保留策略。
    pub(crate) fn for_directory(depth: usize, global_retained_leaves: u64) -> Self {
        if depth <= SHALLOW_FULL_KEEP_DEPTH || global_retained_leaves < SCAN_SOFT_LEAF_BUDGET {
            return Self {
                max_retained: MAX_RETAINED_FILES_PER_DIR,
                min_full_bytes: 0,
                max_small_retained: MAX_RETAINED_FILES_PER_DIR,
            };
        }
        if global_retained_leaves < SCAN_HARD_LEAF_BUDGET {
            return Self {
                max_retained: MAX_RETAINED_FILES_PER_DIR,
                min_full_bytes: SIGNIFICANT_FILE_BYTES,
                max_small_retained: PRESSURE_SMALL_FILES_PER_DIR,
            };
        }
        if global_retained_leaves < SCAN_EXTREME_LEAF_BUDGET {
            return Self {
                max_retained: MAX_RETAINED_FILES_PER_DIR,
                min_full_bytes: SIGNIFICANT_FILE_BYTES,
                max_small_retained: 0,
            };
        }
        Self {
            max_retained: MAX_RETAINED_FILES_PER_DIR,
            min_full_bytes: EXTREME_FILE_BYTES,
            max_small_retained: 0,
        }
    }
}

/// 维护单类候选叶子文件的有界顶部集合并在超限时即时折叠淘汰较小条目。
struct BoundedLeafList {
    limit: usize,
    min_kept_size: Option<u64>,
    items: Vec<RetainedFile>,
}

impl BoundedLeafList {
    /// 创建具备指定最大保留数量上限的有界叶子列表。
    fn new(limit: usize) -> Self {
        Self {
            limit,
            min_kept_size: None,
            items: Vec::new(),
        }
    }

    /// 尝试纳入新叶子文件，若确定落后于当前全部已保留顶部文件则零名称分配直接折叠。
    fn push<F: FnOnce() -> Box<str>>(
        &mut self,
        size_bytes: u64,
        apparent_size_bytes: u64,
        modified_epoch_secs: i64,
        make_name: F,
        folded: &mut FoldedLeafStats,
    ) {
        if self.limit == 0 || self.min_kept_size.is_some_and(|floor| size_bytes < floor) {
            folded.add_file(size_bytes, apparent_size_bytes);
            return;
        }
        self.items.push(RetainedFile {
            name: make_name(),
            size_bytes,
            apparent_size_bytes,
            modified_epoch_secs,
        });
        if self.items.len() >= self.limit.saturating_mul(2) {
            self.compact_to(self.limit, folded);
        }
    }

    /// 将当前列表裁剪至指定上限并将被淘汰的尾部文件全部计入折叠统计。
    fn compact_to(&mut self, target_limit: usize, folded: &mut FoldedLeafStats) {
        if self.items.len() <= target_limit {
            return;
        }
        if target_limit == 0 {
            for item in self.items.drain(..) {
                folded.add_file(item.size_bytes, item.apparent_size_bytes);
            }
            self.min_kept_size = Some(u64::MAX);
            return;
        }
        self.items
            .select_nth_unstable_by(target_limit, cmp_retained_file);
        for item in self.items.drain(target_limit..) {
            folded.add_file(item.size_bytes, item.apparent_size_bytes);
        }
        self.min_kept_size = self.items.iter().map(|item| item.size_bytes).min();
    }

    /// 完成收集并按给定最终上限裁剪，返回幸存的有序顶部叶子列表。
    fn finish(mut self, target_limit: usize, folded: &mut FoldedLeafStats) -> Vec<RetainedFile> {
        self.compact_to(target_limit, folded);
        self.items
    }
}

/// 在单目录读取过程中按保留策略实时区分大文件与小文件并折叠超出上限的极小叶子。
pub(crate) struct LeafBucket {
    policy: LeafRetentionPolicy,
    large: BoundedLeafList,
    small: BoundedLeafList,
    folded: FoldedLeafStats,
}

impl LeafBucket {
    /// 按给定目录叶子保留策略初始化单目录实时折叠桶。
    pub(crate) fn new(policy: LeafRetentionPolicy) -> Self {
        Self {
            policy,
            large: BoundedLeafList::new(policy.max_retained),
            small: BoundedLeafList::new(policy.max_small_retained),
            folded: FoldedLeafStats::default(),
        }
    }

    /// 接收单个扫描到的文件指标并决定保留为独立节点或零分配即时折叠。
    pub(crate) fn push_or_fold<F: FnOnce() -> Box<str>>(
        &mut self,
        size_bytes: u64,
        apparent_size_bytes: u64,
        modified_epoch_secs: i64,
        make_name: F,
    ) {
        if size_bytes >= self.policy.min_full_bytes {
            self.large.push(
                size_bytes,
                apparent_size_bytes,
                modified_epoch_secs,
                make_name,
                &mut self.folded,
            );
        } else {
            self.small.push(
                size_bytes,
                apparent_size_bytes,
                modified_epoch_secs,
                make_name,
                &mut self.folded,
            );
        }
    }

    /// 结束当前目录收集并返回严格有界的保留文件列表与精确折叠统计。
    pub(crate) fn finish(mut self) -> (Vec<RetainedFile>, FoldedLeafStats) {
        let mut files = self
            .large
            .finish(self.policy.max_retained, &mut self.folded);
        let remaining_slots = self
            .policy
            .max_retained
            .saturating_sub(files.len())
            .min(self.policy.max_small_retained);
        let small_files = self.small.finish(remaining_slots, &mut self.folded);
        files.extend(small_files);
        (files, self.folded)
    }
}

/// 封装向连续内存池插入单个节点所需的属性集合，保持接口简洁且符合参数上限规范。
pub(crate) struct NodeInsert<'a> {
    pub(crate) parent: u32,
    pub(crate) name: &'a str,
    pub(crate) kind: SpaceNodeKind,
    pub(crate) flags: u8,
    pub(crate) metrics: (u64, u64, u64),
    pub(crate) modified_epoch_secs: i64,
}

/// 存储单棵深层子树在扫描阶段直接写入的紧凑连续数组索引与扁平字符串池。
#[derive(Debug)]
pub(crate) struct SubtreeArena {
    pub(crate) nodes: Vec<IndexedNode>,
    pub(crate) names_arena: String,
    pub(crate) folded_leaves: Vec<(u32, FoldedLeafStats)>,
}

impl SubtreeArena {
    /// 初始化空的深层子树连续内存池。
    pub(crate) fn new() -> Self {
        Self {
            nodes: Vec::new(),
            names_arena: String::new(),
            folded_leaves: Vec::new(),
        }
    }

    /// 向连续数组追加单个节点并写入名称池，返回新分配的局部节点索引。
    pub(crate) fn push_node(&mut self, spec: NodeInsert<'_>) -> u32 {
        let idx = self.nodes.len() as u32;
        let (name_offset, name_len) = append_arena_name(&mut self.names_arena, spec.name);
        self.nodes.push(IndexedNode {
            parent: spec.parent,
            first_child: NO_NODE,
            next_sibling: NO_NODE,
            name_offset,
            name_len,
            kind: spec.kind,
            flags: spec.flags,
            size_bytes: spec.metrics.0,
            apparent_size_bytes: spec.metrics.1,
            item_count: spec.metrics.2,
            modified_epoch_secs: spec.modified_epoch_secs,
        });
        idx
    }

    /// 将新子节点索引 O(1) 追加至指定父节点的兄弟链表末尾。
    pub(crate) fn append_child_link(
        &mut self,
        parent_idx: u32,
        last_child: &mut u32,
        child_idx: u32,
    ) {
        if *last_child == NO_NODE {
            self.nodes[parent_idx as usize].first_child = child_idx;
        } else {
            self.nodes[*last_child as usize].next_sibling = child_idx;
        }
        *last_child = child_idx;
    }

    /// 为指定目录节点登记非空折叠叶子统计并置位折叠标志位。
    pub(crate) fn record_folded(&mut self, node_idx: u32, folded: FoldedLeafStats) {
        if folded.is_empty() {
            return;
        }
        self.nodes[node_idx as usize].flags |= FLAG_HAS_FOLDED;
        self.folded_leaves.push((node_idx, folded));
    }

    /// 更新指定目录节点在全部子项汇总完毕后的最终物理大小、逻辑大小、条目数与受限标志。
    pub(crate) fn finalize_dir_metrics(
        &mut self,
        node_idx: u32,
        size_bytes: u64,
        apparent_size_bytes: u64,
        item_count: u64,
        is_restricted: bool,
    ) {
        let node = &mut self.nodes[node_idx as usize];
        node.size_bytes = size_bytes;
        node.apparent_size_bytes = apparent_size_bytes;
        node.item_count = item_count;
        if is_restricted {
            node.flags |= FLAG_RESTRICTED;
        }
    }

    /// 返回当前子树根节点的物理占用、逻辑大小、条目数与受限标志。
    pub(crate) fn root_metrics(&self) -> (u64, u64, u64, bool) {
        let Some(root) = self.nodes.first() else {
            return (0, 0, 0, false);
        };
        (
            root.size_bytes,
            root.apparent_size_bytes,
            root.item_count,
            (root.flags & FLAG_RESTRICTED) != 0,
        )
    }

    /// 在子树根节点的直接子项中按名称查找物理字节占用。
    pub(crate) fn find_root_child_size(&self, target_name: &str) -> Option<u64> {
        let root = self.nodes.first()?;
        let mut cursor = root.first_child;
        while cursor != NO_NODE {
            let child = &self.nodes[cursor as usize];
            let start = child.name_offset as usize;
            let end = start.saturating_add(usize::from(child.name_len));
            if self.names_arena.get(start..end) == Some(target_name) {
                return Some(child.size_bytes);
            }
            cursor = child.next_sibling;
        }
        None
    }

    /// 收缩内部连续数组与字符串池尾部冗余容量以最小化常驻内存。
    pub(crate) fn shrink_to_fit(&mut self) {
        self.nodes.shrink_to_fit();
        self.names_arena.shrink_to_fit();
        self.folded_leaves.shrink_to_fit();
    }
}

/// 表示浅层并行扇出阶段的轻量目录分支骨架。
#[derive(Debug)]
pub(crate) struct ShallowBranch {
    pub(crate) name: Box<str>,
    pub(crate) kind: SpaceNodeKind,
    pub(crate) size_bytes: u64,
    pub(crate) apparent_size_bytes: u64,
    pub(crate) item_count: u64,
    pub(crate) is_restricted: bool,
    pub(crate) modified_epoch_secs: i64,
    pub(crate) folded: FoldedLeafStats,
    pub(crate) files: Vec<RetainedFile>,
    pub(crate) subdirs: Vec<ScannedSubtree>,
}

/// 表示并行扫描阶段返回的统一子树载荷，兼容深层扁平内存块与浅层分支骨架。
#[derive(Debug)]
pub(crate) enum ScannedSubtree {
    /// 深层迭代扫描直接产出的紧凑扁平连续数组子树。
    Flat(SubtreeArena),
    /// 浅层并行扇出阶段持有的轻量目录骨架。
    Branch(Box<ShallowBranch>),
}

impl ScannedSubtree {
    /// 返回当前子树根节点的物理占用、逻辑大小、条目数与受限标志。
    pub(crate) fn metrics(&self) -> (u64, u64, u64, bool) {
        match self {
            Self::Flat(arena) => arena.root_metrics(),
            Self::Branch(branch) => (
                branch.size_bytes,
                branch.apparent_size_bytes,
                branch.item_count,
                branch.is_restricted,
            ),
        }
    }

    /// 返回当前子树根节点的短名称切片。
    pub(crate) fn root_name(&self) -> &str {
        match self {
            Self::Flat(arena) => arena
                .nodes
                .first()
                .and_then(|root| {
                    let start = root.name_offset as usize;
                    let end = start.saturating_add(usize::from(root.name_len));
                    arena.names_arena.get(start..end)
                })
                .unwrap_or(""),
            Self::Branch(branch) => &branch.name,
        }
    }

    /// 在子树根节点的直接子目录中按名称查找物理字节占用。
    pub(crate) fn find_direct_child_size(&self, target_name: &str) -> Option<u64> {
        match self {
            Self::Flat(arena) => arena.find_root_child_size(target_name),
            Self::Branch(branch) => branch
                .subdirs
                .iter()
                .find(|sub| sub.root_name() == target_name)
                .map(|sub| sub.metrics().0),
        }
    }

    /// 迭代计算整棵扫描树扁平化所需的精确节点总数、名称字节总数与折叠条目总数。
    fn exact_capacity_totals(&self) -> (usize, usize, usize) {
        let mut total_nodes: usize = 0;
        let mut total_name_bytes: usize = 0;
        let mut total_folded: usize = 0;
        let mut stack = vec![self];

        while let Some(current) = stack.pop() {
            match current {
                Self::Flat(arena) => {
                    total_nodes = total_nodes.saturating_add(arena.nodes.len());
                    total_name_bytes = total_name_bytes.saturating_add(arena.names_arena.len());
                    total_folded = total_folded.saturating_add(arena.folded_leaves.len());
                }
                Self::Branch(branch) => {
                    total_nodes = total_nodes.saturating_add(1 + branch.files.len());
                    total_name_bytes = total_name_bytes.saturating_add(
                        branch.name.len().min(usize::from(u16::MAX))
                            + branch
                                .files
                                .iter()
                                .map(|f| f.name.len().min(usize::from(u16::MAX)))
                                .sum::<usize>(),
                    );
                    if !branch.folded.is_empty() {
                        total_folded = total_folded.saturating_add(1);
                    }
                    for sub in &branch.subdirs {
                        stack.push(sub);
                    }
                }
            }
        }
        (total_nodes, total_name_bytes, total_folded)
    }
}

/// 将混合浅层骨架与深层扁平块的扫描结果一次性精确预分配合并为最终紧凑连续索引。
pub(crate) fn flatten_scanned_tree(
    root: ScannedSubtree,
) -> (Vec<IndexedNode>, String, Vec<(u32, FoldedLeafStats)>) {
    if let ScannedSubtree::Flat(mut arena) = root {
        arena.folded_leaves.sort_unstable_by_key(|&(idx, _)| idx);
        arena.shrink_to_fit();
        return (arena.nodes, arena.names_arena, arena.folded_leaves);
    }

    let (total_nodes, total_name_bytes, total_folded) = root.exact_capacity_totals();
    let mut out = SubtreeArena {
        nodes: Vec::with_capacity(total_nodes),
        names_arena: String::with_capacity(total_name_bytes),
        folded_leaves: Vec::with_capacity(total_folded),
    };
    let mut stack: Vec<(u32, u32, Vec<ScannedSubtree>)> = Vec::new();
    let (root_idx, root_last_child, root_subdirs) = push_scanned_subtree(&mut out, NO_NODE, root);
    if !root_subdirs.is_empty() {
        stack.push((root_idx, root_last_child, root_subdirs));
    }

    while let Some((parent_idx, mut last_child, subdirs)) = stack.pop() {
        for sub in subdirs {
            let (child_idx, child_last_child, grand_subdirs) =
                push_scanned_subtree(&mut out, parent_idx, sub);
            out.append_child_link(parent_idx, &mut last_child, child_idx);
            if !grand_subdirs.is_empty() {
                stack.push((child_idx, child_last_child, grand_subdirs));
            }
        }
    }

    out.folded_leaves.sort_unstable_by_key(|&(idx, _)| idx);
    out.shrink_to_fit();
    (out.nodes, out.names_arena, out.folded_leaves)
}

/// 将单棵扫描子树写入目标连续内存池，并在拷贝扁平子块后立即释放原块内存。
fn push_scanned_subtree(
    out: &mut SubtreeArena,
    parent_idx: u32,
    subtree: ScannedSubtree,
) -> (u32, u32, Vec<ScannedSubtree>) {
    match subtree {
        ScannedSubtree::Flat(arena) => (
            relocate_flat_arena(out, parent_idx, arena),
            NO_NODE,
            Vec::new(),
        ),
        ScannedSubtree::Branch(branch) => push_shallow_branch(out, parent_idx, *branch),
    }
}

/// 将单个浅层目录分支及其保留的直接叶子文件写入目标连续内存池。
fn push_shallow_branch(
    out: &mut SubtreeArena,
    parent_idx: u32,
    branch: ShallowBranch,
) -> (u32, u32, Vec<ScannedSubtree>) {
    let mut flags = if branch.is_restricted {
        FLAG_RESTRICTED
    } else {
        0
    };
    if !branch.folded.is_empty() {
        flags |= FLAG_HAS_FOLDED;
    }
    let dir_idx = out.push_node(NodeInsert {
        parent: parent_idx,
        name: &branch.name,
        kind: branch.kind,
        flags,
        metrics: (
            branch.size_bytes,
            branch.apparent_size_bytes,
            branch.item_count,
        ),
        modified_epoch_secs: branch.modified_epoch_secs,
    });
    if !branch.folded.is_empty() {
        out.folded_leaves.push((dir_idx, branch.folded));
    }
    let mut last_child = NO_NODE;
    for file in branch.files {
        let file_idx = out.push_node(NodeInsert {
            parent: dir_idx,
            name: &file.name,
            kind: SpaceNodeKind::File,
            flags: 0,
            metrics: (file.size_bytes, file.apparent_size_bytes, 1),
            modified_epoch_secs: file.modified_epoch_secs,
        });
        out.append_child_link(dir_idx, &mut last_child, file_idx);
    }
    (dir_idx, last_child, branch.subdirs)
}

/// 将单个独立扁平子树连续重定位追加至目标内存池并返回新根节点索引。
fn relocate_flat_arena(out: &mut SubtreeArena, parent_idx: u32, arena: SubtreeArena) -> u32 {
    let base = out.nodes.len() as u32;
    let name_base = out.names_arena.len();
    out.names_arena.push_str(&arena.names_arena);

    for (local_i, mut node) in arena.nodes.into_iter().enumerate() {
        if local_i == 0 {
            node.parent = parent_idx;
            node.next_sibling = NO_NODE;
        } else {
            node.parent = base.saturating_add(node.parent);
            if node.next_sibling != NO_NODE {
                node.next_sibling = base.saturating_add(node.next_sibling);
            }
        }
        if node.first_child != NO_NODE {
            node.first_child = base.saturating_add(node.first_child);
        }
        let relocated_offset = name_base.saturating_add(node.name_offset as usize);
        if let Ok(offset_u32) = u32::try_from(relocated_offset) {
            node.name_offset = offset_u32;
        } else {
            node.name_offset = 0;
            node.name_len = 0;
        }
        out.nodes.push(node);
    }

    for (local_idx, stats) in arena.folded_leaves {
        out.folded_leaves
            .push((base.saturating_add(local_idx), stats));
    }
    base
}

/// 按与层级视图查询完全一致的规则对比两个保留叶子文件（体积降序、名称升序）。
fn cmp_retained_file(a: &RetainedFile, b: &RetainedFile) -> Ordering {
    b.size_bytes
        .cmp(&a.size_bytes)
        .then_with(|| a.name.cmp(&b.name))
}

#[cfg(test)]
#[path = "arena_builder_tests.rs"]
mod tests;
