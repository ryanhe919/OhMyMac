//! 验证空间透镜自适应叶子保留策略、实时折叠桶、扁平子树查询与混合内存池合并逻辑。

use omm_domain::SpaceNodeKind;

use super::*;

/// 验证全部四档深度与全局叶子预算下的自适应保留策略及小文件折叠上限。
#[test]
fn unit_leaf_retention_policy_and_bucket_pressure_tiers() {
    let shallow = LeafRetentionPolicy::for_directory(1, 900_000);
    assert_eq!(shallow.min_full_bytes, 0);
    assert_eq!(shallow.max_small_retained, MAX_RETAINED_FILES_PER_DIR);

    let soft = LeafRetentionPolicy::for_directory(4, SCAN_SOFT_LEAF_BUDGET);
    assert_eq!(soft.min_full_bytes, SIGNIFICANT_FILE_BYTES);
    assert_eq!(soft.max_small_retained, PRESSURE_SMALL_FILES_PER_DIR);

    let hard = LeafRetentionPolicy::for_directory(4, SCAN_HARD_LEAF_BUDGET);
    assert_eq!(hard.min_full_bytes, SIGNIFICANT_FILE_BYTES);
    assert_eq!(hard.max_small_retained, 0);

    let extreme = LeafRetentionPolicy::for_directory(4, SCAN_EXTREME_LEAF_BUDGET);
    assert_eq!(extreme.min_full_bytes, EXTREME_FILE_BYTES);
    assert_eq!(extreme.max_small_retained, 0);

    let mut soft_bucket = LeafBucket::new(soft);
    for idx in 0..20u64 {
        let size = (idx + 1) * 1_024;
        soft_bucket.push_or_fold(size, size, 100, || format!("s_{idx}.txt").into_boxed_str());
    }
    soft_bucket.push_or_fold(
        SIGNIFICANT_FILE_BYTES * 2,
        SIGNIFICANT_FILE_BYTES * 2,
        100,
        || Box::from("big.bin"),
    );
    let (soft_files, soft_folded) = soft_bucket.finish();
    assert_eq!(soft_files.len(), 1 + PRESSURE_SMALL_FILES_PER_DIR);
    assert_eq!(
        soft_folded.file_count,
        20 - PRESSURE_SMALL_FILES_PER_DIR as u64
    );

    let mut hard_bucket = LeafBucket::new(hard);
    hard_bucket.push_or_fold(512, 512, 10, || Box::from("tiny.txt"));
    hard_bucket.push_or_fold(SIGNIFICANT_FILE_BYTES, SIGNIFICANT_FILE_BYTES, 10, || {
        Box::from("large.bin")
    });
    let (hard_files, hard_folded) = hard_bucket.finish();
    assert_eq!(hard_files.len(), 1);
    assert_eq!(hard_folded.file_count, 1);

    let mut saturated = LeafBucket::new(soft);
    for idx in 0..(MAX_RETAINED_FILES_PER_DIR as u64 + 5) {
        let size = SIGNIFICANT_FILE_BYTES + idx * 1024;
        saturated.push_or_fold(size, size, 10, || format!("big_{idx}.bin").into_boxed_str());
    }
    saturated.push_or_fold(100, 100, 10, || Box::from("drop_small.txt"));
    let (sat_files, sat_folded) = saturated.finish();
    assert_eq!(sat_files.len(), MAX_RETAINED_FILES_PER_DIR);
    assert_eq!(sat_folded.file_count, 6);
}

/// 验证扁平子树空态查询、直接子节点查找、浅层骨架与混合树零扩容合并逻辑。
#[test]
fn unit_subtree_arena_queries_and_flatten_variants() {
    let empty = SubtreeArena::new();
    assert_eq!(empty.root_metrics(), (0, 0, 0, false));
    assert_eq!(empty.find_root_child_size("missing"), None);
    let empty_tree = ScannedSubtree::Flat(empty);
    assert_eq!(empty_tree.root_name(), "");

    let mut flat = SubtreeArena::new();
    let root_idx = flat.push_node(NodeInsert {
        parent: NO_NODE,
        name: "DeepRoot",
        kind: SpaceNodeKind::Directory,
        flags: 0,
        metrics: (0, 0, 0),
        modified_epoch_secs: 1,
    });
    let mut last = NO_NODE;
    let c1 = flat.push_node(NodeInsert {
        parent: root_idx,
        name: "child_a",
        kind: SpaceNodeKind::File,
        flags: 0,
        metrics: (4096, 4096, 1),
        modified_epoch_secs: 2,
    });
    flat.append_child_link(root_idx, &mut last, c1);
    let c2 = flat.push_node(NodeInsert {
        parent: root_idx,
        name: "child_b",
        kind: SpaceNodeKind::File,
        flags: 0,
        metrics: (8192, 8192, 1),
        modified_epoch_secs: 3,
    });
    flat.append_child_link(root_idx, &mut last, c2);
    flat.record_folded(root_idx, FoldedLeafStats::default());
    flat.record_folded(
        root_idx,
        FoldedLeafStats {
            file_count: 2,
            size_bytes: 1024,
            apparent_size_bytes: 1024,
        },
    );
    flat.finalize_dir_metrics(root_idx, 13_312, 13_312, 4, true);
    assert_eq!(flat.find_root_child_size("child_b"), Some(8192));
    assert_eq!(flat.find_root_child_size("absent"), None);

    let flat_subtree = ScannedSubtree::Flat(flat);
    assert_eq!(flat_subtree.root_name(), "DeepRoot");
    assert_eq!(flat_subtree.find_direct_child_size("child_a"), Some(4096));
    let (flat_nodes, flat_names, flat_folded) = flatten_scanned_tree(flat_subtree);
    assert_eq!(flat_nodes.len(), 3);
    assert!(!flat_names.is_empty());
    assert_eq!(flat_folded.len(), 1);
}

/// 验证混合浅层骨架与深层扁平子树合并及超长 UTF-8 节点名称按字符边界安全截断。
#[test]
fn unit_mixed_subtree_flatten_and_long_utf8_name_truncation() {
    let mut sub_flat = SubtreeArena::new();
    let sub_root = sub_flat.push_node(NodeInsert {
        parent: NO_NODE,
        name: "FlatChild",
        kind: SpaceNodeKind::Directory,
        flags: 0,
        metrics: (2048, 2048, 1),
        modified_epoch_secs: 5,
    });
    sub_flat.record_folded(
        sub_root,
        FoldedLeafStats {
            file_count: 1,
            size_bytes: 512,
            apparent_size_bytes: 512,
        },
    );
    let branch_tree = ScannedSubtree::Branch(Box::new(ShallowBranch {
        name: "Root".into(),
        kind: SpaceNodeKind::Directory,
        size_bytes: 4096,
        apparent_size_bytes: 4096,
        item_count: 2,
        is_restricted: true,
        modified_epoch_secs: 10,
        folded: FoldedLeafStats {
            file_count: 3,
            size_bytes: 1536,
            apparent_size_bytes: 1536,
        },
        files: vec![RetainedFile {
            name: "top.bin".into(),
            size_bytes: 512,
            apparent_size_bytes: 512,
            modified_epoch_secs: 10,
        }],
        subdirs: vec![ScannedSubtree::Flat(sub_flat)],
    }));
    assert_eq!(branch_tree.find_direct_child_size("FlatChild"), Some(2048));
    let (merged_nodes, _, merged_folded) = flatten_scanned_tree(branch_tree);
    assert_eq!(merged_nodes.len(), 3);
    assert_eq!(merged_folded.len(), 2);

    let mut arena_text = String::new();
    let long_utf8 = "中".repeat(25_000);
    let (off, len) = append_arena_name(&mut arena_text, &long_utf8);
    assert_eq!(off, 0);
    assert!(usize::from(len) <= usize::from(u16::MAX));
    assert!(arena_text.is_char_boundary(usize::from(len)));
}
