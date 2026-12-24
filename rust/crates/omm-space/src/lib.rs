//! 提供面向空间透镜的高速并行 APFS 目录树索引、硬链接去重、卷容量统计与懒加载查询能力。

mod prune;
mod scanner;
mod shredder;
mod shredder_guard;
mod shredder_inspect;
mod tree_index;
mod volume_stats;
mod walk_helpers;

pub use prune::{PruneOutcome, validate_clean_absolute_path};
pub use scanner::{SpaceLensScanOptions, SpaceLensService};
pub use shredder::execute_shred;
pub use shredder_guard::APFS_COW_PHYSICAL_NOTICE;
pub use shredder_inspect::inspect_shred_targets;
pub use tree_index::{DEFAULT_LEVEL_LIMIT, MAX_LEVEL_LIMIT, SpaceTreeIndex};
pub use volume_stats::{ScannedVolumeHints, compute_volume_breakdown};
pub use walk_helpers::should_skip_macos_virtual_path;
