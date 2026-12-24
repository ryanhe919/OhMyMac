//! 提供面向空间透镜的高速并行 APFS 目录树索引、硬链接去重、卷容量统计与懒加载查询能力。

mod scanner;
mod tree_index;
mod volume_stats;

pub use scanner::{SpaceLensScanOptions, SpaceLensService};
pub use tree_index::{
    DEFAULT_LEVEL_LIMIT, MAX_LEVEL_LIMIT, PruneOutcome, SpaceTreeIndex,
    validate_clean_absolute_path,
};
pub use volume_stats::compute_volume_breakdown;
