//! 提供面向空间透镜的高速并行 APFS 目录树索引、硬链接去重、卷容量统计与懒加载查询能力。

mod arena_builder;
mod prune;
mod scanner;
mod shredder;
mod shredder_dir;
mod shredder_fd;
mod shredder_guard;
mod shredder_inspect;
mod shredder_lsof;
mod similar_images;
mod similar_images_bucket;
mod similar_images_decoder;
mod similar_images_guard;
mod similar_images_hash;
#[cfg(target_os = "macos")]
mod similar_images_imageio;
mod tree_index;
mod volume_stats;
mod walk_helpers;

pub use arena_builder::MAX_RETAINED_FILES_PER_DIR;
pub use prune::{PruneOutcome, validate_clean_absolute_path};
pub use scanner::{SpaceLensScanOptions, SpaceLensService};
pub use shredder::{
    ShredBatchConfig, ShredLiveCounters, execute_shred, execute_shred_with_counters,
};
pub use shredder_guard::APFS_COW_PHYSICAL_NOTICE;
pub use shredder_inspect::inspect_shred_targets;
pub use similar_images::{SimilarImagesScanOptions, SimilarImagesService};
pub use similar_images_decoder::{DecodedImageMeta, decode_image_for_hashing};
pub use similar_images_guard::validate_similar_scan_root;
pub use similar_images_hash::{
    DHASH_HEIGHT, DHASH_WIDTH, PHASH_GRID_SIZE, PHASH_LOW_FREQ_SIZE, canonical_image_format,
    compute_dhash_and_phash, compute_dhash_from_9x8_luma, compute_phash_from_32x32_luma,
    downsample_32x32_to_9x8, hamming_distance, parse_exif_datetime_to_epoch,
    parse_exif_datetime_to_local_epoch, stable_candidate_id,
};
pub use tree_index::{DEFAULT_LEVEL_LIMIT, MAX_LEVEL_LIMIT, SpaceTreeIndex};
pub use volume_stats::{ScannedVolumeHints, compute_volume_breakdown};
pub use walk_helpers::should_skip_macos_virtual_path;
