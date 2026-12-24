//! 提供 macOS 应用包发现、信息清单解析、架构识别与磁盘空间统计能力。

mod apfs;
mod bundle_discovery;
mod macho;
mod plist_parser;

pub use apfs::{
    DiskUsageResult, calculate_disk_usage, calculate_path_size_bytes, days_since, file_disk_bytes,
    file_mtime_epoch, mtime_epoch_secs, now_epoch_secs,
};
pub use bundle_discovery::{
    DiscoveredApp, discover_app_bundles, is_macos_package_bundle, list_child_directories,
};
pub use macho::{detect_app_architecture, detect_macho_architecture};
pub use plist_parser::{
    AppBundleMetadata, AppBundlePlistInfo, parse_app_bundle_metadata, read_app_bundle_plist_info,
};
