//! 提供 macOS 应用包发现、信息清单解析、架构识别、代码签名检测与磁盘空间统计能力。

mod apfs;
mod bundle_discovery;
mod codesign;
mod codesign_bundle;
mod macho;
mod plist_parser;
mod process_runner;

pub use apfs::{
    DiskUsageResult, calculate_disk_usage, calculate_path_size_bytes, days_since, file_disk_bytes,
    file_mtime_epoch, mtime_epoch_secs, now_epoch_secs,
};
pub use bundle_discovery::{
    DiscoveredApp, discover_app_bundles, is_macos_package_bundle, list_child_directories,
};
pub use codesign::{
    CodeSignPosture, ParsedCodesignInfo, ResignableKind, check_bundle_filesystem_protection,
    evaluate_codesign_posture, has_any_entitlements, has_restricted_entitlements,
    inspect_app_codesign_posture, inspect_app_codesign_posture_async, parse_codesign_dvv_output,
};
pub use macho::{
    FatArchSlice, FatBinaryInspection, current_host_macho_arch, detect_app_architecture,
    detect_macho_architecture, inspect_fat_binary, is_macho_file_header, parse_fat_binary_header,
};
pub use plist_parser::{
    AppBundleMetadata, AppBundlePlistInfo, parse_app_bundle_metadata, read_app_bundle_plist_info,
};
pub use process_runner::{run_command_output_async, run_command_output_sync};
