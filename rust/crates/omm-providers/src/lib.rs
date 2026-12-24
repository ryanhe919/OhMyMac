//! 软件包数据提供者模块，统一导出应用包与 Homebrew 扫描及条目合并能力。

mod app_bundle;
mod homebrew;
mod merge;

pub use crate::app_bundle::AppBundleProvider;
pub use crate::homebrew::{
    CaskReceiptMetadata, HomebrewProvider, parse_cask_receipt, parse_mas_list_output,
};
pub use crate::merge::merge_software_items;
