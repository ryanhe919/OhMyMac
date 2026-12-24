//! 定义空间透镜目录树节点、卷空间构成、扫描会话摘要与懒加载层级视图领域模型。

use serde::{Deserialize, Serialize};

/// 标识空间透镜目录树节点的类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceNodeKind {
    /// 普通目录节点。
    Directory,
    /// 常规文件或符号链接叶子节点。
    File,
    /// macOS 应用程序包目录（`.app`）。
    AppBundle,
    /// 超过单层展示上限后合并统计的“其他较小项目”虚拟聚合节点。
    OtherAggregated,
}

/// 描述空间透镜单层视图中的单个目录、文件、应用包或聚合节点。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpaceLensNode {
    /// 节点稳定唯一标识。
    pub id: String,
    /// 面向界面展示的节点名称。
    pub name: String,
    /// 节点在磁盘上的绝对路径（聚合节点为所属父目录路径）。
    pub path: String,
    /// 父目录绝对路径（根节点或顶层无父级时为空）。
    pub parent_path: Option<String>,
    /// 节点分类。
    pub kind: SpaceNodeKind,
    /// 按 APFS 实际块占用与硬链接去重后的字节数。
    pub size_bytes: u64,
    /// 节点逻辑文件大小字节数。
    pub apparent_size_bytes: u64,
    /// 节点包含的条目数（文件为 1，目录为子孙条目总数，聚合节点为折叠子项数）。
    pub item_count: u64,
    /// 占所属父目录总大小的比例（0.0 至 1.0）。
    pub share_of_parent: f64,
    /// 是否命中系统安全护栏而禁止删除（界面灰显只读）。
    pub is_protected: bool,
    /// 命中系统保护时的说明原因。
    pub protection_reason: Option<String>,
    /// 遍历该节点或其子树时是否遇到权限受限目录。
    pub is_restricted: bool,
    /// 节点是否拥有可下钻浏览的子节点。
    pub has_children: bool,
    /// 最近修改时间的 Unix 秒级时间戳。
    pub modified_epoch_secs: Option<i64>,
}

/// 描述目标挂载卷的总容量、可用空间、可清除空间与分类空间构成。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SpaceVolumeBreakdown {
    /// 目标卷挂载点或参考根目录路径。
    pub volume_path: String,
    /// 卷总容量字节数。
    pub total_bytes: u64,
    /// 卷已使用空间字节数。
    pub used_bytes: u64,
    /// 卷严格可用空间字节数。
    pub available_bytes: u64,
    /// macOS APFS 可清除空间字节数。
    pub purgeable_bytes: u64,
    /// 用户文档与数据估算占用字节数。
    pub user_bytes: u64,
    /// 应用程序包占用字节数。
    pub apps_bytes: u64,
    /// 系统与其他非用户数据占用字节数。
    pub system_bytes: u64,
}

/// 描述单次空间透镜目录树扫描完成后的会话级统计摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceLensSessionSummary {
    /// 扫描会话唯一标识，用于后续单层懒加载与路径剪枝。
    pub session_id: String,
    /// 规范化后的扫描根目录绝对路径。
    pub root_path: String,
    /// 扫描根目录去重后的实际物理磁盘总占用字节数。
    pub total_scanned_bytes: u64,
    /// 扫描发现的常规文件与符号链接总数。
    pub total_files: u64,
    /// 扫描发现的目录总数（含应用包目录）。
    pub total_directories: u64,
    /// 遍历过程中因权限不足跳过读取的目录总数。
    pub restricted_dir_count: u32,
    /// 通过 `(dev, ino)` 去重避免重复计费的硬链接次数。
    pub hardlink_dedup_count: u64,
    /// 本次全树索引扫描耗时（毫秒）。
    pub duration_ms: u64,
    /// 目标所在磁盘卷的实时空间构成统计。
    pub volume_breakdown: SpaceVolumeBreakdown,
    /// 扫描完成的 Unix 秒级时间戳。
    pub scanned_at_epoch_secs: i64,
}

/// 描述面包屑导航链中的单个祖先目录条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceLensBreadcrumb {
    /// 面包屑展示名称。
    pub name: String,
    /// 面包屑对应的目录绝对路径。
    pub path: String,
}

/// 描述单次按目录路径懒加载返回的单层 Top-N 节点视图与面包屑导航状态。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpaceLensLevelView {
    /// 所属空间透镜扫描会话标识。
    pub session_id: String,
    /// 当前浏览目录的绝对路径。
    pub current_path: String,
    /// 上一级父目录绝对路径（处于会话根目录时为空）。
    pub parent_path: Option<String>,
    /// 从扫描根目录到当前目录的有序面包屑链。
    pub breadcrumbs: Vec<SpaceLensBreadcrumb>,
    /// 当前目录下所有活跃子项的总占用字节数。
    pub total_bytes: u64,
    /// 当前层按占用降序排列的 Top-N 节点（超限时末尾附带聚合节点）。
    pub nodes: Vec<SpaceLensNode>,
}
