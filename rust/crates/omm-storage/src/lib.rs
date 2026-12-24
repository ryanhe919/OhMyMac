//! 提供已发现软件条目的本地内存存储与查询能力。

use std::sync::RwLock;

use omm_domain::SoftwareItem;

/// 管理本地已发现软件条目快照的内存存储仓库。
#[derive(Debug, Default)]
pub struct InMemorySoftwareStore {
    items: RwLock<Vec<SoftwareItem>>,
}

impl InMemorySoftwareStore {
    /// 用新的软件条目列表替换当前保存的全部记录。
    pub fn replace_all(&self, next_items: Vec<SoftwareItem>) {
        if let Ok(mut guard) = self.items.write() {
            *guard = next_items;
        }
    }

    /// 读取当前保存的全部软件条目列表。
    pub fn list_all(&self) -> Vec<SoftwareItem> {
        self.items
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}
