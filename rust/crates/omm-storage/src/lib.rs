use std::sync::RwLock;

use omm_domain::SoftwareItem;

/// Local snapshot & cache repository (in-memory for M0; SQLite + FTS5 in M1/M3).
#[derive(Debug, Default)]
pub struct InMemorySoftwareStore {
    items: RwLock<Vec<SoftwareItem>>,
}

impl InMemorySoftwareStore {
    pub fn replace_all(&self, next_items: Vec<SoftwareItem>) {
        if let Ok(mut guard) = self.items.write() {
            *guard = next_items;
        }
    }

    pub fn list_all(&self) -> Vec<SoftwareItem> {
        self.items
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}
