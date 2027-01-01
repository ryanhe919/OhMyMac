//! 管理智能养护轻量软件更新缓存的读写、权威多渠道同步落盘与忽略规则过滤。

use std::collections::HashSet;

use omm_domain::IgnoreScope;

use crate::OhMyMacEngine;
use crate::smart_care::SNAPSHOT_KEY_OUTDATED_CACHE;
use crate::smart_care_prune::now_epoch_secs;

const OUTDATED_CACHE_TTL_SECS: i64 = 600; // 轻量更新检查缓存有效秒数（10 分钟）

/// 封装有效期内的软件更新缓存标识列表、可选权威资产总数与来源标记。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CachedOutdatedSnapshot {
    pub(crate) ids: Vec<String>,
    pub(crate) installed_count: Option<usize>,
    pub(crate) authoritative: bool,
}

/// 读取仍在有效期内的更新检查缓存快照，兼容仅含标识数组的旧快照格式。
pub(crate) fn load_fresh_outdated_cache(engine: &OhMyMacEngine) -> Option<CachedOutdatedSnapshot> {
    let snapshot = engine
        .persistent_store
        .load_scan_snapshot(SNAPSHOT_KEY_OUTDATED_CACHE)
        .ok()??;
    let age = now_epoch_secs().saturating_sub(snapshot.updated_at_epoch_secs);
    if !(0..=OUTDATED_CACHE_TTL_SECS).contains(&age) {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(&snapshot.payload_json).ok()?;
    let arr = parsed.get("ids")?.as_array()?;
    let ids = arr
        .iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect();
    let installed_count = parsed
        .get("installed_count")
        .and_then(|v| v.as_u64())
        .and_then(|n| usize::try_from(n).ok());
    let authoritative = parsed
        .get("authoritative")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Some(CachedOutdatedSnapshot {
        ids,
        installed_count,
        authoritative,
    })
}

/// 将完整无异常探测到的待更新标识列表写入轻量快照缓存。
pub(crate) fn save_outdated_cache(engine: &OhMyMacEngine, ids: &[String]) {
    let payload = serde_json::json!({ "ids": ids });
    if let Ok(serialized) = serde_json::to_string(&payload) {
        let _ = engine
            .persistent_store
            .save_scan_snapshot(SNAPSHOT_KEY_OUTDATED_CACHE, &serialized);
    }
}

/// 将应用管理多渠道检查产出的权威软件总数与待更新标识写入持久化缓存。
pub(crate) fn save_authoritative_outdated_cache(
    engine: &OhMyMacEngine,
    installed_count: usize,
    ids: &[String],
) {
    let payload = serde_json::json!({
        "ids": ids,
        "installed_count": installed_count,
        "authoritative": true,
    });
    if let Ok(serialized) = serde_json::to_string(&payload) {
        let _ = engine
            .persistent_store
            .save_scan_snapshot(SNAPSHOT_KEY_OUTDATED_CACHE, &serialized);
    }
}

/// 统计待更新标识列表中未被全局或应用作用域忽略规则排除的条目数量。
pub(crate) fn count_non_ignored_update_ids(engine: &OhMyMacEngine, ids: &[String]) -> u32 {
    let mut count = 0u32;
    for id in ids {
        let token = id.rsplit(':').next().unwrap_or(id);
        let ignored_by_id = engine
            .is_ignored(IgnoreScope::Applications, id)
            .unwrap_or(false);
        let ignored_by_token = engine
            .is_ignored(IgnoreScope::Applications, token)
            .unwrap_or(false);
        if !ignored_by_id && !ignored_by_token {
            count = count.saturating_add(1);
        }
    }
    count
}

/// 去重并修剪空白字符串，返回保序的非空待更新标识列表。
pub(crate) fn dedup_non_empty_ids(raw_ids: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut result = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            result.push(trimmed.to_string());
        }
    }
    result
}
