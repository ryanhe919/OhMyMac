//! 执行第三方云盘文件元数据去重、大文件与陈旧文件筛选、重复分组及回收站分离统计分析。

use std::collections::HashMap;
use std::time::Instant;

use omm_domain::{
    DEFAULT_REMOTE_CLOUD_MAX_ITEMS, HARD_REMOTE_CLOUD_MAX_ITEMS, RemoteCloudAnalysisReport,
    RemoteCloudDuplicateGroup, RemoteCloudDuplicateMatchKind, RemoteCloudFile, RemoteCloudProvider,
    RemoteCloudQuota, RemoteCloudScanConfig,
};
use omm_scanner::now_epoch_secs;

use crate::remote_parsers_dto::compute_age_days;

/// 对已拉取的第三方云盘文件集合执行有界去重、大文件/陈旧/重复分析与回收站分离统计。
pub fn analyze_remote_cloud_files(
    provider: RemoteCloudProvider,
    quota: RemoteCloudQuota,
    files: Vec<RemoteCloudFile>,
    config: &RemoteCloudScanConfig,
) -> RemoteCloudAnalysisReport {
    let started = Instant::now();
    let effective_now = if config.now_epoch_secs > 0 {
        config.now_epoch_secs
    } else {
        now_epoch_secs()
    };
    let effective_limit = resolve_remote_max_items(config.max_items);

    let (deduped, truncated, warnings) =
        deduplicate_and_cap_files(provider, files, effective_limit, effective_now);

    let total_scanned_files = deduped.len() as u64;
    let total_scanned_bytes = deduped
        .iter()
        .fold(0_u64, |acc, f| acc.saturating_add(f.size_bytes));

    let mut active_files = Vec::new();
    let mut trashed_files = Vec::new();
    for file in deduped {
        if file.is_trashed {
            trashed_files.push(file);
        } else {
            active_files.push(file);
        }
    }
    trashed_files.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.remote_id.cmp(&b.remote_id))
    });

    let large_files = collect_large_files(&active_files, config.large_file_min_bytes);
    let stale_files = collect_stale_files(&active_files, config.stale_min_age_days);
    let duplicate_groups = build_duplicate_groups(provider, &active_files);

    let reclaimable_large_bytes = sum_file_bytes(&large_files);
    let reclaimable_stale_bytes = sum_file_bytes(&stale_files);
    let reclaimable_duplicate_bytes = duplicate_groups
        .iter()
        .fold(0_u64, |acc, g| acc.saturating_add(g.reclaimable_bytes));
    let trashed_sum = sum_file_bytes(&trashed_files);
    let trash_bytes = quota.trash_bytes.max(trashed_sum);

    RemoteCloudAnalysisReport {
        provider,
        quota,
        total_scanned_files,
        total_scanned_bytes,
        large_files,
        stale_files,
        duplicate_groups,
        trashed_files,
        reclaimable_large_bytes,
        reclaimable_stale_bytes,
        reclaimable_duplicate_bytes,
        trash_bytes,
        truncated,
        warnings,
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

/// 将单次云端分析的最大条数配置归一化至默认与硬安全上限区间内。
fn resolve_remote_max_items(requested: u32) -> usize {
    let clamped = if requested == 0 {
        DEFAULT_REMOTE_CLOUD_MAX_ITEMS
    } else {
        requested.min(HARD_REMOTE_CLOUD_MAX_ITEMS)
    };
    clamped as usize
}

/// 按远端文件唯一标识采用“最新出现覆盖”语义去重（适配 delta 增量流）、补算闲置天数并按上限截断。
fn deduplicate_and_cap_files(
    provider: RemoteCloudProvider,
    files: Vec<RemoteCloudFile>,
    limit: usize,
    now_secs: i64,
) -> (Vec<RemoteCloudFile>, bool, Vec<String>) {
    let mut index_by_id: HashMap<String, usize> = HashMap::with_capacity(files.len().min(limit));
    let mut accepted = Vec::with_capacity(files.len().min(limit));
    let mut truncated = false;
    let mut warnings = Vec::new();

    for mut file in files {
        let trimmed_id = file.remote_id.trim();
        if trimmed_id.is_empty() {
            continue;
        }
        file.provider = provider;
        file.age_days = compute_age_days(now_secs, file.modified_epoch_secs);
        if let Some(&existing_idx) = index_by_id.get(trimmed_id) {
            accepted[existing_idx] = file;
            continue;
        }
        if accepted.len() >= limit {
            truncated = true;
            continue;
        }
        let next_idx = accepted.len();
        index_by_id.insert(trimmed_id.to_string(), next_idx);
        accepted.push(file);
    }

    if truncated {
        warnings.push(format!(
            "{} file list exceeded the {} item safety cap and was truncated.",
            provider.display_name(),
            limit
        ));
    }
    (accepted, truncated, warnings)
}

/// 筛选并按体积降序排列达到阈值的云端大文件。
fn collect_large_files(active: &[RemoteCloudFile], min_bytes: u64) -> Vec<RemoteCloudFile> {
    let mut large: Vec<RemoteCloudFile> = active
        .iter()
        .filter(|file| file.size_bytes >= min_bytes)
        .cloned()
        .collect();
    large.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.modified_epoch_secs.cmp(&b.modified_epoch_secs))
            .then_with(|| a.remote_id.cmp(&b.remote_id))
    });
    large
}

/// 筛选并按体积与闲置天数降序排列达到阈值的云端陈旧文件。
fn collect_stale_files(active: &[RemoteCloudFile], min_age_days: u32) -> Vec<RemoteCloudFile> {
    let mut stale: Vec<RemoteCloudFile> = active
        .iter()
        .filter(|file| file.age_days >= min_age_days)
        .cloned()
        .collect();
    stale.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.age_days.cmp(&a.age_days))
            .then_with(|| a.remote_id.cmp(&b.remote_id))
    });
    stale
}

/// 按内容哈希优先、无哈希回退同名同大小的两层策略归并云端重复文件分组并按最新修改排序。
fn build_duplicate_groups(
    provider: RemoteCloudProvider,
    active: &[RemoteCloudFile],
) -> Vec<RemoteCloudDuplicateGroup> {
    let mut by_hash: HashMap<(String, u64), Vec<RemoteCloudFile>> = HashMap::new();
    let mut by_name_size: HashMap<(String, u64), Vec<RemoteCloudFile>> = HashMap::new();

    for file in active {
        if file.size_bytes == 0 {
            continue;
        }
        let normalized_hash = file
            .content_hash
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_string);
        if let Some(hash) = normalized_hash {
            by_hash
                .entry((hash, file.size_bytes))
                .or_default()
                .push(file.clone());
        } else {
            let normalized_name = file.name.trim().to_ascii_lowercase();
            if !normalized_name.is_empty() {
                by_name_size
                    .entry((normalized_name, file.size_bytes))
                    .or_default()
                    .push(file.clone());
            }
        }
    }

    let mut groups = Vec::new();
    append_duplicate_buckets(
        provider,
        RemoteCloudDuplicateMatchKind::ContentHash,
        by_hash,
        &mut groups,
    );
    append_duplicate_buckets(
        provider,
        RemoteCloudDuplicateMatchKind::NameAndSize,
        by_name_size,
        &mut groups,
    );

    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.group_id.cmp(&b.group_id))
    });
    groups
}

/// 将条目数不少于 2 的候选桶转换为保留最新主本在首位的确定性重复分组。
fn append_duplicate_buckets(
    provider: RemoteCloudProvider,
    match_kind: RemoteCloudDuplicateMatchKind,
    buckets: HashMap<(String, u64), Vec<RemoteCloudFile>>,
    out: &mut Vec<RemoteCloudDuplicateGroup>,
) {
    let kind_tag = match match_kind {
        RemoteCloudDuplicateMatchKind::ContentHash => "hash",
        RemoteCloudDuplicateMatchKind::NameAndSize => "name_size",
    };
    for ((match_key, size_bytes), mut members) in buckets {
        if members.len() < 2 {
            continue;
        }
        members.sort_by(|a, b| {
            b.modified_epoch_secs
                .cmp(&a.modified_epoch_secs)
                .then_with(|| a.remote_id.cmp(&b.remote_id))
        });
        let redundant_count = (members.len().saturating_sub(1)) as u64;
        let reclaimable_bytes = size_bytes.saturating_mul(redundant_count);
        let group_id = make_group_id(provider, kind_tag, &match_key, size_bytes);
        out.push(RemoteCloudDuplicateGroup {
            group_id,
            provider,
            match_kind,
            match_key,
            size_bytes,
            reclaimable_bytes,
            files: members,
        });
    }
}

/// 基于提供方、匹配模式、匹配键与字节数生成无碰撞确定性重复分组标识。
fn make_group_id(
    provider: RemoteCloudProvider,
    kind_tag: &str,
    match_key: &str,
    size_bytes: u64,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(provider.id().as_bytes());
    hasher.update(b":");
    hasher.update(kind_tag.as_bytes());
    hasher.update(b":");
    hasher.update(match_key.as_bytes());
    hasher.update(b":");
    hasher.update(&size_bytes.to_le_bytes());
    let digest = hasher.finalize();
    let hex = digest.to_hex();
    let short_hex = hex.as_str().get(..16).unwrap_or(hex.as_str());
    format!("rdup:{}:{kind_tag}:{short_hex}", provider.id())
}

/// 以饱和加法计算文件列表的总字节大小，杜绝整数溢出。
fn sum_file_bytes(files: &[RemoteCloudFile]) -> u64 {
    files
        .iter()
        .fold(0_u64, |acc, file| acc.saturating_add(file.size_bytes))
}
