//! 验证指标采样器后台模式废纸篓冷启动采样、TTL 过期重采及废纸篓与可清除空间缓存失效逻辑。

use std::time::{Duration, Instant};

use super::{SystemMetricsSampler, TRASH_BG_CACHE_TTL, TRASH_CACHE_TTL};

/// 验证后台模式在冷启动、TTL 过期与主动失效后均重新采样废纸篓，且在 TTL 内命中缓存。
#[test]
fn background_mode_trash_sampling_respects_cold_start_ttl_and_invalidation() {
    let mut sampler = SystemMetricsSampler::new();
    assert!(sampler.cached_trash_bytes.is_none());

    let t0 = Instant::now();
    let cold_bytes = sampler.sample_trash_bytes(t0, false, &[]);
    assert!(sampler.cached_trash_bytes.is_some());
    assert_eq!(sampler.cached_trash_bytes.map(|(b, _)| b), Some(cold_bytes));

    let sentinel = 777_777_777u64;
    sampler.cached_trash_bytes = Some((sentinel, t0));
    let within_bg_ttl = t0 + TRASH_BG_CACHE_TTL - Duration::from_secs(1);
    assert_eq!(
        sampler.sample_trash_bytes(within_bg_ttl, false, &[]),
        sentinel
    );

    let past_active_ttl = t0 + TRASH_CACHE_TTL + Duration::from_secs(1);
    let refreshed_active = sampler.sample_trash_bytes(past_active_ttl, true, &[]);
    assert_ne!(refreshed_active, sentinel);

    sampler.cached_trash_bytes = Some((sentinel, t0));
    let past_bg_ttl = t0 + TRASH_BG_CACHE_TTL + Duration::from_secs(1);
    let refreshed_bg = sampler.sample_trash_bytes(past_bg_ttl, false, &[]);
    assert_ne!(refreshed_bg, sentinel);

    sampler.cached_trash_bytes = Some((sentinel, t0));
    sampler.invalidate_trash_cache();
    assert!(sampler.cached_trash_bytes.is_none());
    let after_invalidate = sampler.sample_trash_bytes(t0, false, &[]);
    assert_ne!(after_invalidate, sentinel);
    assert!(sampler.cached_trash_bytes.is_some());
}

/// 验证主动调用 `invalidate_purgeable_cache` 会立即清空 APFS 可清除空间短期缓存。
#[test]
fn invalidate_purgeable_cache_clears_cached_entry() {
    let mut sampler = SystemMetricsSampler::new();
    let now = Instant::now();
    sampler.cached_purgeable = Some((1_073_741_824, now));
    assert!(sampler.cached_purgeable.is_some());

    sampler.invalidate_purgeable_cache();
    assert!(sampler.cached_purgeable.is_none());
}
