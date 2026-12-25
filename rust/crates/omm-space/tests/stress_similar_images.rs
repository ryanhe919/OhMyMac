//! 验证 5,000 张全量同窗口活跃与无窗口（Broad）负载下的多索引哈希高距离召回性能与中途并发取消。

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use omm_domain::{SimilarImageBucket, SimilarImageCandidate};
use omm_space::{SimilarImagesService, hamming_distance};

type TestResult = Result<(), Box<dyn Error>>;

const STRESS_TOTAL_IMAGES: usize = 5_000; // 压测合成候选图片总数量
const STRESS_BURST_GROUPS: usize = 64; // 采用 64 阶正交 Walsh-Hadamard 码字的连拍相似分组数量
const STRESS_BURST_SIZE: usize = 4; // 每个连拍相似分组包含的近似图片张数（含 0/10/12/14 位扰动）
const STRESS_MAX_HAMMING: u32 = 14; // 压测检验 8 波段 1 比特容错多索引检索的高汉明距离阈值
const STRESS_MAX_DURATION_MS: u128 = 5_000; // 单轮 5,000 张图片全量分桶允许的最大耗时上限毫秒数
const BASE_EPOCH_SECS: i64 = 1_760_000_000; // 合成拍摄时间戳基准秒值
const ACTIVE_WINDOW_SPAN_SECS: i64 = 43_200; // 全部 5,000 张图片压缩在 12 小时活跃窗口内的跨度秒数

/// 使用确定性 SplitMix64 伪随机混合生成分布均匀的 64 位感知哈希值。
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// 生成第 row 行 64 阶 Walsh-Hadamard 正交码字，任意不同行之间汉明距离恒等于 32。
fn walsh_hadamard_64(row: usize) -> u64 {
    let mut word = 0u64;
    for col in 0..64 {
        if ((row & col).count_ones() & 1) == 1 {
            word |= 1u64 << col;
        }
    }
    word
}

/// 构造确定性的合成候选图片记录用于全窗口活跃高容量分桶压测。
fn make_candidate(
    idx: usize,
    dhash: u64,
    phash: u64,
    captured_epoch_secs: i64,
) -> SimilarImageCandidate {
    SimilarImageCandidate {
        id: format!("simimg:stress:{idx:05}"),
        path: format!("/Users/stress/Pictures/IMG_{idx:05}.HEIC"),
        file_name: format!("IMG_{idx:05}.HEIC"),
        size_bytes: 3_200_000 + (idx as u64 * 137) % 1_500_000,
        width: 4032,
        height: 3024,
        dhash,
        phash,
        captured_epoch_secs: Some(captured_epoch_secs),
        modified_epoch_secs: captured_epoch_secs,
        exif_score: 85,
        format: "HEIC".to_string(),
    }
}

/// 返回按全 8 波段分散排布的嵌套位翻转掩码（0、10、12、14 位翻转）以真实压测 1 比特容错多索引召回。
fn nested_high_hamming_mask(member: usize) -> u64 {
    let bits: [u32; 14] = [0, 8, 16, 24, 32, 40, 48, 56, 3, 11, 19, 27, 35, 43];
    let flip_count = match member {
        0 => 0,
        1 => 10,
        2 => 12,
        _ => 14,
    };
    let mut mask = 0u64;
    for &bit in bits.iter().take(flip_count) {
        mask |= 1u64 << bit;
    }
    mask
}

/// 生成 5,000 张全部落在 12 小时同一活跃窗口内、含 64 组正交连拍（10-14 位扰动）与 4,744 张背景图的候选集。
fn build_5000_active_window_candidates() -> Vec<SimilarImageCandidate> {
    let burst_total = STRESS_BURST_GROUPS * STRESS_BURST_SIZE;
    let unique_count = STRESS_TOTAL_IMAGES - burst_total;
    let mut candidates = Vec::with_capacity(STRESS_TOTAL_IMAGES);
    let d_salt = 0x5A3C_91E7_2B4D_80F1u64;
    let p_salt = 0xA1E4_6D28_C379_50B2u64;

    for group_idx in 0..STRESS_BURST_GROUPS {
        let base_d = walsh_hadamard_64(group_idx) ^ d_salt;
        let base_p = walsh_hadamard_64((group_idx + 17) % 64) ^ p_salt;
        let group_ts = BASE_EPOCH_SECS
            + ((group_idx as i64) * ACTIVE_WINDOW_SPAN_SECS) / (STRESS_BURST_GROUPS as i64);
        for member in 0..STRESS_BURST_SIZE {
            let mask = nested_high_hamming_mask(member);
            let idx = group_idx * STRESS_BURST_SIZE + member;
            candidates.push(make_candidate(
                idx,
                base_d ^ mask,
                base_p ^ mask.rotate_left(4),
                group_ts + (member as i64) * 3,
            ));
        }
    }

    for u in 0..unique_count {
        let idx = burst_total + u;
        let ts = BASE_EPOCH_SECS + ((u as i64) * ACTIVE_WINDOW_SPAN_SECS) / (unique_count as i64);
        let d = splitmix64(500_000 + u as u64 * 2);
        let p = splitmix64(500_001 + u as u64 * 2);
        candidates.push(make_candidate(idx, d, p, ts));
    }
    candidates
}

/// 校验全部 64 组 10-14 位高汉明距离连拍均被 100% 召回且每个分桶内的每张图均满足精确距离阈值。
fn assert_all_planted_bursts_recalled(
    buckets: &[SimilarImageBucket],
    max_hamming: u32,
) -> TestResult {
    let mut bucket_index_by_id = HashMap::new();
    for (b_idx, bucket) in buckets.iter().enumerate() {
        assert!(bucket.candidates.len() >= 2);
        for cand in &bucket.candidates {
            bucket_index_by_id.insert(cand.id.as_str(), b_idx);
            let has_close_peer = bucket.candidates.iter().any(|peer| {
                peer.id != cand.id
                    && hamming_distance(cand.dhash, peer.dhash)
                        .min(hamming_distance(cand.phash, peer.phash))
                        <= max_hamming
            });
            assert!(has_close_peer, "bucket contains outlier {}", cand.id);
        }
    }

    let mut distinct_burst_buckets = HashSet::new();
    for g in 0..STRESS_BURST_GROUPS {
        let base_idx = g * STRESS_BURST_SIZE;
        let first_id = format!("simimg:stress:{base_idx:05}");
        let expected_bucket = *bucket_index_by_id
            .get(first_id.as_str())
            .ok_or_else(|| format!("missing burst group {g} anchor"))?;
        assert!(
            distinct_burst_buckets.insert(expected_bucket),
            "distinct orthogonal burst groups merged into bucket {expected_bucket}"
        );
        for m in 1..STRESS_BURST_SIZE {
            let member_id = format!("simimg:stress:{:05}", base_idx + m);
            let actual_bucket = *bucket_index_by_id
                .get(member_id.as_str())
                .ok_or_else(|| format!("missing burst {g} member {m}"))?;
            assert_eq!(actual_bucket, expected_bucket);
        }
    }
    Ok(())
}

/// 验证 5,000 张全部共处于同一活跃时间窗口内及 Broad 无时间窗模式下的高汉明距离（10-14 位）召回与速度。
#[test]
fn stress_5000_active_window_and_broad_mode_mih_recall_and_speed() -> TestResult {
    let candidates = build_5000_active_window_candidates();
    assert_eq!(candidates.len(), STRESS_TOTAL_IMAGES);

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let started_windowed = Instant::now();
    let windowed_buckets = SimilarImagesService::cluster_candidates(
        candidates.clone(),
        86_400,
        STRESS_MAX_HAMMING,
        &cancel_flag,
    )?;
    let windowed_ms = started_windowed.elapsed().as_millis();

    assert!(
        windowed_ms <= STRESS_MAX_DURATION_MS,
        "5,000-image active-window MIH exceeded budget: {windowed_ms}ms"
    );
    assert_all_planted_bursts_recalled(&windowed_buckets, STRESS_MAX_HAMMING)?;

    let started_broad = Instant::now();
    let broad_buckets =
        SimilarImagesService::cluster_candidates(candidates, 0, STRESS_MAX_HAMMING, &cancel_flag)?;
    let broad_ms = started_broad.elapsed().as_millis();

    assert!(
        broad_ms <= STRESS_MAX_DURATION_MS,
        "5,000-image broad-mode (window=0) MIH exceeded budget: {broad_ms}ms"
    );
    assert_all_planted_bursts_recalled(&broad_buckets, STRESS_MAX_HAMMING)?;
    assert_eq!(windowed_buckets, broad_buckets);
    Ok(())
}

/// 验证在 20,000 张候选聚类运行中途由后台线程并发置位取消标志时，分桶任务立即中止返回错误。
#[test]
fn stress_mid_execution_concurrent_cancellation_aborts_promptly() {
    let total = 20_000usize;
    let mut candidates = Vec::with_capacity(total);
    for idx in 0..total {
        let hash = splitmix64(idx as u64 + 77);
        candidates.push(make_candidate(
            idx,
            hash,
            hash.rotate_left(13),
            BASE_EPOCH_SECS + (idx as i64 % 3_600),
        ));
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let bg_flag = Arc::clone(&cancel_flag);
    let trigger = thread::spawn(move || {
        thread::sleep(Duration::from_millis(2));
        bg_flag.store(true, Ordering::SeqCst);
    });

    let result = SimilarImagesService::cluster_candidates(candidates, 0, 16, &cancel_flag);
    let _ = trigger.join();
    assert!(result.is_err());
}
