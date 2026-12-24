//! 验证 5,000 张合成图片的近线性多波段快速分桶性能、精确分组核算与协作取消响应性。

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use omm_domain::SimilarImageCandidate;
use omm_space::{SimilarImagesService, hamming_distance};

type TestResult = Result<(), Box<dyn Error>>;

const STRESS_TOTAL_IMAGES: usize = 5_000; // 压测合成候选图片总数量
const STRESS_BURST_GROUPS: usize = 250; // 压测包含的连拍相似分组数量
const STRESS_BURST_SIZE: usize = 4; // 每个连拍相似分组包含的近似图片张数
const STRESS_MAX_DURATION_MS: u128 = 5_000; // 5,000 张图片分桶允许的最大耗时上限毫秒数
const BASE_EPOCH_SECS: i64 = 1_760_000_000; // 合成拍摄时间戳基准秒值

/// 使用确定性 SplitMix64 伪随机混合生成分布均匀的 64 位感知哈希值。
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// 构造确定性的合成候选图片记录用于高容量分桶压测。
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

/// 构造彼此汉明距离至少大于 20 的非冲突基础哈希集合以验证零误聚精确核算。
fn generate_well_separated_hashes(count: usize) -> Vec<(u64, u64)> {
    let mut seeds = Vec::with_capacity(count);
    let mut state = 1u64;
    while seeds.len() < count {
        let d = splitmix64(state);
        state = state.wrapping_add(1);
        let p = splitmix64(state ^ 0xA5A5_5A5A_1234_5678);
        state = state.wrapping_add(1);
        let far = seeds
            .iter()
            .rev()
            .take(32)
            .all(|&(ed, ep)| hamming_distance(d, ed) >= 22 && hamming_distance(p, ep) >= 22);
        if far {
            seeds.push((d, p));
        }
    }
    seeds
}

/// 验证 5,000 张合成图片（含 250 组 4 连拍与 4,000 张独立图）在有界耗时内精准完成分桶且零死锁。
#[test]
fn stress_5000_synthetic_images_cluster_within_bounded_time() -> TestResult {
    let burst_total = STRESS_BURST_GROUPS * STRESS_BURST_SIZE;
    let unique_count = STRESS_TOTAL_IMAGES - burst_total;
    let burst_bases = generate_well_separated_hashes(STRESS_BURST_GROUPS);
    let mut candidates = Vec::with_capacity(STRESS_TOTAL_IMAGES);

    for (group_idx, &(base_d, base_p)) in burst_bases.iter().enumerate() {
        let group_ts = BASE_EPOCH_SECS + (group_idx as i64) * 200_000;
        for member in 0..STRESS_BURST_SIZE {
            let jitter_mask = match member {
                0 => 0u64,
                1 => (1u64 << 3) | (1u64 << 19) | (1u64 << 42),
                2 => (1u64 << 5) | (1u64 << 11) | (1u64 << 29) | (1u64 << 55),
                _ => (1u64 << 7) | (1u64 << 21) | (1u64 << 36) | (1u64 << 48) | (1u64 << 61),
            };
            let idx = group_idx * STRESS_BURST_SIZE + member;
            candidates.push(make_candidate(
                idx,
                base_d ^ jitter_mask,
                base_p ^ (jitter_mask.rotate_left(7)),
                group_ts + (member as i64) * 4,
            ));
        }
    }

    for u in 0..unique_count {
        let idx = burst_total + u;
        let ts = BASE_EPOCH_SECS + ((STRESS_BURST_GROUPS + u + 10) as i64) * 200_000;
        let d = splitmix64(100_000 + u as u64 * 2);
        let p = splitmix64(100_001 + u as u64 * 2);
        candidates.push(make_candidate(idx, d, p, ts));
    }

    assert_eq!(candidates.len(), STRESS_TOTAL_IMAGES);

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let buckets = SimilarImagesService::cluster_candidates(candidates, 86_400, 12, &cancel_flag)?;
    let elapsed_ms = started.elapsed().as_millis();

    assert!(
        elapsed_ms <= STRESS_MAX_DURATION_MS,
        "5,000-image bucketing exceeded budget: {elapsed_ms}ms"
    );
    assert_eq!(buckets.len(), STRESS_BURST_GROUPS);
    let bucketed_total: usize = buckets.iter().map(|b| b.candidates.len()).sum();
    assert_eq!(bucketed_total, burst_total);
    assert!(
        buckets
            .iter()
            .all(|b| b.candidates.len() == STRESS_BURST_SIZE)
    );
    Ok(())
}

/// 验证当调用方置位协作取消标志时，5,000 张图片分桶任务立即中止并返回取消错误。
#[test]
fn stress_bucketing_respects_immediate_cancellation() {
    let mut candidates = Vec::with_capacity(STRESS_TOTAL_IMAGES);
    for idx in 0..STRESS_TOTAL_IMAGES {
        let hash = splitmix64(idx as u64 + 42);
        candidates.push(make_candidate(
            idx,
            hash,
            hash.rotate_left(13),
            BASE_EPOCH_SECS,
        ));
    }
    let cancel_flag = Arc::new(AtomicBool::new(true));
    let result = SimilarImagesService::cluster_candidates(candidates, 86_400, 12, &cancel_flag);
    assert!(result.is_err());
}
