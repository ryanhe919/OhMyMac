//! 实现基于时间窗口滑动与 8x8 位精确多索引哈希的相似图片第一阶段高速预分桶算法。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};

use omm_domain::{DomainError, SimilarImageBucket, SimilarImageCandidate};

use crate::similar_images_hash::hamming_distance;

const MIH_BAND_COUNT: usize = 8; // 64 位感知哈希切分的多索引波段数量（8 x 8 位）
const MIH_SLOT_COUNT: usize = 256; // 单个 8 位哈希波段的槽位容量
const MIH_EXACT_MAX_HAMMING: u32 = 15; // 8 波段 1 比特容错多索引检索保证零漏检的最大汉明距离

/// 维护第一阶段分桶阶段连通分量合并的轻量并查集数据结构。
struct DisjointSet {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl DisjointSet {
    /// 初始化包含指定节点数量的独立并查集。
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
            rank: vec![0; len],
        }
    }

    /// 查找指定节点的连通分量代表根并执行路径压缩。
    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let next = self.parent[x];
            self.parent[x] = self.parent[next];
            x = next;
        }
        x
    }

    /// 按秩合并两个节点所在的连通分量。
    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        if self.rank[ra] < self.rank[rb] {
            self.parent[ra] = rb;
        } else if self.rank[ra] > self.rank[rb] {
            self.parent[rb] = ra;
        } else {
            self.parent[rb] = ra;
            self.rank[ra] = self.rank[ra].saturating_add(1);
        }
    }
}

/// 封装多波段局部敏感哈希分桶阶段共享的候选集合、时间戳与窗口参数。
struct BucketContext<'a> {
    candidates: &'a [SimilarImageCandidate],
    timestamps: &'a [i64],
    time_window_secs: u64,
    max_hamming_distance: u32,
}

/// 使用时间窗口滑动与 8x8 位精确多索引哈希将候选图片按感知哈希距离快速分桶。
pub(crate) fn cluster_candidates_impl(
    mut candidates: Vec<SimilarImageCandidate>,
    time_window_secs: u64,
    max_hamming_distance: u32,
    cancel_flag: &AtomicBool,
) -> Result<Vec<SimilarImageBucket>, DomainError> {
    ensure_bucketing_not_cancelled(cancel_flag)?;
    if candidates.len() < 2 {
        return Ok(Vec::new());
    }
    candidates.sort_by(|a, b| {
        effective_timestamp(a)
            .cmp(&effective_timestamp(b))
            .then_with(|| a.path.cmp(&b.path))
    });

    let timestamps: Vec<i64> = candidates.iter().map(effective_timestamp).collect();
    let ctx = BucketContext {
        candidates: &candidates,
        timestamps: &timestamps,
        time_window_secs,
        max_hamming_distance,
    };
    let mut dsu = DisjointSet::new(candidates.len());

    if max_hamming_distance <= MIH_EXACT_MAX_HAMMING {
        index_and_union_by_hash(&ctx, true, &mut dsu, cancel_flag)?;
        index_and_union_by_hash(&ctx, false, &mut dsu, cancel_flag)?;
    } else {
        union_windowed_fallback(&ctx, &mut dsu, cancel_flag)?;
    }

    Ok(collect_buckets(candidates, &mut dsu))
}

/// 使用 8 波段 1 比特容错多索引哈希表在近线性时间内合并满足汉明距离与时间窗口的图片对。
fn index_and_union_by_hash(
    ctx: &BucketContext<'_>,
    use_dhash: bool,
    dsu: &mut DisjointSet,
    cancel_flag: &AtomicBool,
) -> Result<(), DomainError> {
    let mut bands: Vec<Vec<VecDeque<u32>>> = (0..MIH_BAND_COUNT)
        .map(|_| vec![VecDeque::new(); MIH_SLOT_COUNT])
        .collect();
    let mut exact_seen: HashMap<u64, u32> = HashMap::new();

    for (idx, candidate) in ctx.candidates.iter().enumerate() {
        if idx.is_multiple_of(256) {
            ensure_bucketing_not_cancelled(cancel_flag)?;
        }
        let hash = if use_dhash {
            candidate.dhash
        } else {
            candidate.phash
        };
        let ts = ctx.timestamps[idx];
        if try_union_exact_hash(ctx, idx, ts, hash, &mut exact_seen, dsu) {
            continue;
        }
        probe_bands_and_union(ctx, idx, ts, hash, &mut bands, dsu);
        for (band_idx, band) in bands.iter_mut().enumerate() {
            let slot = ((hash >> (band_idx * 8)) & 0xFF) as usize;
            band[slot].push_back(idx as u32);
        }
    }
    Ok(())
}

/// 若当前候选与近期已有完全相同哈希值且在时间窗口内，直接并查集合并并更新最新时间戳索引。
fn try_union_exact_hash(
    ctx: &BucketContext<'_>,
    idx: usize,
    ts: i64,
    hash: u64,
    exact_seen: &mut HashMap<u64, u32>,
    dsu: &mut DisjointSet,
) -> bool {
    if let Some(&prev_u32) = exact_seen.get(&hash) {
        let prev = prev_u32 as usize;
        if within_time_window(ts, ctx.timestamps[prev], ctx.time_window_secs) {
            dsu.union(prev, idx);
            exact_seen.insert(hash, idx as u32);
            return ctx.time_window_secs == 0;
        }
    }
    exact_seen.insert(hash, idx as u32);
    false
}

/// 在 8 个 8 位波段内检索精确槽位及全部 1 比特翻转近邻槽位并合并满足条件的图片对。
fn probe_bands_and_union(
    ctx: &BucketContext<'_>,
    idx: usize,
    ts: i64,
    hash: u64,
    bands: &mut [Vec<VecDeque<u32>>],
    dsu: &mut DisjointSet,
) {
    let curr = &ctx.candidates[idx];
    for (band_idx, band) in bands.iter_mut().enumerate() {
        let base_byte = ((hash >> (band_idx * 8)) & 0xFF) as usize;
        let probes = [
            base_byte,
            base_byte ^ 1,
            base_byte ^ 2,
            base_byte ^ 4,
            base_byte ^ 8,
            base_byte ^ 16,
            base_byte ^ 32,
            base_byte ^ 64,
            base_byte ^ 128,
        ];
        for slot in probes {
            let queue = &mut band[slot];
            evict_expired_from_queue(queue, ts, ctx.timestamps, ctx.time_window_secs);
            for &other_u32 in queue.iter() {
                let other = other_u32 as usize;
                if dsu.find(idx) == dsu.find(other) {
                    continue;
                }
                let peer = &ctx.candidates[other];
                let min_dist = hamming_distance(curr.dhash, peer.dhash)
                    .min(hamming_distance(curr.phash, peer.phash));
                if min_dist <= ctx.max_hamming_distance {
                    dsu.union(idx, other);
                }
            }
        }
    }
}

/// 当调用方指定超过 15 的宽汉明距离阈值时，在滑动时间窗口内执行精确兜底比对。
fn union_windowed_fallback(
    ctx: &BucketContext<'_>,
    dsu: &mut DisjointSet,
    cancel_flag: &AtomicBool,
) -> Result<(), DomainError> {
    let mut left = 0usize;
    for right in 0..ctx.candidates.len() {
        if right.is_multiple_of(64) {
            ensure_bucketing_not_cancelled(cancel_flag)?;
        }
        let ts_r = ctx.timestamps[right];
        while ctx.time_window_secs > 0
            && left < right
            && !within_time_window(ts_r, ctx.timestamps[left], ctx.time_window_secs)
        {
            left += 1;
        }
        let curr = &ctx.candidates[right];
        for prev in left..right {
            if dsu.find(right) == dsu.find(prev) {
                continue;
            }
            let peer = &ctx.candidates[prev];
            let min_dist = hamming_distance(curr.dhash, peer.dhash)
                .min(hamming_distance(curr.phash, peer.phash));
            if min_dist <= ctx.max_hamming_distance {
                dsu.union(right, prev);
            }
        }
    }
    Ok(())
}

/// 从单波段槽位队列头部弹出早于当前滑动时间窗口下界的过期候选索引。
fn evict_expired_from_queue(
    queue: &mut VecDeque<u32>,
    current_ts: i64,
    timestamps: &[i64],
    time_window_secs: u64,
) {
    if time_window_secs == 0 {
        return;
    }
    while let Some(&front) = queue.front() {
        if within_time_window(current_ts, timestamps[front as usize], time_window_secs) {
            break;
        }
        let _ = queue.pop_front();
    }
}

/// 将并查集中包含至少两张图片的连通分量规整排序并封装为确定性相似候选桶列表。
fn collect_buckets(
    candidates: Vec<SimilarImageCandidate>,
    dsu: &mut DisjointSet,
) -> Vec<SimilarImageBucket> {
    let mut grouped: HashMap<usize, Vec<SimilarImageCandidate>> = HashMap::new();
    for (idx, candidate) in candidates.into_iter().enumerate() {
        let root = dsu.find(idx);
        grouped.entry(root).or_default().push(candidate);
    }

    let mut buckets: Vec<Vec<SimilarImageCandidate>> = grouped
        .into_values()
        .filter(|members| members.len() >= 2)
        .map(|mut members| {
            members.sort_by(|a, b| a.path.cmp(&b.path));
            members
        })
        .collect();

    buckets.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a[0].path.cmp(&b[0].path))
    });

    buckets
        .into_iter()
        .enumerate()
        .map(|(index, members)| {
            let suffix: String = members[0]
                .id
                .strip_prefix("simimg:")
                .unwrap_or(&members[0].id)
                .chars()
                .take(8)
                .collect();
            SimilarImageBucket {
                bucket_id: format!("bucket:{index:04}:{suffix}"),
                candidates: members,
            }
        })
        .collect()
}

/// 返回用于时间窗口分桶的有效时间戳（优先采用 EXIF 拍摄时间，否则回退至文件修改时间）。
fn effective_timestamp(candidate: &SimilarImageCandidate) -> i64 {
    candidate
        .captured_epoch_secs
        .unwrap_or(candidate.modified_epoch_secs)
}

/// 判断两个时间戳是否落在指定秒级拍摄时间窗口范围内（0 表示不限制时间间隔）。
fn within_time_window(lhs: i64, rhs: i64, window_secs: u64) -> bool {
    window_secs == 0 || lhs.abs_diff(rhs) <= window_secs
}

/// 检查分桶期间的协作取消标记并在已取消时立即中止返回领域错误。
fn ensure_bucketing_not_cancelled(flag: &AtomicBool) -> Result<(), DomainError> {
    if flag.load(Ordering::Relaxed) {
        return Err(DomainError::ProviderFailure {
            provider: "similar_images".to_string(),
            message: "similar images scan cancelled".to_string(),
        });
    }
    Ok(())
}
