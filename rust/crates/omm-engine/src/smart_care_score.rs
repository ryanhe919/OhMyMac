//! 提供跨平台磁盘空间探测、透明可解释的 Mac 健康评分计算与智能养护建议生成逻辑。

#[cfg(unix)]
use std::ffi::CString;

use omm_domain::{
    HealthGrade, HealthScoreFactor, MacHealthScore, RecommendationPriority, SmartCareRecommendation,
};

const BASE_HEALTH_SCORE: i32 = 100; // 健康评分初始满分基准值
const DISK_LOW_WARN_RATIO: f64 = 0.25; // 磁盘可用空间低于 25% 触发轻度扣分阈值
const DISK_MODERATE_WARN_RATIO: f64 = 0.15; // 磁盘可用空间低于 15% 触发中度扣分阈值
const DISK_CRITICAL_RATIO: f64 = 0.10; // 磁盘可用空间低于 10% 触发严重扣分阈值
const DISK_EMERGENCY_RATIO: f64 = 0.05; // 磁盘可用空间低于 5% 触发紧急扣分阈值
const CLEANUP_RECENT_DAYS: u32 = 7; // 最近 7 天内已执行养护不扣分阈值
const CLEANUP_MILD_STALE_DAYS: u32 = 21; // 超过 7 天至 21 天未养护轻度扣分上限
const CLEANUP_MODERATE_STALE_DAYS: u32 = 45; // 超过 21 天至 45 天未养护中度扣分上限
const OUTDATED_MILD_LIMIT: u32 = 3; // 待更新软件轻度扣分数量上限
const OUTDATED_MODERATE_LIMIT: u32 = 8; // 待更新软件中度扣分数量上限
const JUNK_LOW_BYTES: u64 = 500_000_000; // 可回收冗余开始扣分阈值（500 MB）
const JUNK_MEDIUM_BYTES: u64 = 2_000_000_000; // 可回收冗余中度扣分阈值（2 GB）
const JUNK_HIGH_BYTES: u64 = 8_000_000_000; // 可回收冗余高度扣分阈值（8 GB）
const JUNK_CRITICAL_BYTES: u64 = 20_000_000_000; // 可回收冗余严重扣分阈值（20 GB）
const SAFE_RECOMMEND_MIN_BYTES: u64 = 100_000_000; // 触发高优安全清理建议的最小体积（100 MB）
const BYTES_PER_GB: f64 = 1_000_000_000.0; // 十进制吉字节换算系数
const BYTES_PER_MB: f64 = 1_000_000.0; // 十进制兆字节换算系数
const BYTES_PER_KB: f64 = 1_000.0; // 十进制千字节换算系数
const BYTES_PER_TIB: f64 = 1_099_511_627_776.0; // 二进制太字节物理内存换算系数
const BYTES_PER_GIB: f64 = 1_073_741_824.0; // 二进制吉字节物理内存换算系数
const BYTES_PER_MIB: f64 = 1_048_576.0; // 二进制兆字节物理内存换算系数
const BYTES_PER_KIB: f64 = 1_024.0; // 二进制千字节物理内存换算系数

/// 封装用于计算健康评分与可执行建议的全部实时系统信号。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HealthScoreSignals {
    /// 根卷当前可用磁盘字节数。
    pub disk_free_bytes: Option<u64>,
    /// 根卷磁盘总容量字节数。
    pub disk_total_bytes: Option<u64>,
    /// 距离最近一次清理或智能养护经过的天数，从未执行时为空。
    pub days_since_last_cleanup: Option<u32>,
    /// 待更新的软件与包管理条目总数。
    pub outdated_count: u32,
    /// 当前检出的全部可回收垃圾与杂乱文件字节数。
    pub reclaimable_bytes: u64,
    /// 当前可安全一键移入废纸篓的字节数。
    pub safe_reclaimable_bytes: u64,
    /// 杂乱整理维度检出的可处理条目数量。
    pub declutter_issue_count: u32,
    /// 安全防护维度检出的恶意软件威胁数量。
    pub malware_threat_count: u32,
    /// 扫描过程中是否遇到完全磁盘访问权限或受限目录提示。
    pub has_permission_warnings: bool,
}

/// 读取根卷可用字节数（在 macOS 上包含 APFS 可清除空间以与访达口径一致）与总容量字节数。
pub fn read_root_volume_space() -> Option<(u64, u64)> {
    #[cfg(target_os = "macos")]
    {
        if let Some(snap) = omm_maintenance::read_volume_space_snapshot(std::path::Path::new("/")) {
            let effective_free = snap
                .available_bytes
                .saturating_add(snap.purgeable_bytes.unwrap_or(0))
                .min(snap.total_bytes);
            if snap.total_bytes > 0 {
                return Some((effective_free, snap.total_bytes));
            }
        }
        read_unix_statvfs("/")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        read_unix_statvfs("/")
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// 在 Unix 平台上通过 statvfs 系统调用读取指定挂载点的可用与总容量字节数。
#[cfg(unix)]
pub(crate) fn read_unix_statvfs(path: &str) -> Option<(u64, u64)> {
    let c_path = CString::new(path).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frsize = stat_value_to_u64(stat.f_frsize);
    let bsize = stat_value_to_u64(stat.f_bsize);
    let block_size = if frsize > 0 { frsize } else { bsize };
    let total_blocks = stat_value_to_u64(stat.f_blocks);
    let avail_blocks = stat_value_to_u64(stat.f_bavail);
    let total_bytes = total_blocks.saturating_mul(block_size);
    let free_bytes = avail_blocks.saturating_mul(block_size);
    if total_bytes == 0 {
        return None;
    }
    Some((free_bytes, total_bytes))
}

/// 将跨平台 statvfs 整数字段无损转换为 64 位无符号整数。
#[cfg(unix)]
fn stat_value_to_u64<T: Into<u64>>(value: T) -> u64 {
    value.into()
}

/// 根据采集到的真实系统信号计算透明可解释的 Mac 综合健康评分。
pub fn compute_health_score_from_signals(signals: &HealthScoreSignals) -> MacHealthScore {
    let factors = vec![
        evaluate_disk_free_factor(signals.disk_free_bytes, signals.disk_total_bytes),
        evaluate_cleanup_recency_factor(signals.days_since_last_cleanup),
        evaluate_outdated_software_factor(signals.outdated_count),
        evaluate_reclaimable_junk_factor(signals.reclaimable_bytes),
        evaluate_malware_protection_factor(signals.malware_threat_count),
    ];

    let total_impact: i32 = factors.iter().map(|factor| factor.impact).sum();
    let clamped = (BASE_HEALTH_SCORE + total_impact).clamp(0, BASE_HEALTH_SCORE) as u8;
    let grade = HealthGrade::from_score(clamped);
    let summary = build_health_summary(clamped, grade, signals);

    MacHealthScore {
        score: clamped,
        grade,
        summary,
        factors,
    }
}

/// 基于真实扫描结果生成按优先级排序的智能助手建议清单。
pub fn build_recommendations(signals: &HealthScoreSignals) -> Vec<SmartCareRecommendation> {
    let mut recs = Vec::new();
    append_malware_recommendation(signals, &mut recs);
    append_disk_recommendation(signals, &mut recs);
    append_junk_recommendation(signals, &mut recs);
    append_update_recommendation(signals, &mut recs);
    append_declutter_recommendation(signals, &mut recs);
    append_recency_recommendation(signals, &mut recs);
    append_permission_recommendation(signals, &mut recs);

    if recs.is_empty() {
        recs.push(SmartCareRecommendation {
            id: "rec:healthy".to_string(),
            priority: RecommendationPriority::Low,
            title: "Mac 当前状态良好".to_string(),
            detail: "磁盘余量充足且未发现急需处理的冗余与更新，建议定期运行智能养护保持最佳状态。"
                .to_string(),
            target_section: "my_activity".to_string(),
        });
    }

    recs.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    recs
}

/// 将字节容量格式化为紧凑易读的十进制单位文本。
pub fn format_compact_bytes(bytes: u64) -> String {
    let value = bytes as f64;
    if value >= BYTES_PER_GB {
        format!("{:.2} GB", value / BYTES_PER_GB)
    } else if value >= BYTES_PER_MB {
        format!("{:.1} MB", value / BYTES_PER_MB)
    } else if value >= BYTES_PER_KB {
        format!("{:.0} KB", value / BYTES_PER_KB)
    } else {
        format!("{bytes} B")
    }
}

/// 将物理内存字节数格式化为与 macOS 活动监视器及性能维护页一致的二进制容量文本。
pub fn format_memory_bytes_binary(bytes: u64) -> String {
    let value = bytes as f64;
    if value >= BYTES_PER_TIB {
        format!("{} TB", format_trimmed_decimal(value / BYTES_PER_TIB, 2))
    } else if value >= BYTES_PER_GIB {
        format!("{} GB", format_trimmed_decimal(value / BYTES_PER_GIB, 2))
    } else if value >= BYTES_PER_MIB {
        format!("{} MB", format_trimmed_decimal(value / BYTES_PER_MIB, 1))
    } else if value >= BYTES_PER_KIB {
        format!("{} KB", format_trimmed_decimal(value / BYTES_PER_KIB, 0))
    } else {
        format!("{bytes} B")
    }
}

/// 按指定最大小数位格式化浮点数值并移除多余尾零与小数点。
fn format_trimmed_decimal(value: f64, decimals: usize) -> String {
    let formatted = format!("{value:.decimals$}");
    if formatted.contains('.') {
        formatted
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string()
    } else {
        formatted
    }
}

/// 评估系统根卷剩余空间占比对应的评分因子。
fn evaluate_disk_free_factor(
    free_bytes: Option<u64>,
    total_bytes: Option<u64>,
) -> HealthScoreFactor {
    let (Some(free), Some(total)) = (free_bytes, total_bytes) else {
        return HealthScoreFactor {
            key: "disk_free_ratio".to_string(),
            title: "系统盘可用空间".to_string(),
            impact: 0,
            detail: "暂时无法读取系统卷容量信息，未计入扣分。".to_string(),
        };
    };
    if total == 0 {
        return HealthScoreFactor {
            key: "disk_free_ratio".to_string(),
            title: "系统盘可用空间".to_string(),
            impact: 0,
            detail: "系统卷总容量不可用，未计入扣分。".to_string(),
        };
    }

    let ratio = ((free as f64) / (total as f64)).clamp(0.0, 1.0);
    let percent = (ratio * 100.0).round() as u32;
    let impact = if ratio >= DISK_LOW_WARN_RATIO {
        0
    } else if ratio >= DISK_MODERATE_WARN_RATIO {
        -8
    } else if ratio >= DISK_CRITICAL_RATIO {
        -18
    } else if ratio >= DISK_EMERGENCY_RATIO {
        -30
    } else {
        -40
    };

    HealthScoreFactor {
        key: "disk_free_ratio".to_string(),
        title: "系统盘可用空间".to_string(),
        impact,
        detail: format!(
            "当前剩余 {} / {}（约 {}% 可用）",
            format_compact_bytes(free),
            format_compact_bytes(total),
            percent
        ),
    }
}

/// 评估距离上次清理或智能养护的间隔天数对应的评分因子。
fn evaluate_cleanup_recency_factor(days_since_last: Option<u32>) -> HealthScoreFactor {
    let (impact, detail) = match days_since_last {
        None => (
            -10,
            "尚未记录清理或养护活动，建议运行一次智能养护建立基线。".to_string(),
        ),
        Some(days) if days <= CLEANUP_RECENT_DAYS => {
            (0, format!("最近 {days} 天内已完成过清理养护。"))
        }
        Some(days) if days <= CLEANUP_MILD_STALE_DAYS => {
            (-4, format!("已 {days} 天未执行清理养护，建议近期复查。"))
        }
        Some(days) if days <= CLEANUP_MODERATE_STALE_DAYS => (
            -8,
            format!("已 {days} 天未执行清理养护，缓存可能持续累积。"),
        ),
        Some(days) => (
            -14,
            format!("已超过 {days} 天未执行清理养护，建议立即运行智能养护。"),
        ),
    };

    HealthScoreFactor {
        key: "cleanup_recency".to_string(),
        title: "近期养护频率".to_string(),
        impact,
        detail,
    }
}

/// 评估待更新软件与包管理条目数量对应的评分因子。
fn evaluate_outdated_software_factor(outdated_count: u32) -> HealthScoreFactor {
    let (impact, detail) = if outdated_count == 0 {
        (0, "已检出软件与软件包均保持最新状态。".to_string())
    } else if outdated_count <= OUTDATED_MILD_LIMIT {
        (-4, format!("发现 {outdated_count} 项可更新软件。"))
    } else if outdated_count <= OUTDATED_MODERATE_LIMIT {
        (
            -9,
            format!("发现 {outdated_count} 项待更新软件，建议前往应用管理升级。"),
        )
    } else {
        (
            -15,
            format!("发现 {outdated_count} 项待更新软件，长期滞后可能存在兼容性与安全风险。"),
        )
    };

    HealthScoreFactor {
        key: "outdated_software".to_string(),
        title: "软件更新状态".to_string(),
        impact,
        detail,
    }
}

/// 评估可回收系统垃圾与杂乱文件总占用对应的评分因子。
fn evaluate_reclaimable_junk_factor(reclaimable_bytes: u64) -> HealthScoreFactor {
    let formatted = format_compact_bytes(reclaimable_bytes);
    let (impact, detail) = if reclaimable_bytes < JUNK_LOW_BYTES {
        (0, format!("当前待回收空间仅 {formatted}，系统保持清爽。"))
    } else if reclaimable_bytes < JUNK_MEDIUM_BYTES {
        (-5, format!("发现约 {formatted} 可回收缓存与冗余文件。"))
    } else if reclaimable_bytes < JUNK_HIGH_BYTES {
        (
            -12,
            format!("发现约 {formatted} 可回收空间，建议执行安全清理。"),
        )
    } else if reclaimable_bytes < JUNK_CRITICAL_BYTES {
        (
            -20,
            format!("发现约 {formatted} 可回收垃圾与杂乱文件，显著占用磁盘空间。"),
        )
    } else {
        (
            -28,
            format!("发现高达 {formatted} 可回收冗余文件，强烈建议清理释放空间。"),
        )
    };

    HealthScoreFactor {
        key: "reclaimable_junk".to_string(),
        title: "可回收冗余空间".to_string(),
        impact,
        detail,
    }
}

/// 评估本地恶意软件安全防护实时查杀状态对应的健康评分因子。
fn evaluate_malware_protection_factor(threat_count: u32) -> HealthScoreFactor {
    let (impact, detail) = if threat_count == 0 {
        (
            0,
            "本地恶意软件特征库与持久化启发式检查已就绪，当前未检出活跃威胁。".to_string(),
        )
    } else {
        let penalty = (threat_count.saturating_mul(25)).min(45) as i32;
        (
            -penalty,
            format!("检出 {threat_count} 项恶意软件或持久化威胁，请立即前往安全与隐私隔离处置。"),
        )
    };
    HealthScoreFactor {
        key: "malware_protection".to_string(),
        title: "恶意软件安全防护".to_string(),
        impact,
        detail,
    }
}

/// 根据健康评分与实时信号生成面向用户展示的综合摘要。
fn build_health_summary(score: u8, grade: HealthGrade, signals: &HealthScoreSignals) -> String {
    let has_junk = signals.reclaimable_bytes > 0;
    let junk = format_compact_bytes(signals.reclaimable_bytes);
    let outdated = signals.outdated_count;
    match grade {
        HealthGrade::Excellent => format!("Mac 处于极佳状态（{score} 分），空间与更新均健康。"),
        HealthGrade::Good => match (has_junk, outdated > 0) {
            (true, true) => format!(
                "Mac 整体状态良好（{score} 分），当前可释放约 {junk}，另有 {outdated} 项待更新软件。"
            ),
            (true, false) => format!("Mac 整体状态良好（{score} 分），当前可释放约 {junk}。"),
            (false, true) => {
                format!("Mac 整体状态良好（{score} 分），当前有 {outdated} 项待更新软件可供升级。")
            }
            (false, false) => {
                format!("Mac 整体状态良好（{score} 分），建议定期运行智能养护保持最佳状态。")
            }
        },
        HealthGrade::Fair | HealthGrade::NeedsAttention => {
            build_degraded_summary(score, grade, &junk, signals)
        }
    }
}

/// 构造健康评级为一般或需要尽快养护时的行动导向摘要文案，避免零值拼接。
fn build_degraded_summary(
    score: u8,
    grade: HealthGrade,
    junk: &str,
    signals: &HealthScoreSignals,
) -> String {
    let is_fair = grade == HealthGrade::Fair;
    let prefix = if is_fair {
        "Mac 状态一般"
    } else {
        "Mac 需要尽快养护"
    };
    let lead = if is_fair {
        "建议清理约"
    } else {
        "请优先清理约"
    };
    let tail = if is_fair { "并关注" } else { "并处理" };
    let outdated = signals.outdated_count;
    let threats = signals.malware_threat_count;
    match (signals.reclaimable_bytes > 0, outdated > 0) {
        (true, true) => {
            format!("{prefix}（{score} 分），{lead} {junk} 冗余{tail} {outdated} 项待更新软件。")
        }
        (true, false) => format!("{prefix}（{score} 分），{lead} {junk} 冗余以释放磁盘空间。"),
        (false, true) => {
            format!("{prefix}（{score} 分），请优先处理 {outdated} 项待更新软件并检查系统健康项。")
        }
        (false, false) if threats > 0 => {
            format!("{prefix}（{score} 分），请优先前往安全与隐私处置 {threats} 项恶意威胁。")
        }
        (false, false) => format!("{prefix}（{score} 分），请优先释放磁盘空间并检查系统健康项。"),
    }
}

/// 当本地查杀引擎检出恶意软件威胁时追加最高优先级隔离处置建议。
fn append_malware_recommendation(
    signals: &HealthScoreSignals,
    recs: &mut Vec<SmartCareRecommendation>,
) {
    if signals.malware_threat_count == 0 {
        return;
    }
    recs.push(SmartCareRecommendation {
        id: "rec:malware_threats".to_string(),
        priority: RecommendationPriority::High,
        title: format!(
            "发现 {} 项恶意软件威胁需立即处理",
            signals.malware_threat_count
        ),
        detail: "前往安全与隐私的恶意软件查杀视图复核威胁详情，并一键移入 0700 安全隔离区。"
            .to_string(),
        target_section: "malware".to_string(),
    });
}

/// 当系统盘剩余空间偏低时追加高优先级空间释放建议。
fn append_disk_recommendation(
    signals: &HealthScoreSignals,
    recs: &mut Vec<SmartCareRecommendation>,
) {
    let (Some(free), Some(total)) = (signals.disk_free_bytes, signals.disk_total_bytes) else {
        return;
    };
    if total == 0 {
        return;
    }
    let ratio = ((free as f64) / (total as f64)).clamp(0.0, 1.0);
    if ratio < DISK_MODERATE_WARN_RATIO {
        let pct = (ratio * 100.0).round() as u32;
        recs.push(SmartCareRecommendation {
            id: "rec:low_disk_space".to_string(),
            priority: RecommendationPriority::High,
            title: format!("系统盘剩余空间不足（约 {pct}%）"),
            detail: format!(
                "当前仅剩 {} 可用空间，建议前往深度清理优先释放大型缓存与陈旧构建产物。",
                format_compact_bytes(free)
            ),
            target_section: "deep_cleanup".to_string(),
        });
    }
}

/// 当发现可安全回收的系统垃圾或开发缓存时追加清理建议。
fn append_junk_recommendation(
    signals: &HealthScoreSignals,
    recs: &mut Vec<SmartCareRecommendation>,
) {
    if signals.safe_reclaimable_bytes > 0 {
        let priority = if signals.safe_reclaimable_bytes >= SAFE_RECOMMEND_MIN_BYTES {
            RecommendationPriority::High
        } else {
            RecommendationPriority::Medium
        };
        recs.push(SmartCareRecommendation {
            id: "rec:safe_cleanup".to_string(),
            priority,
            title: format!(
                "可安全释放 {}",
                format_compact_bytes(signals.safe_reclaimable_bytes)
            ),
            detail: "已筛出低风险且可移入废纸篓恢复的缓存与冗余项，可在智能养护中一键安全清理。"
                .to_string(),
            target_section: "smart_care".to_string(),
        });
    } else if signals.reclaimable_bytes >= JUNK_LOW_BYTES {
        recs.push(SmartCareRecommendation {
            id: "rec:review_cleanup".to_string(),
            priority: RecommendationPriority::Medium,
            title: format!(
                "发现 {} 需复核空间占用",
                format_compact_bytes(signals.reclaimable_bytes)
            ),
            detail: "部分大文件或容器资源需人工确认后清理，建议前往深度清理逐项审阅。".to_string(),
            target_section: "deep_cleanup".to_string(),
        });
    }
}

/// 当发现可用软件或包管理更新时追加升级建议。
fn append_update_recommendation(
    signals: &HealthScoreSignals,
    recs: &mut Vec<SmartCareRecommendation>,
) {
    if signals.outdated_count == 0 {
        return;
    }
    let priority = if signals.outdated_count > OUTDATED_MODERATE_LIMIT {
        RecommendationPriority::High
    } else {
        RecommendationPriority::Medium
    };
    recs.push(SmartCareRecommendation {
        id: "rec:software_updates".to_string(),
        priority,
        title: format!("{} 项软件可升级至最新版本", signals.outdated_count),
        detail: "前往应用管理检查更新队列，及时获取安全补丁与 Apple Silicon 性能优化。".to_string(),
        target_section: "software".to_string(),
    });
}

/// 当发现重复文件、旧安装包或休眠项目等杂乱条目时追加整理建议。
fn append_declutter_recommendation(
    signals: &HealthScoreSignals,
    recs: &mut Vec<SmartCareRecommendation>,
) {
    if signals.declutter_issue_count == 0 {
        return;
    }
    recs.push(SmartCareRecommendation {
        id: "rec:declutter_files".to_string(),
        priority: RecommendationPriority::Medium,
        title: format!(
            "发现 {} 项重复文件与陈旧安装包",
            signals.declutter_issue_count
        ),
        detail:
            "前往杂乱整理按分组复核下载来源、重复副本、大旧文件与 AI 缓存，每组自动保留唯一主副本。"
                .to_string(),
        target_section: "clutter".to_string(),
    });
}

/// 当长期未执行养护或尚无历史记录时追加定期养护建议。
fn append_recency_recommendation(
    signals: &HealthScoreSignals,
    recs: &mut Vec<SmartCareRecommendation>,
) {
    match signals.days_since_last_cleanup {
        None => recs.push(SmartCareRecommendation {
            id: "rec:first_cleanup".to_string(),
            priority: RecommendationPriority::Low,
            title: "建立定期养护记录".to_string(),
            detail: "完成首次智能养护或深度清理后，我的活动页将持续追踪你的累计释放空间趋势。"
                .to_string(),
            target_section: "my_activity".to_string(),
        }),
        Some(days) if days > CLEANUP_MILD_STALE_DAYS => recs.push(SmartCareRecommendation {
            id: "rec:stale_cleanup".to_string(),
            priority: RecommendationPriority::Low,
            title: format!("已 {days} 天未执行养护清理"),
            detail: "建议每 1 至 2 周运行一次智能养护，避免构建产物与系统缓存持续膨胀。"
                .to_string(),
            target_section: "smart_care".to_string(),
        }),
        Some(_) => {}
    }
}

/// 当扫描受限于完全磁盘访问权限时追加授权引导提示。
fn append_permission_recommendation(
    signals: &HealthScoreSignals,
    recs: &mut Vec<SmartCareRecommendation>,
) {
    if !signals.has_permission_warnings {
        return;
    }
    recs.push(SmartCareRecommendation {
        id: "rec:fda_notice".to_string(),
        priority: RecommendationPriority::Low,
        title: "部分系统受保护目录未能完整扫描".to_string(),
        detail: "授予完全磁盘访问权限后，可完整分析邮件附件、废纸篓与受保护应用容器数据。"
            .to_string(),
        target_section: "deep_cleanup".to_string(),
    });
}

#[cfg(test)]
#[path = "smart_care_score_tests.rs"]
mod tests;
