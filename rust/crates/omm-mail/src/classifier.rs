//! 纯本地邮箱规则分类与发件人聚合引擎：五大优先级互斥分类、星标安全保护与 RFC 8058 退订择优。

use std::collections::{BTreeMap, HashSet};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use omm_domain::{
    HARD_MAIL_MAX_MESSAGES, MailAnalysisReport, MailCategory, MailCategorySummary,
    MailClassifiedMessage, MailHeaderEnvelope, MailProviderPresetKind, MailScanConfig,
    MailSenderGroup, MailUnsubscribeTarget,
};

use crate::unsubscribe::parse_unsubscribe_target;

const SECONDS_PER_DAY: i64 = 86_400; // 计算邮件留存天数使用的每日秒数常量

const PROMO_SENDER_MARKERS: &[&str] = &[
    "newsletter",
    "promo",
    "promotions",
    "marketing",
    "deals",
    "offers",
    "campaign",
    "store@",
    "shop@",
    "news@",
    "sales@",
    "edm@",
]; // 促销营销类发件人特征关键字集合

const PROMO_SUBJECT_MARKERS: &[&str] = &[
    "% off",
    "sale",
    "discount",
    "promo",
    "coupon",
    "deal",
    "limited time",
    "black friday",
    "flash sale",
    "special offer",
    "unsubscribe",
    "优惠",
    "促销",
    "折扣",
    "特惠",
    "限时",
    "秒杀",
    "大促",
    "满减",
]; // 促销营销类主题特征关键字集合

const AUTOMATED_SENDER_MARKERS: &[&str] = &[
    "noreply",
    "no-reply",
    "no_reply",
    "donotreply",
    "do-not-reply",
    "mailer-daemon",
    "postmaster",
    "notifications@",
    "notification@",
    "alerts@",
    "alert@",
    "billing@",
    "receipt@",
    "receipts@",
    "invoice@",
    "security@",
    "verify@",
    "bot@",
    "automated@",
    "system@",
]; // 系统自动通知类发件人特征关键字集合

const AUTOMATED_SUBJECT_MARKERS: &[&str] = &[
    "verification code",
    "one-time passcode",
    "login alert",
    "security alert",
    "order confirmation",
    "payment receipt",
    "invoice #",
    "monthly statement",
    "build failed",
    "ci pipeline",
    "验证码",
    "登录提醒",
    "安全提醒",
    "电子发票",
    "账单",
    "系统通知",
]; // 系统自动通知类主题特征关键字集合

const AUTOMATED_PRECEDENCE_VALUES: &[&str] = &["bulk", "list", "auto_reply", "junk"]; // 指示群发或自动回复的 Precedence 邮件头取值集合

/// 对零正文邮件头集合执行 100% 本地互斥分类、发件人聚合与统计报告生成。
pub fn analyze_mail_envelopes(
    account_id: &str,
    account_email: &str,
    provider: MailProviderPresetKind,
    envelopes: Vec<MailHeaderEnvelope>,
    config: &MailScanConfig,
) -> MailAnalysisReport {
    let started = Instant::now();
    let effective_max = config.max_messages.clamp(1, HARD_MAIL_MAX_MESSAGES) as usize;
    let now_secs = resolve_now_epoch_secs(config.now_epoch_secs);
    let mut warnings = Vec::new();
    let truncated = envelopes.len() > effective_max;
    if truncated {
        warnings.push(format!(
            "Message scan truncated to {effective_max} envelopes (received {}).",
            envelopes.len()
        ));
    }

    let mut seen_keys: HashSet<(String, u32)> = HashSet::new();
    let mut scanned_count = 0_u64;
    let mut protected_flagged_count = 0_u64;
    let mut classified_messages = Vec::new();

    for envelope in envelopes.into_iter().take(effective_max) {
        let dedup_key = (envelope.mailbox.to_ascii_lowercase(), envelope.uid);
        if !seen_keys.insert(dedup_key) {
            continue;
        }
        scanned_count = scanned_count.saturating_add(1);
        if envelope.is_flagged && !envelope.is_in_trash {
            protected_flagged_count = protected_flagged_count.saturating_add(1);
            continue;
        }
        if let Some(classified) = classify_single_envelope(account_id, &envelope, config, now_secs)
        {
            classified_messages.push(classified);
        }
    }

    if protected_flagged_count > 0 {
        warnings.push(format!(
            "Protected {protected_flagged_count} starred/flagged message(s) from automatic cleanup."
        ));
    }

    let category_summaries = build_category_summaries(&classified_messages);
    let total_reclaimable_bytes = classified_messages
        .iter()
        .fold(0_u64, |acc, msg| acc.saturating_add(msg.size_bytes));
    let total_attachment_bytes = classified_messages
        .iter()
        .fold(0_u64, |acc, msg| acc.saturating_add(msg.attachment_bytes));
    let sender_groups = build_sender_groups(classified_messages);
    let unsubscribable_sender_count = sender_groups
        .iter()
        .filter(|group| group.supports_one_click_unsubscribe)
        .count() as u64;

    MailAnalysisReport {
        account_id: account_id.to_string(),
        account_email: account_email.to_string(),
        provider,
        total_scanned_messages: scanned_count,
        total_reclaimable_bytes,
        total_attachment_bytes,
        unsubscribable_sender_count,
        category_summaries,
        sender_groups,
        truncated,
        warnings,
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

/// 按固定优先级判定单封邮件唯一归属分类（严禁跨类重复计入）并解析安全退订目标。
fn classify_single_envelope(
    account_id: &str,
    env: &MailHeaderEnvelope,
    config: &MailScanConfig,
    now_secs: i64,
) -> Option<MailClassifiedMessage> {
    let age_days = compute_age_days(now_secs, env.received_epoch_secs);
    let attachment_bytes = env
        .attachments
        .iter()
        .fold(0_u64, |acc, item| acc.saturating_add(item.size_bytes));
    let unsubscribe = parse_unsubscribe_target(
        env.list_unsubscribe_raw.as_deref(),
        env.list_unsubscribe_post_raw.as_deref(),
    );
    let (category, reason) = determine_category(env, age_days, attachment_bytes, config)?;
    let sender_email = normalize_sender_email(&env.sender_email);
    let sender_name = if env.sender_name.trim().is_empty() {
        sender_email.clone()
    } else {
        env.sender_name.trim().to_string()
    };
    let effective_size = env.size_bytes.max(attachment_bytes);
    let id = build_deterministic_message_id(account_id, &env.mailbox, env.uid, &env.message_id);

    Some(MailClassifiedMessage {
        id,
        uid: env.uid,
        mailbox: env.mailbox.clone(),
        sender_email,
        sender_name,
        subject: env.subject.trim().to_string(),
        received_epoch_secs: env.received_epoch_secs,
        age_days,
        size_bytes: effective_size,
        attachment_bytes,
        category,
        reason,
        is_seen: env.is_seen,
        is_in_trash: env.is_in_trash,
        unsubscribe,
    })
}

/// 按严格优先级顺序匹配五大邮箱清理规则并返回命中的分类与可读原因说明。
fn determine_category(
    env: &MailHeaderEnvelope,
    age_days: u32,
    attachment_bytes: u64,
    config: &MailScanConfig,
) -> Option<(MailCategory, String)> {
    if env.is_draft || env.is_in_trash {
        let reason = if env.is_draft {
            "Unfinished draft message".to_string()
        } else {
            "Message already sitting in Mail Trash".to_string()
        };
        return Some((MailCategory::DraftsAndTrash, reason));
    }
    let has_large_attachment = attachment_bytes >= config.large_attachment_min_bytes
        || (env.has_attachments && env.size_bytes >= config.large_attachment_min_bytes);
    if has_large_attachment {
        let reported_mb = attachment_bytes.max(env.size_bytes) / 1_000_000;
        return Some((
            MailCategory::LargeAttachments,
            format!("Large attachment (~{reported_mb} MB)"),
        ));
    }
    if age_days >= config.promotion_min_age_days && is_promotional_email(env) {
        return Some((
            MailCategory::OldPromotions,
            format!("Promotional/newsletter email ({age_days} days old)"),
        ));
    }
    if is_automated_email(env) {
        return Some((
            MailCategory::AutomatedEmails,
            "Automated notification, receipt, or system message".to_string(),
        ));
    }
    if !env.is_seen && age_days >= config.forgotten_min_age_days {
        return Some((
            MailCategory::ForgottenEmails,
            format!("Unread for {age_days} days"),
        ));
    }
    None
}

/// 判断邮件是否具备订阅退订头或促销营销特征信号。
fn is_promotional_email(env: &MailHeaderEnvelope) -> bool {
    if env
        .list_unsubscribe_raw
        .as_deref()
        .is_some_and(|raw| !raw.trim().is_empty())
    {
        return true;
    }
    if let Some(ref suppress) = env.x_auto_response_suppress {
        let trimmed = suppress.trim().to_ascii_lowercase();
        if !trimmed.is_empty() && trimmed != "none" {
            return true;
        }
    }
    let sender_lower = env.sender_email.to_ascii_lowercase();
    if PROMO_SENDER_MARKERS
        .iter()
        .any(|marker| sender_lower.contains(marker))
    {
        return true;
    }
    let subject_lower = env.subject.to_lowercase();
    PROMO_SUBJECT_MARKERS
        .iter()
        .any(|marker| subject_lower.contains(marker))
}

/// 判断邮件是否由系统自动触发（`Auto-Submitted`、`Precedence` 或常见机器人/通知特征）。
fn is_automated_email(env: &MailHeaderEnvelope) -> bool {
    if let Some(ref auto_sub) = env.auto_submitted {
        let trimmed = auto_sub.trim().to_ascii_lowercase();
        if !trimmed.is_empty() && trimmed != "no" {
            return true;
        }
    }
    if let Some(ref precedence) = env.precedence {
        let lower = precedence.trim().to_ascii_lowercase();
        if AUTOMATED_PRECEDENCE_VALUES
            .iter()
            .any(|val| lower.contains(val))
        {
            return true;
        }
    }
    if let Some(ref suppress) = env.x_auto_response_suppress {
        let trimmed = suppress.trim().to_ascii_lowercase();
        if !trimmed.is_empty() && trimmed != "none" {
            return true;
        }
    }
    let sender_lower = env.sender_email.to_ascii_lowercase();
    if AUTOMATED_SENDER_MARKERS
        .iter()
        .any(|marker| sender_lower.contains(marker))
    {
        return true;
    }
    let subject_lower = env.subject.to_lowercase();
    AUTOMATED_SUBJECT_MARKERS
        .iter()
        .any(|marker| subject_lower.contains(marker))
}

/// 按全部五大分类生成有序统计摘要列表（保证零命中分类同样存在）。
fn build_category_summaries(messages: &[MailClassifiedMessage]) -> Vec<MailCategorySummary> {
    let mut counts: BTreeMap<MailCategory, (u64, u64)> = BTreeMap::new();
    for msg in messages {
        let entry = counts.entry(msg.category).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(msg.size_bytes);
    }
    MailCategory::all()
        .into_iter()
        .map(|category| {
            let (message_count, total_bytes) = counts.get(&category).copied().unwrap_or((0, 0));
            MailCategorySummary {
                category,
                message_count,
                total_bytes,
            }
        })
        .collect()
}

/// 按归一化发件人邮箱聚合分类邮件、择优挑选 RFC 8058 退订目标并按体积降序排列。
fn build_sender_groups(messages: Vec<MailClassifiedMessage>) -> Vec<MailSenderGroup> {
    let mut grouped: BTreeMap<String, Vec<MailClassifiedMessage>> = BTreeMap::new();
    for msg in messages {
        grouped
            .entry(msg.sender_email.clone())
            .or_default()
            .push(msg);
    }
    let mut groups: Vec<MailSenderGroup> = grouped
        .into_iter()
        .map(|(sender_email, mut sender_msgs)| {
            sender_msgs.sort_by(|lhs, rhs| {
                rhs.size_bytes
                    .cmp(&lhs.size_bytes)
                    .then_with(|| rhs.received_epoch_secs.cmp(&lhs.received_epoch_secs))
                    .then_with(|| rhs.uid.cmp(&lhs.uid))
            });
            let sender_name = sender_msgs
                .iter()
                .find(|m| !m.sender_name.is_empty() && m.sender_name != sender_email)
                .map(|m| m.sender_name.clone())
                .unwrap_or_else(|| sender_email.clone());
            let total_bytes = sender_msgs
                .iter()
                .fold(0_u64, |acc, m| acc.saturating_add(m.size_bytes));
            let attachment_bytes = sender_msgs
                .iter()
                .fold(0_u64, |acc, m| acc.saturating_add(m.attachment_bytes));
            let oldest_age_days = sender_msgs.iter().map(|m| m.age_days).max().unwrap_or(0);
            let primary_category = pick_primary_category(&sender_msgs);
            let unsubscribe_target = pick_best_unsubscribe_target(&sender_msgs);
            let supports_one_click_unsubscribe = unsubscribe_target
                .as_ref()
                .is_some_and(|t| t.supports_rfc8058_one_click);
            MailSenderGroup {
                sender_email,
                sender_name,
                primary_category,
                message_count: sender_msgs.len() as u64,
                total_bytes,
                attachment_bytes,
                oldest_age_days,
                supports_one_click_unsubscribe,
                unsubscribe_target,
                messages: sender_msgs,
            }
        })
        .collect();

    groups.sort_by(|lhs, rhs| {
        rhs.total_bytes
            .cmp(&lhs.total_bytes)
            .then_with(|| rhs.message_count.cmp(&lhs.message_count))
            .then_with(|| lhs.sender_email.cmp(&rhs.sender_email))
    });
    groups
}

/// 计算发件人分组中占用体积最大的主导清理分类。
fn pick_primary_category(messages: &[MailClassifiedMessage]) -> MailCategory {
    let mut totals: BTreeMap<MailCategory, (u64, u64)> = BTreeMap::new();
    for msg in messages {
        let entry = totals.entry(msg.category).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(msg.size_bytes);
        entry.1 = entry.1.saturating_add(1);
    }
    totals
        .into_iter()
        .max_by(|lhs, rhs| {
            lhs.1
                .0
                .cmp(&rhs.1.0)
                .then_with(|| lhs.1.1.cmp(&rhs.1.1))
                .then_with(|| rhs.0.cmp(&lhs.0))
        })
        .map(|(cat, _)| cat)
        .unwrap_or(MailCategory::OldPromotions)
}

/// 从发件人组内全部邮件中择优返回最佳退订目标（优先 RFC 8058 一键 POST 退订）。
fn pick_best_unsubscribe_target(
    messages: &[MailClassifiedMessage],
) -> Option<MailUnsubscribeTarget> {
    if let Some(one_click) = messages
        .iter()
        .filter_map(|m| m.unsubscribe.as_ref())
        .find(|t| t.supports_rfc8058_one_click)
    {
        return Some(one_click.clone());
    }
    messages
        .iter()
        .filter_map(|m| m.unsubscribe.as_ref())
        .next()
        .cloned()
}

/// 归一化发件人邮箱地址为小写，缺失时回退为确定性占位地址。
fn normalize_sender_email(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        "unknown@sender.invalid".to_string()
    } else {
        trimmed
    }
}

/// 解析基准时间戳，调用方未指定时使用当前宿主机系统 UTC 秒数。
fn resolve_now_epoch_secs(config_now: i64) -> i64 {
    if config_now > 0 {
        return config_now;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 计算单封邮件距离基准时间的非负留存天数。
fn compute_age_days(now_secs: i64, received_secs: i64) -> u32 {
    if received_secs <= 0 || now_secs <= received_secs {
        return 0;
    }
    let elapsed = now_secs.saturating_sub(received_secs);
    u32::try_from(elapsed / SECONDS_PER_DAY).unwrap_or(u32::MAX)
}

/// 使用 BLAKE3 生成跨文件夹稳定无碰撞的邮件唯一标识。
fn build_deterministic_message_id(
    account_id: &str,
    mailbox: &str,
    uid: u32,
    message_id: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(account_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(mailbox.as_bytes());
    hasher.update(b"\0");
    hasher.update(&uid.to_le_bytes());
    hasher.update(b"\0");
    hasher.update(message_id.as_bytes());
    let hex = hasher.finalize().to_hex();
    format!("mail_{}", &hex[..16])
}
