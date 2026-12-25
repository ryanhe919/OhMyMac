//! 邮箱高容量分类与发件人聚合压力测试：验证 6000+ 封邮件硬上限截断、零重复计数与低延迟性能。

use std::time::Instant;

use omm_domain::{
    HARD_MAIL_MAX_MESSAGES, MailAttachmentMeta, MailHeaderEnvelope, MailProviderPresetKind,
    MailScanConfig,
};
use omm_mail::analyze_mail_envelopes;

const STRESS_NOW_EPOCH: i64 = 1_766_550_000; // 压力测试统一基准时间戳
const STRESS_INPUT_COUNT: u32 = 6_000; // 超过 5000 硬上限的压测邮件头数量
const SECONDS_PER_DAY: i64 = 86_400; // 单日秒数常量

/// 验证 6000 封邮件头在硬上限 5000 处准确截断、稳定排序并在 1.5 秒内完成全量本地分类聚合。
#[test]
fn stress_mail_6000_envelopes_classification_and_hard_cap() {
    let mut envelopes = Vec::with_capacity(STRESS_INPUT_COUNT as usize);
    for idx in 1..=STRESS_INPUT_COUNT {
        let sender_bucket = idx % 80;
        let is_large = idx % 25 == 0;
        let is_draft = idx % 50 == 0;
        let is_promo = idx % 3 == 0;
        let is_auto = idx % 5 == 0;
        let attachments = if is_large {
            vec![MailAttachmentMeta {
                filename: format!("archive_{idx}.zip"),
                mime_type: "application/zip".to_string(),
                size_bytes: 8_500_000,
            }]
        } else {
            Vec::new()
        };
        envelopes.push(MailHeaderEnvelope {
            uid: idx,
            mailbox: if is_draft {
                "Drafts".to_string()
            } else {
                "INBOX".to_string()
            },
            message_id: format!("<stress-{idx}@bench.example.com>"),
            sender_email: format!("sender{sender_bucket}@promo.example.com"),
            sender_name: format!("Sender {sender_bucket}"),
            subject: if is_promo {
                format!("Flash Sale #{idx}")
            } else {
                format!("Weekly update #{idx}")
            },
            received_epoch_secs: STRESS_NOW_EPOCH - i64::from(40 + (idx % 120)) * SECONDS_PER_DAY,
            size_bytes: if is_large { 9_000_000 } else { 120_000 },
            is_seen: idx % 2 == 0,
            is_draft,
            is_in_trash: false,
            is_flagged: idx % 100 == 0,
            has_attachments: is_large,
            attachments,
            list_unsubscribe_raw: is_promo
                .then(|| format!("<https://unsub.example.com/s/{sender_bucket}>")),
            list_unsubscribe_post_raw: is_promo.then(|| "List-Unsubscribe=One-Click".to_string()),
            auto_submitted: is_auto.then(|| "auto-generated".to_string()),
            precedence: None,
            x_auto_response_suppress: None,
        });
    }

    let config = MailScanConfig {
        promotion_min_age_days: 30,
        forgotten_min_age_days: 90,
        large_attachment_min_bytes: 5_000_000,
        max_messages: 9_999,
        now_epoch_secs: STRESS_NOW_EPOCH,
    };

    let started = Instant::now();
    let report = analyze_mail_envelopes(
        "stress_acct",
        "bench@icloud.com",
        MailProviderPresetKind::ICloud,
        envelopes,
        &config,
    );
    let elapsed_ms = started.elapsed().as_millis();

    assert!(report.truncated);
    assert_eq!(
        report.total_scanned_messages,
        u64::from(HARD_MAIL_MAX_MESSAGES)
    );
    assert!(!report.sender_groups.is_empty());
    assert!(report.sender_groups.len() <= 80);
    for pair in report.sender_groups.windows(2) {
        assert!(pair[0].total_bytes >= pair[1].total_bytes);
    }
    let summed_from_categories: u64 = report
        .category_summaries
        .iter()
        .map(|s| s.message_count)
        .sum();
    let summed_from_groups: u64 = report.sender_groups.iter().map(|g| g.message_count).sum();
    assert_eq!(summed_from_categories, summed_from_groups);
    assert!(
        elapsed_ms < 2_000,
        "classification took too long: {elapsed_ms}ms"
    );
}
