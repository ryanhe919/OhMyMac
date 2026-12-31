//! 提供兼容 macOS 与 Homebrew 格式的自然版本号比较能力。

use std::cmp::Ordering;

/// 表示版本号拆分后的数字或文本片段。
#[derive(Debug, PartialEq, Eq)]
enum VersionToken {
    /// 纯数字版本片段。
    Num(u64),
    /// 字母或标识符版本片段。
    Text(String),
}

/// 比较两个版本号字符串的严格全序先后顺序（满足自反、反对称与传递性）。
pub fn compare_versions(lhs: &str, rhs: &str) -> Ordering {
    let (a_main, a_rev, a_build) = split_structured_version(lhs);
    let (b_main, b_rev, b_build) = split_structured_version(rhs);

    let main_ord = compare_version_segment(&a_main, &b_main);
    if main_ord != Ordering::Equal {
        return main_ord;
    }

    let rev_ord = match (a_rev.as_deref(), b_rev.as_deref()) {
        (Some(x), Some(y)) => compare_version_segment(x, y),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    };
    if rev_ord != Ordering::Equal {
        return rev_ord;
    }

    match (a_build.as_deref(), b_build.as_deref()) {
        (Some(x), Some(y)) => compare_version_segment(x, y),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    }
}

/// 将原始版本字符串拆分为主版本、修订号与构建号三部分。
fn split_structured_version(raw: &str) -> (String, Option<String>, Option<String>) {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let (before_comma, build) = match trimmed.split_once(',') {
        Some((a, b)) => (a, Some(b.trim().to_string())),
        None => (trimmed, None),
    };
    let (main, rev) = match before_comma.split_once('_') {
        Some((a, r)) => (a.to_string(), Some(r.trim().to_string())),
        None => (before_comma.to_string(), None),
    };
    (main, rev, build)
}

/// 返回常见预发布标识对应的优先级序号。
fn prerelease_rank(label: &str) -> Option<u8> {
    match label {
        "dev" | "snapshot" | "nightly" | "canary" => Some(1),
        "alpha" => Some(2),
        "beta" => Some(3),
        "pre" | "preview" | "eap" => Some(4),
        "rc" => Some(5),
        _ => None,
    }
}

/// 将已累积的版本字符转换为版本片段并追加到结果列表。
fn flush_version_token(buf: &mut String, is_num: Option<bool>, out: &mut Vec<VersionToken>) {
    if buf.is_empty() {
        return;
    }
    if is_num == Some(true)
        && let Ok(n) = buf.parse::<u64>()
    {
        out.push(VersionToken::Num(n));
    } else {
        out.push(VersionToken::Text(buf.to_ascii_lowercase()));
    }
    buf.clear();
}

/// 将单个版本段解析为按数字与文本交替切分的片段序列。
fn parse_version_tokens(segment: &str) -> Vec<VersionToken> {
    let mut tokens = Vec::new();
    let mut buf = String::new();
    let mut is_num: Option<bool> = None;

    for ch in segment.chars() {
        if ch.is_ascii_alphanumeric() {
            let digit = ch.is_ascii_digit();
            if is_num.is_some() && is_num != Some(digit) {
                flush_version_token(&mut buf, is_num, &mut tokens);
            }
            is_num = Some(digit);
            buf.push(ch);
        } else {
            flush_version_token(&mut buf, is_num, &mut tokens);
            is_num = None;
        }
    }
    flush_version_token(&mut buf, is_num, &mut tokens);
    tokens
}

/// 将单个版本片段映射为严格全序层级键（预发布文本 < 空位 < 补丁文本 < 数字）。
fn token_rank_tier(token: Option<&VersionToken>) -> u8 {
    match token {
        Some(VersionToken::Text(label)) if prerelease_rank(label).is_some() => 0,
        None => 1,
        Some(VersionToken::Text(_)) => 2,
        Some(VersionToken::Num(_)) => 3,
    }
}

/// 比较同一位置上两个可选版本片段的严格全序大小关系。
fn compare_token_pair(lhs: Option<&VersionToken>, rhs: Option<&VersionToken>) -> Ordering {
    let tier_ord = token_rank_tier(lhs).cmp(&token_rank_tier(rhs));
    if tier_ord != Ordering::Equal {
        return tier_ord;
    }
    match (lhs, rhs) {
        (Some(VersionToken::Num(x)), Some(VersionToken::Num(y))) => x.cmp(y),
        (Some(VersionToken::Text(x)), Some(VersionToken::Text(y))) => {
            match (prerelease_rank(x), prerelease_rank(y)) {
                (Some(rx), Some(ry)) => rx.cmp(&ry),
                _ => x.cmp(y),
            }
        }
        _ => Ordering::Equal,
    }
}

/// 规整版本片段序列：剥离首段纯数字前缀末尾多余的零，确保 `1.0` 与 `1.0.0` 及预发布版本严格传递。
fn normalize_version_tokens(tokens: Vec<VersionToken>) -> Vec<VersionToken> {
    let first_text = tokens
        .iter()
        .position(|t| matches!(t, VersionToken::Text(_)))
        .unwrap_or(tokens.len());
    let mut num_end = first_text;
    while num_end > 1 && matches!(tokens.get(num_end - 1), Some(VersionToken::Num(0))) {
        num_end -= 1;
    }
    let mut out = Vec::with_capacity(tokens.len());
    out.extend(tokens.into_iter().enumerate().filter_map(|(idx, tok)| {
        if idx < num_end || idx >= first_text {
            Some(tok)
        } else {
            None
        }
    }));
    while out.len() > 1 && matches!(out.last(), Some(VersionToken::Num(0))) {
        if matches!(out.get(out.len() - 2), Some(VersionToken::Text(_))) {
            break;
        }
        out.pop();
    }
    out
}

/// 按自然顺序逐段比较两个版本子串。
fn compare_version_segment(lhs: &str, rhs: &str) -> Ordering {
    let a = normalize_version_tokens(parse_version_tokens(lhs));
    let b = normalize_version_tokens(parse_version_tokens(rhs));
    let max_len = a.len().max(b.len());

    for i in 0..max_len {
        let ord = compare_token_pair(a.get(i), b.get(i));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证版本号比较支持语义版本、构建号、修订号、字母补丁与预发布规则。
    #[test]
    fn version_comparison_handles_macos_and_brew_formats() {
        assert_eq!(compare_versions("3.7.10", "3.6.11"), Ordering::Greater);
        assert_eq!(
            compare_versions("2026.2.4,47", "2026.2.2,46"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("2.0,47", "2.0.1"), Ordering::Less);
        assert_eq!(compare_versions("3.8a", "3.8"), Ordering::Greater);
        assert_eq!(compare_versions("1.1.1w", "1.1.1"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.1", "1.0a"), Ordering::Greater);
        assert_eq!(compare_versions("3.7.10", "latest"), Ordering::Greater);
        assert_eq!(compare_versions("9.1_1", "9.0.2_1"), Ordering::Greater);
        assert_eq!(compare_versions("9.1_1", "9.1"), Ordering::Greater);
        assert_eq!(compare_versions("1.99.0", "1.99"), Ordering::Equal);
        assert_eq!(compare_versions("16.2", "16.3"), Ordering::Less);
        assert_eq!(
            compare_versions("1.0.0-alpha.1", "1.0.0-beta.1"),
            Ordering::Less
        );
        assert_eq!(
            compare_versions("1.0.0-beta.1", "1.0.0-rc.1"),
            Ordering::Less
        );
        assert_eq!(compare_versions("1.0.0-rc.1", "1.0.0"), Ordering::Less);
    }

    /// 验证版本比较函数对混合构建号、字母补丁与哨兵版本严格满足全序自反、反对称与传递性。
    #[test]
    fn version_comparison_satisfies_strict_total_order() {
        let samples = [
            "latest",
            "head",
            "1.0",
            "1.0.0",
            "1.0.0-alpha.1",
            "1.0.0-rc.1",
            "1.0a",
            "1.0.1",
            "2.0",
            "2.0,46",
            "2.0,47",
            "2.0.1",
            "3.7.10",
        ];
        for a in samples {
            assert_eq!(compare_versions(a, a), Ordering::Equal);
            for b in samples {
                assert_eq!(compare_versions(a, b), compare_versions(b, a).reverse());
                for c in samples {
                    let ab = compare_versions(a, b);
                    let bc = compare_versions(b, c);
                    let ac = compare_versions(a, c);
                    if ab != Ordering::Greater && bc != Ordering::Greater {
                        assert_ne!(ac, Ordering::Greater, "transitivity failed: {a}, {b}, {c}");
                    }
                }
            }
        }
        let mut sortable: Vec<&str> = samples.into_iter().rev().collect();
        sortable.sort_by(|a, b| compare_versions(a, b));
        assert_eq!(sortable.last().copied(), Some("3.7.10"));
    }
}
