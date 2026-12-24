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

/// 比较两个版本号字符串的先后顺序。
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
        (Some(_), None) | (None, Some(_)) | (None, None) => Ordering::Equal,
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

/// 比较同一位置上两个可选版本片段的大小关系。
fn compare_token_pair(lhs: Option<&VersionToken>, rhs: Option<&VersionToken>) -> Ordering {
    match (lhs, rhs) {
        (Some(VersionToken::Num(x)), Some(VersionToken::Num(y))) => x.cmp(y),
        (Some(VersionToken::Num(x)), None) => {
            if *x == 0 {
                Ordering::Equal
            } else {
                Ordering::Greater
            }
        }
        (None, Some(VersionToken::Num(y))) => {
            if *y == 0 {
                Ordering::Equal
            } else {
                Ordering::Less
            }
        }
        (Some(VersionToken::Text(x)), Some(VersionToken::Text(y))) => {
            match (prerelease_rank(x), prerelease_rank(y)) {
                (Some(rx), Some(ry)) => rx.cmp(&ry),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => x.cmp(y),
            }
        }
        (Some(VersionToken::Num(_)), Some(VersionToken::Text(y))) => {
            if prerelease_rank(y).is_some() {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (Some(VersionToken::Text(x)), Some(VersionToken::Num(_))) => {
            if prerelease_rank(x).is_some() {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (Some(VersionToken::Text(x)), None) => {
            if prerelease_rank(x).is_some() {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (None, Some(VersionToken::Text(y))) => {
            if prerelease_rank(y).is_some() {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (None, None) => Ordering::Equal,
    }
}

/// 按自然顺序逐段比较两个版本子串。
fn compare_version_segment(lhs: &str, rhs: &str) -> Ordering {
    let a = parse_version_tokens(lhs);
    let b = parse_version_tokens(rhs);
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
}
