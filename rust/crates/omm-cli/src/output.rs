//! 命令行文本格式化、安全 JSON 输出与通用退出码定义。

use std::process::ExitCode;

pub const EXIT_CODE_REJECTED: u8 = 2; // 参数校验失败、目标未命中或路径受保护退出码

const BYTES_PER_KB: f64 = 1_000.0; // 十进制千字节换算基准值
const BYTES_PER_MB: f64 = 1_000_000.0; // 十进制兆字节换算基准值
const BYTES_PER_GB: f64 = 1_000_000_000.0; // 十进制吉字节换算基准值

/// 安全输出已序列化的 JSON 字符串，失败时打印错误并返回失败退出码。
pub fn print_json_result(serialized: Result<String, serde_json::Error>) -> ExitCode {
    match serialized {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: failed to serialize JSON output: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 按字符数截断超长文本并在末尾追加省略号。
pub fn truncate(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}

/// 将字节大小格式化为易读的十进制存储容量文本。
pub fn format_bytes(bytes: u64) -> String {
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
