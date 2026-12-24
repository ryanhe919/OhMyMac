//! 定义跨核心模块共享的领域错误类型。

use std::path::PathBuf;

use thiserror::Error;

/// 表示软件扫描、卸载、清理与安全校验过程中的领域错误。
#[derive(Debug, Error)]
pub enum DomainError {
    /// 文件系统读写或元信息访问失败。
    #[error("I/O failure at {path}: {source}")]
    Io {
        /// 触发错误的目标路径。
        path: PathBuf,
        /// 底层系统错误原因。
        #[source]
        source: std::io::Error,
    },

    /// 目标路径受系统安全策略保护而拒绝修改。
    #[error("protected path cannot be modified: {path} ({reason})")]
    ProtectedPath {
        /// 被拒绝操作的目标路径。
        path: PathBuf,
        /// 触发保护限制的原因说明。
        reason: String,
    },

    /// 某个软件发现提供方执行失败。
    #[error("provider '{provider}' failed: {message}")]
    ProviderFailure {
        /// 发生故障的提供方标识。
        provider: String,
        /// 失败详情说明。
        message: String,
    },

    /// 调用方传入的参数不满足约束条件。
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}
