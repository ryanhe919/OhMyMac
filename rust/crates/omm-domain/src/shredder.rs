//! 定义文件粉碎机覆写策略、目标安全检查报告与执行结果的领域模型。

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// 标识文件粉碎执行时采用的随机字节覆写轮数模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShredOverwriteMode {
    /// 单轮随机字节覆写、同步落盘、截断归零后解除链接（默认）。
    #[default]
    SinglePassRandom,
    /// 三轮覆写（随机、归零、随机）并每轮同步落盘、截断后解除链接。
    ThreePassRandom,
}

impl ShredOverwriteMode {
    /// 返回当前覆写模式对应的覆写轮数。
    pub fn pass_count(self) -> u32 {
        match self {
            Self::SinglePassRandom => 1,
            Self::ThreePassRandom => 3,
        }
    }

    /// 返回当前覆写模式的稳定字符串标识。
    pub fn id(self) -> &'static str {
        match self {
            Self::SinglePassRandom => "single_pass_random",
            Self::ThreePassRandom => "three_pass_random",
        }
    }

    /// 根据命令行传入的轮数参数解析对应的覆写模式。
    pub fn from_passes(passes: u8) -> Result<Self, DomainError> {
        match passes {
            1 => Ok(Self::SinglePassRandom),
            3 => Ok(Self::ThreePassRandom),
            other => Err(DomainError::InvalidArgument(format!(
                "unsupported shred overwrite passes '{other}'; supported values are 1 or 3"
            ))),
        }
    }
}

/// 标识待粉碎目标的文件系统条目类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShredTargetKind {
    /// 常规文件条目。
    File,
    /// 目录条目。
    Directory,
    /// 符号链接条目（仅解除链接本身，绝不跟随指向目标）。
    Symlink,
}

/// 表示待粉碎目标经由安全护栏评估后的准入状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "reason", rename_all = "snake_case")]
pub enum ShredTargetSafety {
    /// 已通过安全护栏校验，允许进入不可逆粉碎确认流程。
    Allowed,
    /// 命中系统保护、符号链接逃逸、系统不可变标志或非法路径规则而被阻断。
    Blocked(String),
}

impl ShredTargetSafety {
    /// 判断目标是否允许进入粉碎执行流程。
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// 若目标被安全护栏阻断则返回具体阻断原因文本。
    pub fn block_reason(&self) -> Option<&str> {
        match self {
            Self::Allowed => None,
            Self::Blocked(reason) => Some(reason.as_str()),
        }
    }
}

/// 描述单个待粉碎路径的元数据、锁定标志、占用进程与安全准入结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredTargetInspection {
    /// 调用方提供的原始目标绝对路径。
    pub path: String,
    /// 解析后的规范化绝对路径（符号链接或不存在路径可能为空）。
    pub canonical_path: Option<String>,
    /// 目标末级文件或目录名称。
    pub name: String,
    /// 目标文件系统条目类别。
    pub kind: ShredTargetKind,
    /// 目标及其非符号链接子项的逻辑字节总量。
    pub size_bytes: u64,
    /// 目标包含的条目总数（文件或符号链接为 1，目录为自身及子项总数）。
    pub item_count: u64,
    /// 目标或其子项是否带有 macOS 用户不可变锁定标志 (`UF_IMMUTABLE` / `uchg`)。
    pub is_user_immutable: bool,
    /// 目标或其子项是否带有 macOS 系统不可变锁定标志 (`SF_IMMUTABLE` / `schg`)。
    pub is_system_immutable: bool,
    /// 当前检测到正在打开该目标的进程列表（如 `"Preview (pid 1234)"`）。
    pub occupying_processes: Vec<String>,
    /// 安全护栏最终给出的准入或阻断结果。
    pub safety: ShredTargetSafety,
}

/// 描述批量粉碎前预检生成的总览计划与 APFS 写时复制物理限制提示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredPlanReport {
    /// 全部待检目标的逐项检查明细列表。
    pub targets: Vec<ShredTargetInspection>,
    /// 通过安全校验允许执行粉碎的目标数量。
    pub allowed_count: u32,
    /// 被安全护栏或不存在原因阻断的目标数量。
    pub blocked_count: u32,
    /// 允许执行粉碎目标的预计总字节数。
    pub total_allowed_bytes: u64,
    /// 面向用户明确说明 APFS 固态硬盘写时复制与快照物理限制的警示文案。
    pub apfs_cow_notice: String,
}

/// 描述单个路径在粉碎执行过程中的成功状态、覆写字节数与解锁记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredItemOutcome {
    /// 执行粉碎对应的目标路径。
    pub path: String,
    /// 该目标是否成功完成覆写与解除链接（或预演校验通过）。
    pub succeeded: bool,
    /// 实际完成随机覆写的总字节数（预演模式为 0）。
    pub bytes_shredded: u64,
    /// 执行期间是否自动解除了至少一个 `UF_IMMUTABLE` (`uchg`) 锁定标志。
    pub unlocked_immutable: bool,
    /// 执行失败或被安全阻断时的明确错误信息。
    pub error: Option<String>,
}

/// 描述一次文件粉碎操作（预演或正式不可逆执行）的汇总报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredExecutionReport {
    /// 本次调用是否仅执行无写入预演。
    pub dry_run: bool,
    /// 本次执行采用的随机字节覆写轮数模式。
    pub mode: ShredOverwriteMode,
    /// 逐项执行结果明细列表。
    pub outcomes: Vec<ShredItemOutcome>,
    /// 实际成功粉碎并解除链接的目标条目数。
    pub shredded_count: u32,
    /// 执行失败或被安全护栏阻断的目标条目数。
    pub failed_count: u32,
    /// 本次操作累计覆写并抹除的总字节数。
    pub total_shredded_bytes: u64,
    /// 本次粉碎操作总耗时毫秒数。
    pub duration_ms: u64,
    /// 汇总提示与告警信息列表。
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证覆写模式轮数解析与安全准入状态辅助方法行为正确。
    #[test]
    fn shred_mode_and_safety_helpers_work() {
        assert_eq!(ShredOverwriteMode::default().pass_count(), 1);
        assert_eq!(ShredOverwriteMode::ThreePassRandom.pass_count(), 3);
        assert_eq!(
            ShredOverwriteMode::from_passes(1).ok(),
            Some(ShredOverwriteMode::SinglePassRandom)
        );
        assert_eq!(
            ShredOverwriteMode::from_passes(3).ok(),
            Some(ShredOverwriteMode::ThreePassRandom)
        );
        assert!(ShredOverwriteMode::from_passes(7).is_err());

        assert!(ShredTargetSafety::Allowed.is_allowed());
        assert_eq!(ShredTargetSafety::Allowed.block_reason(), None);
        let blocked = ShredTargetSafety::Blocked("system path".to_string());
        assert!(!blocked.is_allowed());
        assert_eq!(blocked.block_reason(), Some("system path"));
    }
}
