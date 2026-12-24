//! 持久化历史活动、全局忽略规则与智能养护偏好的领域与 FFI 双向转换实现。

use omm_domain::{
    ActivityEvent, ActivityModule, ActivityStatus, ActivitySummary, IgnoreMatchKind, IgnoreRule,
    IgnoreScope, ModuleActivityTotal, NewActivityEvent, NewIgnoreRule, SmartCarePreferences,
};

use crate::models_storage::{
    FfiActivityEvent, FfiActivityModule, FfiActivityStatus, FfiActivitySummary, FfiIgnoreMatchKind,
    FfiIgnoreRule, FfiIgnoreScope, FfiModuleActivityTotal, FfiNewActivityEvent, FfiNewIgnoreRule,
    FfiSmartCarePreferences,
};

impl From<ActivityModule> for FfiActivityModule {
    /// 将领域活动模块转换为 FFI 活动模块。
    fn from(value: ActivityModule) -> Self {
        match value {
            ActivityModule::SmartCare => Self::SmartCare,
            ActivityModule::Cleanup => Self::Cleanup,
            ActivityModule::Protection => Self::Protection,
            ActivityModule::Performance => Self::Performance,
            ActivityModule::Applications => Self::Applications,
            ActivityModule::Clutter => Self::Clutter,
            ActivityModule::SpaceLens => Self::SpaceLens,
            ActivityModule::Cloud => Self::Cloud,
            ActivityModule::Email => Self::Email,
            ActivityModule::System => Self::System,
        }
    }
}

impl From<FfiActivityModule> for ActivityModule {
    /// 将 FFI 活动模块还原为领域活动模块。
    fn from(value: FfiActivityModule) -> Self {
        match value {
            FfiActivityModule::SmartCare => Self::SmartCare,
            FfiActivityModule::Cleanup => Self::Cleanup,
            FfiActivityModule::Protection => Self::Protection,
            FfiActivityModule::Performance => Self::Performance,
            FfiActivityModule::Applications => Self::Applications,
            FfiActivityModule::Clutter => Self::Clutter,
            FfiActivityModule::SpaceLens => Self::SpaceLens,
            FfiActivityModule::Cloud => Self::Cloud,
            FfiActivityModule::Email => Self::Email,
            FfiActivityModule::System => Self::System,
        }
    }
}

impl From<ActivityStatus> for FfiActivityStatus {
    /// 将领域活动终态转换为 FFI 活动终态。
    fn from(value: ActivityStatus) -> Self {
        match value {
            ActivityStatus::Succeeded => Self::Succeeded,
            ActivityStatus::Partial => Self::Partial,
            ActivityStatus::Failed => Self::Failed,
            ActivityStatus::Cancelled => Self::Cancelled,
        }
    }
}

impl From<FfiActivityStatus> for ActivityStatus {
    /// 将 FFI 活动终态还原为领域活动终态。
    fn from(value: FfiActivityStatus) -> Self {
        match value {
            FfiActivityStatus::Succeeded => Self::Succeeded,
            FfiActivityStatus::Partial => Self::Partial,
            FfiActivityStatus::Failed => Self::Failed,
            FfiActivityStatus::Cancelled => Self::Cancelled,
        }
    }
}

impl From<ActivityEvent> for FfiActivityEvent {
    /// 将领域活动事件转换为 FFI 活动事件。
    fn from(value: ActivityEvent) -> Self {
        Self {
            id: value.id,
            module: value.module.into(),
            action: value.action,
            title: value.title,
            detail: value.detail,
            reclaimed_bytes: value.reclaimed_bytes,
            item_count: value.item_count,
            status: value.status.into(),
            created_at_epoch_secs: value.created_at_epoch_secs,
        }
    }
}

impl From<FfiNewActivityEvent> for NewActivityEvent {
    /// 将 FFI 新增活动输入还原为领域新增活动结构。
    fn from(value: FfiNewActivityEvent) -> Self {
        Self {
            module: value.module.into(),
            action: value.action,
            title: value.title,
            detail: value.detail,
            reclaimed_bytes: value.reclaimed_bytes,
            item_count: value.item_count,
            status: value.status.into(),
        }
    }
}

impl From<ModuleActivityTotal> for FfiModuleActivityTotal {
    /// 将领域模块累计统计转换为 FFI 模块累计统计。
    fn from(value: ModuleActivityTotal) -> Self {
        Self {
            module: value.module.into(),
            event_count: value.event_count,
            reclaimed_bytes: value.reclaimed_bytes,
        }
    }
}

impl From<ActivitySummary> for FfiActivitySummary {
    /// 将领域活动汇总摘要转换为 FFI 活动汇总摘要。
    fn from(value: ActivitySummary) -> Self {
        Self {
            total_events: value.total_events,
            total_reclaimed_bytes: value.total_reclaimed_bytes,
            total_items_processed: value.total_items_processed,
            last_activity_epoch_secs: value.last_activity_epoch_secs,
            module_totals: value.module_totals.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<IgnoreScope> for FfiIgnoreScope {
    /// 将领域忽略作用域转换为 FFI 忽略作用域。
    fn from(value: IgnoreScope) -> Self {
        match value {
            IgnoreScope::Global => Self::Global,
            IgnoreScope::Cleanup => Self::Cleanup,
            IgnoreScope::Applications => Self::Applications,
            IgnoreScope::Clutter => Self::Clutter,
            IgnoreScope::Protection => Self::Protection,
            IgnoreScope::Performance => Self::Performance,
        }
    }
}

impl From<FfiIgnoreScope> for IgnoreScope {
    /// 将 FFI 忽略作用域还原为领域忽略作用域。
    fn from(value: FfiIgnoreScope) -> Self {
        match value {
            FfiIgnoreScope::Global => Self::Global,
            FfiIgnoreScope::Cleanup => Self::Cleanup,
            FfiIgnoreScope::Applications => Self::Applications,
            FfiIgnoreScope::Clutter => Self::Clutter,
            FfiIgnoreScope::Protection => Self::Protection,
            FfiIgnoreScope::Performance => Self::Performance,
        }
    }
}

impl From<IgnoreMatchKind> for FfiIgnoreMatchKind {
    /// 将领域忽略匹配方式转换为 FFI 忽略匹配方式。
    fn from(value: IgnoreMatchKind) -> Self {
        match value {
            IgnoreMatchKind::PathPrefix => Self::PathPrefix,
            IgnoreMatchKind::ExactId => Self::ExactId,
        }
    }
}

impl From<FfiIgnoreMatchKind> for IgnoreMatchKind {
    /// 将 FFI 忽略匹配方式还原为领域忽略匹配方式。
    fn from(value: FfiIgnoreMatchKind) -> Self {
        match value {
            FfiIgnoreMatchKind::PathPrefix => Self::PathPrefix,
            FfiIgnoreMatchKind::ExactId => Self::ExactId,
        }
    }
}

impl From<IgnoreRule> for FfiIgnoreRule {
    /// 将领域忽略规则转换为 FFI 忽略规则。
    fn from(value: IgnoreRule) -> Self {
        Self {
            id: value.id,
            scope: value.scope.into(),
            match_kind: value.match_kind.into(),
            target: value.target,
            note: value.note,
            created_at_epoch_secs: value.created_at_epoch_secs,
        }
    }
}

impl From<FfiNewIgnoreRule> for NewIgnoreRule {
    /// 将 FFI 新增忽略规则输入还原为领域新增规则结构。
    fn from(value: FfiNewIgnoreRule) -> Self {
        Self {
            scope: value.scope.into(),
            match_kind: value.match_kind.into(),
            target: value.target,
            note: value.note,
        }
    }
}

impl From<SmartCarePreferences> for FfiSmartCarePreferences {
    /// 将领域智能养护偏好转换为 FFI 智能养护偏好。
    fn from(value: SmartCarePreferences) -> Self {
        Self {
            include_cleanup: value.include_cleanup,
            include_protection: value.include_protection,
            include_performance: value.include_performance,
            include_updates: value.include_updates,
            include_clutter: value.include_clutter,
            deep_scan_enabled: value.deep_scan_enabled,
        }
    }
}

impl From<FfiSmartCarePreferences> for SmartCarePreferences {
    /// 将 FFI 智能养护偏好还原为领域智能养护偏好。
    fn from(value: FfiSmartCarePreferences) -> Self {
        Self {
            include_cleanup: value.include_cleanup,
            include_protection: value.include_protection,
            include_performance: value.include_performance,
            include_updates: value.include_updates,
            include_clutter: value.include_clutter,
            deep_scan_enabled: value.deep_scan_enabled,
        }
    }
}
