//! 编排系统扩展、传统插件、音频插件与浏览器扩展的盘点、状态切换及活动历史记录。

use omm_domain::{
    ActivityModule, ActivityStatus, DomainError, ExtensionInventory, ExtensionItem,
    ExtensionToggleResult, NewActivityEvent,
};

use crate::OhMyMacEngine;

impl OhMyMacEngine {
    /// 异步扫描本机全部八类系统扩展、传统插件、音频插件与浏览器扩展清单。
    pub async fn scan_extensions(&self) -> Result<ExtensionInventory, DomainError> {
        Ok(self.extensions.scan_inventory().await)
    }

    /// 异步切换指定第三方 PlugInKit 扩展的启用或停用状态并写入应用管理活动历史。
    pub async fn toggle_extension(
        &self,
        extension_id: &str,
        identifier: &str,
        enabled: bool,
    ) -> Result<ExtensionToggleResult, DomainError> {
        let result = self
            .extensions
            .toggle_extension(extension_id, identifier, enabled)
            .await?;
        self.record_extension_toggle_activity(&result);
        Ok(result)
    }

    /// 校验指定扩展条目是否允许通过废纸篓安全移除。
    pub fn validate_removable_extension(&self, item: &ExtensionItem) -> Result<(), DomainError> {
        self.extensions.validate_removable(item)
    }

    /// 将扩展启停切换执行结果记录至持久化活动历史数据库。
    pub(crate) fn record_extension_toggle_activity(&self, result: &ExtensionToggleResult) {
        let action = if result.enabled {
            "enable_extension"
        } else {
            "disable_extension"
        };
        let verb = if result.enabled { "启用" } else { "停用" };
        let status = if result.succeeded {
            ActivityStatus::Succeeded
        } else {
            ActivityStatus::Failed
        };
        let event = NewActivityEvent {
            module: ActivityModule::Applications,
            action: action.to_string(),
            title: format!("{verb}扩展 {}", result.identifier),
            detail: Some(result.message.clone()),
            reclaimed_bytes: 0,
            item_count: 1,
            status,
        };
        if let Err(err) = self.record_activity(event) {
            tracing::warn!(error = %err, "failed to persist extension toggle activity");
        }
    }
}
