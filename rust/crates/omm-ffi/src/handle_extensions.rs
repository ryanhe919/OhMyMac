//! 面向 Swift 宿主暴露扩展与插件盘点、PlugInKit 启停切换及移除安全校验 FFI 方法。

use crate::handle::OhMyMacCoreHandle;
use crate::models_extensions::{FfiExtensionInventory, FfiExtensionItem, FfiExtensionToggleResult};
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 异步扫描本机应用扩展、系统插件、音频插件与浏览器扩展清单。
    pub async fn scan_extensions(&self) -> Result<FfiExtensionInventory, FfiError> {
        let inventory = self.engine.scan_extensions().await?;
        Ok(inventory.into())
    }

    /// 异步切换第三方 PlugInKit 扩展的启用或停用状态并写入活动历史。
    pub async fn toggle_extension(
        &self,
        extension_id: String,
        identifier: String,
        enabled: bool,
    ) -> Result<FfiExtensionToggleResult, FfiError> {
        let result = self
            .engine
            .toggle_extension(&extension_id, &identifier, enabled)
            .await?;
        Ok(result.into())
    }

    /// 校验指定扩展条目是否允许通过废纸篓安全移除。
    pub fn validate_removable_extension(&self, item: FfiExtensionItem) -> Result<bool, FfiError> {
        self.engine.validate_removable_extension(&item.into())?;
        Ok(true)
    }
}
