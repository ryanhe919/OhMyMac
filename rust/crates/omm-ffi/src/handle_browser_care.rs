//! 面向 Swift 宿主暴露的浏览器管家实时总览、标签治理动作与 Native Messaging 宿主清单管理 FFI 方法。

use std::path::PathBuf;
use std::sync::Arc;

use omm_engine::OhMyMacEngine;

use crate::handle::OhMyMacCoreHandle;
use crate::models_browser_care::{
    FfiBrowserCareActionRequest, FfiBrowserCareActionResult, FfiBrowserCareHostInstallEntry,
    FfiBrowserCareOverview, FfiBrowserCareRegisterRequest, FfiChromiumBrowserKind,
};
use crate::models_software::FfiError;

#[uniffi::export]
impl OhMyMacCoreHandle {
    /// 创建绑定独立隔离浏览器管家桥接目录与应用支持目录的内存态核心句柄（用于跨语言端到端测试）。
    #[uniffi::constructor]
    pub fn new_in_memory_with_browser_care_dirs(
        bridge_dir: String,
        app_support_dir: String,
    ) -> Result<Self, FfiError> {
        let engine = OhMyMacEngine::new_in_memory_with_browser_care_dirs(
            PathBuf::from(bridge_dir),
            PathBuf::from(app_support_dir),
        )?;
        Ok(Self {
            engine: Arc::new(engine),
        })
    }

    /// 同步读取全机 Chromium 浏览器管家实时标签负载快照与 Native Messaging 宿主注册状态。
    pub fn browser_care_overview(&self) -> FfiBrowserCareOverview {
        self.engine.browser_care_overview().into()
    }

    /// 校验扩展 ID 与宿主二进制并原子写入目标 Chromium 浏览器的 Native Messaging Host 清单。
    pub fn register_browser_care_host(
        &self,
        request: FfiBrowserCareRegisterRequest,
    ) -> Result<Vec<FfiBrowserCareHostInstallEntry>, FfiError> {
        let entries = self.engine.register_browser_care_host(request.into())?;
        Ok(entries.into_iter().map(Into::into).collect())
    }

    /// 安全卸载目标 Chromium 浏览器的 Native Messaging Host 清单文件。
    pub fn unregister_browser_care_host(
        &self,
        browsers: Vec<FfiChromiumBrowserKind>,
    ) -> Result<Vec<FfiBrowserCareHostInstallEntry>, FfiError> {
        let domain_browsers = browsers.into_iter().map(Into::into).collect();
        let entries = self.engine.unregister_browser_care_host(domain_browsers)?;
        Ok(entries.into_iter().map(Into::into).collect())
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 异步向本地在线 Chromium 扩展宿主派发单次标签治理动作并返回结构化回执。
    pub async fn execute_browser_care_action(
        &self,
        request: FfiBrowserCareActionRequest,
    ) -> Result<FfiBrowserCareActionResult, FfiError> {
        let result = self
            .engine
            .execute_browser_care_action(request.into())
            .await?;
        Ok(result.into())
    }
}
