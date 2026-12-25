//! 面向 Swift 宿主暴露的后台健康告警、废纸篓卸载残留监听与严格只读定时任务 FFI 方法。

use std::path::{Path, PathBuf};

use crate::handle::OhMyMacCoreHandle;
use crate::models_daemon::{
    FfiHealthAlertConfig, FfiHealthAlertEvaluationInput, FfiHealthAlertEvaluationOutcome,
    FfiHealthAlertEvent, FfiScheduledTaskKind, FfiScheduledTaskRule, FfiScheduledTaskRunResult,
    FfiTrashAppLeftoverOffer, FfiTrashAppWatcherStatus,
};
use crate::models_software::FfiError;

#[uniffi::export(async_runtime = "tokio")]
impl OhMyMacCoreHandle {
    /// 读取持久化保存的后台健康告警配置。
    pub fn get_health_alert_config(&self) -> Result<FfiHealthAlertConfig, FfiError> {
        Ok(self.engine.health_alert_config()?.into())
    }

    /// 规整并持久化保存后台健康告警配置。
    pub fn save_health_alert_config(
        &self,
        config: FfiHealthAlertConfig,
    ) -> Result<FfiHealthAlertConfig, FfiError> {
        Ok(self.engine.save_health_alert_config(config.into())?.into())
    }

    /// 评估单轮宿主机健康快照并返回触发的新增告警、冷却抑制计数与连续内存压力计数。
    pub fn evaluate_health_alerts(
        &self,
        input: FfiHealthAlertEvaluationInput,
    ) -> Result<FfiHealthAlertEvaluationOutcome, FfiError> {
        Ok(self.engine.evaluate_health_alerts(input.into())?.into())
    }

    /// 按创建时间倒序查询持久化保存的后台健康告警事件列表。
    pub fn list_health_alerts(
        &self,
        limit: u32,
        active_only: bool,
    ) -> Result<Vec<FfiHealthAlertEvent>, FfiError> {
        Ok(self
            .engine
            .list_health_alerts(limit, active_only)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// 将指定后台健康告警标记为已确认忽略。
    pub fn acknowledge_health_alert(&self, alert_id: String) -> Result<bool, FfiError> {
        Ok(self.engine.acknowledge_health_alert(&alert_id)?)
    }

    /// 启动废纸篓 `.app` 卸载残留监听会话并返回当前运行态快照。
    pub fn start_trash_app_watcher(
        &self,
        custom_trash_dir: Option<String>,
        custom_home_dir: Option<String>,
    ) -> Result<FfiTrashAppWatcherStatus, FfiError> {
        Ok(self
            .engine
            .start_trash_app_watcher(
                custom_trash_dir.map(PathBuf::from),
                custom_home_dir.map(PathBuf::from),
            )?
            .into())
    }

    /// 优雅停止废纸篓 `.app` 卸载残留监听会话并返回最新状态快照。
    pub fn stop_trash_app_watcher(&self) -> Result<FfiTrashAppWatcherStatus, FfiError> {
        Ok(self.engine.stop_trash_app_watcher()?.into())
    }

    /// 查询废纸篓 `.app` 卸载残留监听器的当前运行状态与活跃提议数量。
    pub fn get_trash_app_watcher_status(&self) -> Result<FfiTrashAppWatcherStatus, FfiError> {
        Ok(self.engine.trash_app_watcher_status()?.into())
    }

    /// 按需立即分析指定废纸篓 `.app` 的非受保护关联残留，命中时落盘提议并返回。
    pub fn inspect_trashed_app_now(
        &self,
        trashed_app_path: String,
        home_dir_override: Option<String>,
    ) -> Result<Option<FfiTrashAppLeftoverOffer>, FfiError> {
        let home_path = home_dir_override.map(PathBuf::from);
        let offer = self
            .engine
            .inspect_trashed_app_now(Path::new(&trashed_app_path), home_path.as_deref())?;
        Ok(offer.map(Into::into))
    }

    /// 查询持久化保存的废纸篓 `.app` 卸载残留提议列表。
    pub fn list_trash_app_leftover_offers(
        &self,
        active_only: bool,
    ) -> Result<Vec<FfiTrashAppLeftoverOffer>, FfiError> {
        Ok(self
            .engine
            .list_trash_app_leftover_offers(active_only)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// 将指定废纸篓 `.app` 卸载残留提议标记为已处理或已忽略。
    pub fn dismiss_trash_app_leftover_offer(&self, offer_id: String) -> Result<bool, FfiError> {
        Ok(self.engine.dismiss_trash_app_leftover_offer(&offer_id)?)
    }

    /// 查询全部持久化只读定时计划任务规则。
    pub fn list_scheduled_task_rules(&self) -> Result<Vec<FfiScheduledTaskRule>, FfiError> {
        Ok(self
            .engine
            .list_scheduled_task_rules()?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// 强制固化只读标志并持久化保存单条定时计划任务规则。
    pub fn save_scheduled_task_rule(
        &self,
        rule: FfiScheduledTaskRule,
    ) -> Result<FfiScheduledTaskRule, FfiError> {
        Ok(self.engine.save_scheduled_task_rule(rule.into())?.into())
    }

    /// 查询最近执行的只读定时计划任务历史结果列表。
    pub fn list_scheduled_task_runs(
        &self,
        limit: u32,
    ) -> Result<Vec<FfiScheduledTaskRunResult>, FfiError> {
        Ok(self
            .engine
            .list_scheduled_task_runs(limit)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// 以严格只读模式异步执行单次指定定时计划任务（零文件删除）。
    pub async fn execute_scheduled_task(
        &self,
        kind: FfiScheduledTaskKind,
        now_epoch_secs: i64,
    ) -> Result<FfiScheduledTaskRunResult, FfiError> {
        Ok(self
            .engine
            .execute_scheduled_task(kind.into(), now_epoch_secs)
            .await?
            .into())
    }

    /// 以严格只读模式异步执行全部已到期定时计划任务（零文件删除）。
    pub async fn run_due_scheduled_tasks(
        &self,
        now_epoch_secs: i64,
    ) -> Result<Vec<FfiScheduledTaskRunResult>, FfiError> {
        Ok(self
            .engine
            .run_due_scheduled_tasks(now_epoch_secs)
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }
}
