// 为核心引擎协议提供后台健康告警、废纸篓应用残留监听与只读定时计划任务的默认兜底实现。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回安全均衡的后台健康告警配置。
  public func healthAlertConfig() throws -> HealthAlertConfig {
    HealthAlertConfig()
  }

  /// 默认直接回传传入的后台健康告警配置。
  public func saveHealthAlertConfig(_ config: HealthAlertConfig) throws -> HealthAlertConfig {
    config
  }

  /// 默认返回空触发结果的健康告警评估占位对象。
  public func evaluateHealthAlerts(
    _ input: HealthAlertEvaluationInput
  ) throws -> HealthAlertEvaluationOutcome {
    HealthAlertEvaluationOutcome()
  }

  /// 默认返回空的后台健康告警历史列表。
  public func listHealthAlerts(limit: UInt32, activeOnly: Bool) throws -> [HealthAlertEvent] {
    []
  }

  /// 默认返回未匹配任何健康告警事件。
  public func acknowledgeHealthAlert(alertID: String) throws -> Bool {
    false
  }

  /// 默认返回未启动状态的废纸篓监听器快照。
  public func startTrashAppWatcher(
    customTrashDir: String?,
    customHomeDir: String?
  ) throws -> TrashAppWatcherStatus {
    TrashAppWatcherStatus(isRunning: false, backendName: "Sandbox Feeder")
  }

  /// 默认返回已停止状态的废纸篓监听器快照。
  public func stopTrashAppWatcher() throws -> TrashAppWatcherStatus {
    TrashAppWatcherStatus(isRunning: false, backendName: "Sandbox Feeder")
  }

  /// 默认返回未启动状态的废纸篓监听器快照。
  public func trashAppWatcherStatus() throws -> TrashAppWatcherStatus {
    TrashAppWatcherStatus(isRunning: false, backendName: "Sandbox Feeder")
  }

  /// 默认返回未发现废纸篓应用残留提议。
  public func inspectTrashedAppNow(
    trashedAppPath: String,
    homeDirOverride: String?
  ) throws -> TrashAppLeftoverOffer? {
    nil
  }

  /// 默认返回空的废纸篓应用卸载残留提议列表。
  public func listTrashAppLeftoverOffers(activeOnly: Bool) throws -> [TrashAppLeftoverOffer] {
    []
  }

  /// 默认返回未匹配任何废纸篓应用残留提议。
  public func dismissTrashAppLeftoverOffer(offerID: String) throws -> Bool {
    false
  }

  /// 默认返回两条默认关闭且强制只读的内置定时计划任务规则。
  public func listScheduledTaskRules() throws -> [ScheduledTaskRule] {
    [
      ScheduledTaskRule(
        id: "sched:smart_care_silent_scan",
        kind: .smartCareSilentScan,
        enabled: false,
        frequency: .weekly,
        preferredHour: 3,
        readOnlyEnforced: true
      ),
      ScheduledTaskRule(
        id: "sched:malware_rule_db_check",
        kind: .malwareRuleDbCheck,
        enabled: false,
        frequency: .daily,
        preferredHour: 4,
        readOnlyEnforced: true
      ),
    ]
  }

  /// 默认强制固化只读标志并回传传入的定时计划任务规则。
  public func saveScheduledTaskRule(_ rule: ScheduledTaskRule) throws -> ScheduledTaskRule {
    ScheduledTaskRule(
      id: rule.id,
      kind: rule.kind,
      enabled: rule.enabled,
      frequency: rule.frequency,
      preferredHour: rule.preferredHour,
      readOnlyEnforced: true,
      lastRunEpochSecs: rule.lastRunEpochSecs,
      lastRunStatus: rule.lastRunStatus,
      lastRunSummary: rule.lastRunSummary,
      nextRunEpochSecs: rule.nextRunEpochSecs
    )
  }

  /// 默认返回空的定时计划任务执行历史列表。
  public func listScheduledTaskRuns(limit: UInt32) throws -> [ScheduledTaskRunResult] {
    []
  }

  /// 默认返回零删除的只读定时计划任务占位执行结果。
  public func executeScheduledTask(
    kind: ScheduledTaskKind,
    nowEpochSecs: Int64
  ) async throws -> ScheduledTaskRunResult {
    ScheduledTaskRunResult(
      ruleID: "sched:\(kind.rawValue)",
      kind: kind,
      startedAtEpochSecs: nowEpochSecs,
      finishedAtEpochSecs: nowEpochSecs,
      status: "succeeded",
      summary: "Read-only scheduled task completed (0 files deleted).",
      findingsCount: 0,
      reclaimableBytes: 0,
      filesDeletedCount: 0
    )
  }

  /// 默认返回空的到期计划任务执行结果集合。
  public func runDueScheduledTasks(nowEpochSecs: Int64) async throws -> [ScheduledTaskRunResult] {
    []
  }
}
