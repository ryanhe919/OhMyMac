// 通过 UniFFI 桥接后台健康告警、废纸篓卸载残留监听与严格只读定时计划任务接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 读取持久化保存的后台健康告警配置。
  public func healthAlertConfig() throws -> HealthAlertConfig {
    do {
      return Self.mapHealthAlertConfig(try handle.getHealthAlertConfig())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 规整并持久化保存后台健康告警配置。
  public func saveHealthAlertConfig(_ config: HealthAlertConfig) throws -> HealthAlertConfig {
    do {
      let saved = try handle.saveHealthAlertConfig(config: Self.mapFfiHealthAlertConfig(config))
      return Self.mapHealthAlertConfig(saved)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 评估单轮宿主机健康指标并返回新增触发告警、冷却抑制计数与连续内存压力计数。
  public func evaluateHealthAlerts(
    _ input: HealthAlertEvaluationInput
  ) throws -> HealthAlertEvaluationOutcome {
    do {
      let raw = try handle.evaluateHealthAlerts(
        input: FfiHealthAlertEvaluationInput(
          startupDiskTotalBytes: input.startupDiskTotalBytes,
          startupDiskFreeBytes: input.startupDiskFreeBytes,
          trashTotalBytes: input.trashTotalBytes,
          memoryUsedPercent: input.memoryUsedPercent,
          hungApps: input.hungApps.map {
            FfiHungAppCandidate(pid: $0.pid, name: $0.name, bundleId: $0.bundleID)
          },
          activeMalwareAlertCount: input.activeMalwareAlertCount,
          nowEpochSecs: input.nowEpochSecs
        )
      )
      return HealthAlertEvaluationOutcome(
        triggeredAlerts: raw.triggeredAlerts.map(Self.mapHealthAlertEvent),
        suppressedByCooldownCount: raw.suppressedByCooldownCount,
        consecutiveMemoryPressureSamples: raw.consecutiveMemoryPressureSamples
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 按创建时间倒序查询持久化保存的后台健康告警列表。
  public func listHealthAlerts(limit: UInt32, activeOnly: Bool) throws -> [HealthAlertEvent] {
    do {
      return try handle.listHealthAlerts(limit: limit, activeOnly: activeOnly)
        .map(Self.mapHealthAlertEvent)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将指定后台健康告警标记为已确认忽略。
  public func acknowledgeHealthAlert(alertID: String) throws -> Bool {
    do {
      return try handle.acknowledgeHealthAlert(alertId: alertID)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 启动废纸篓 `.app` 卸载残留监听会话并返回当前运行态快照。
  public func startTrashAppWatcher(
    customTrashDir: String?,
    customHomeDir: String?
  ) throws -> TrashAppWatcherStatus {
    do {
      return Self.mapTrashWatcherStatus(
        try handle.startTrashAppWatcher(
          customTrashDir: customTrashDir,
          customHomeDir: customHomeDir
        )
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 优雅停止废纸篓 `.app` 卸载残留监听会话并返回最新状态快照。
  public func stopTrashAppWatcher() throws -> TrashAppWatcherStatus {
    do {
      return Self.mapTrashWatcherStatus(try handle.stopTrashAppWatcher())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询废纸篓 `.app` 卸载残留监听器当前运行态快照。
  public func trashAppWatcherStatus() throws -> TrashAppWatcherStatus {
    do {
      return Self.mapTrashWatcherStatus(try handle.getTrashAppWatcherStatus())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 按需立即分析指定废纸篓 `.app` 的非受保护关联残留并在命中时返回提议。
  public func inspectTrashedAppNow(
    trashedAppPath: String,
    homeDirOverride: String?
  ) throws -> TrashAppLeftoverOffer? {
    do {
      return try handle.inspectTrashedAppNow(
        trashedAppPath: trashedAppPath,
        homeDirOverride: homeDirOverride
      ).map(Self.mapTrashLeftoverOffer)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询持久化保存的废纸篓 `.app` 卸载残留提议列表。
  public func listTrashAppLeftoverOffers(activeOnly: Bool) throws -> [TrashAppLeftoverOffer] {
    do {
      return try handle.listTrashAppLeftoverOffers(activeOnly: activeOnly)
        .map(Self.mapTrashLeftoverOffer)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将指定废纸篓 `.app` 卸载残留提议标记为已处理或已忽略。
  public func dismissTrashAppLeftoverOffer(offerID: String) throws -> Bool {
    do {
      return try handle.dismissTrashAppLeftoverOffer(offerId: offerID)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询全部持久化只读定时计划任务规则。
  public func listScheduledTaskRules() throws -> [ScheduledTaskRule] {
    do {
      return try handle.listScheduledTaskRules().map(Self.mapScheduledTaskRule)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 强制固化只读标志并持久化保存单条定时计划任务规则。
  public func saveScheduledTaskRule(_ rule: ScheduledTaskRule) throws -> ScheduledTaskRule {
    do {
      let saved = try handle.saveScheduledTaskRule(rule: Self.mapFfiScheduledTaskRule(rule))
      return Self.mapScheduledTaskRule(saved)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询最近执行的只读定时计划任务历史结果列表。
  public func listScheduledTaskRuns(limit: UInt32) throws -> [ScheduledTaskRunResult] {
    do {
      return try handle.listScheduledTaskRuns(limit: limit).map(Self.mapScheduledTaskRunResult)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 以严格只读模式异步执行单次指定定时计划任务（零文件删除）。
  public func executeScheduledTask(
    kind: ScheduledTaskKind,
    nowEpochSecs: Int64
  ) async throws -> ScheduledTaskRunResult {
    do {
      let raw = try await handle.executeScheduledTask(
        kind: Self.mapFfiScheduledTaskKind(kind),
        nowEpochSecs: nowEpochSecs
      )
      return Self.mapScheduledTaskRunResult(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 以严格只读模式异步执行全部已到期定时计划任务（零文件删除）。
  public func runDueScheduledTasks(nowEpochSecs: Int64) async throws -> [ScheduledTaskRunResult] {
    do {
      return try await handle.runDueScheduledTasks(nowEpochSecs: nowEpochSecs)
        .map(Self.mapScheduledTaskRunResult)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 FFI 健康告警类别枚举映射为 Swift 领域枚举。
  private static func mapHealthAlertKind(_ raw: FfiHealthAlertKind) -> HealthAlertKind {
    switch raw {
    case .lowDiskSpace: .lowDiskSpace
    case .trashOverflow: .trashOverflow
    case .sustainedMemoryPressure: .sustainedMemoryPressure
    case .hungApplication: .hungApplication
    case .realtimeMalwareThreat: .realtimeMalwareThreat
    case .trashAppLeftovers: .trashAppLeftovers
    }
  }

  /// 将 FFI 健康告警严重度枚举映射为 Swift 领域枚举。
  private static func mapHealthAlertSeverity(_ raw: FfiHealthAlertSeverity) -> HealthAlertSeverity {
    switch raw {
    case .info: .info
    case .warning: .warning
    case .critical: .critical
    }
  }

  /// 将 FFI 健康告警配置映射为 Swift 领域模型。
  private static func mapHealthAlertConfig(_ raw: FfiHealthAlertConfig) -> HealthAlertConfig {
    HealthAlertConfig(
      enabled: raw.enabled,
      lowDiskFreePercentThreshold: raw.lowDiskFreePercentThreshold,
      lowDiskFreeGBThreshold: raw.lowDiskFreeGbThreshold,
      trashOverflowGBThreshold: raw.trashOverflowGbThreshold,
      memoryPressurePercentThreshold: raw.memoryPressurePercentThreshold,
      memoryPressureSustainedSamples: raw.memoryPressureSustainedSamples,
      hungAppAlertsEnabled: raw.hungAppAlertsEnabled,
      malwareAlertsEnabled: raw.malwareAlertsEnabled,
      trashAppWatcherEnabled: raw.trashAppWatcherEnabled,
      cooldownMinutes: raw.cooldownMinutes
    )
  }

  /// 将 Swift 健康告警配置映射为 FFI 记录结构。
  private static func mapFfiHealthAlertConfig(
    _ config: HealthAlertConfig
  ) -> FfiHealthAlertConfig {
    FfiHealthAlertConfig(
      enabled: config.enabled,
      lowDiskFreePercentThreshold: config.lowDiskFreePercentThreshold,
      lowDiskFreeGbThreshold: config.lowDiskFreeGBThreshold,
      trashOverflowGbThreshold: config.trashOverflowGBThreshold,
      memoryPressurePercentThreshold: config.memoryPressurePercentThreshold,
      memoryPressureSustainedSamples: config.memoryPressureSustainedSamples,
      hungAppAlertsEnabled: config.hungAppAlertsEnabled,
      malwareAlertsEnabled: config.malwareAlertsEnabled,
      trashAppWatcherEnabled: config.trashAppWatcherEnabled,
      cooldownMinutes: config.cooldownMinutes
    )
  }

  /// 将 FFI 健康告警事件映射为 Swift 领域模型。
  private static func mapHealthAlertEvent(_ raw: FfiHealthAlertEvent) -> HealthAlertEvent {
    HealthAlertEvent(
      id: raw.id,
      kind: mapHealthAlertKind(raw.kind),
      severity: mapHealthAlertSeverity(raw.severity),
      title: raw.title,
      detail: raw.detail,
      subjectKey: raw.subjectKey,
      reclaimableBytes: raw.reclaimableBytes,
      actionLabel: raw.actionLabel,
      targetSection: raw.targetSection,
      createdAtEpochSecs: raw.createdAtEpochSecs,
      acknowledged: raw.acknowledged
    )
  }

  /// 将 FFI 废纸篓监听器状态映射为 Swift 领域模型。
  private static func mapTrashWatcherStatus(
    _ raw: FfiTrashAppWatcherStatus
  ) -> TrashAppWatcherStatus {
    TrashAppWatcherStatus(
      isRunning: raw.isRunning,
      backendName: raw.backendName,
      watchedTrashPath: raw.watchedTrashPath,
      offersDetectedCount: raw.offersDetectedCount,
      activeOfferCount: raw.activeOfferCount
    )
  }

  /// 将 FFI 废纸篓应用卸载残留提议映射为 Swift 领域模型。
  private static func mapTrashLeftoverOffer(
    _ raw: FfiTrashAppLeftoverOffer
  ) -> TrashAppLeftoverOffer {
    TrashAppLeftoverOffer(
      id: raw.id,
      appName: raw.appName,
      bundleID: raw.bundleId,
      trashedAppPath: raw.trashedAppPath,
      leftoverPaths: raw.leftoverPaths.map(Self.mapArtifact),
      totalLeftoverBytes: raw.totalLeftoverBytes,
      detectedAtEpochSecs: raw.detectedAtEpochSecs,
      dismissed: raw.dismissed
    )
  }

  /// 将 Swift 定时任务类别映射为 FFI 枚举值。
  private static func mapFfiScheduledTaskKind(_ kind: ScheduledTaskKind) -> FfiScheduledTaskKind {
    switch kind {
    case .smartCareSilentScan: .smartCareSilentScan
    case .malwareRuleDbCheck: .malwareRuleDbCheck
    }
  }

  /// 将 FFI 定时任务类别映射为 Swift 领域枚举。
  private static func mapScheduledTaskKind(_ raw: FfiScheduledTaskKind) -> ScheduledTaskKind {
    switch raw {
    case .smartCareSilentScan: .smartCareSilentScan
    case .malwareRuleDbCheck: .malwareRuleDbCheck
    }
  }

  /// 将 Swift 定时频率映射为 FFI 枚举值。
  private static func mapFfiScheduleFrequency(_ freq: ScheduleFrequency) -> FfiScheduleFrequency {
    switch freq {
    case .off: .off
    case .daily: .daily
    case .weekly: .weekly
    case .monthly: .monthly
    }
  }

  /// 将 FFI 定时频率映射为 Swift 领域枚举。
  private static func mapScheduleFrequency(_ raw: FfiScheduleFrequency) -> ScheduleFrequency {
    switch raw {
    case .off: .off
    case .daily: .daily
    case .weekly: .weekly
    case .monthly: .monthly
    }
  }

  /// 将 FFI 定时计划规则映射为 Swift 领域模型。
  private static func mapScheduledTaskRule(_ raw: FfiScheduledTaskRule) -> ScheduledTaskRule {
    ScheduledTaskRule(
      id: raw.id,
      kind: mapScheduledTaskKind(raw.kind),
      enabled: raw.enabled,
      frequency: mapScheduleFrequency(raw.frequency),
      preferredHour: raw.preferredHour,
      readOnlyEnforced: raw.readOnlyEnforced,
      lastRunEpochSecs: raw.lastRunEpochSecs,
      lastRunStatus: raw.lastRunStatus,
      lastRunSummary: raw.lastRunSummary,
      nextRunEpochSecs: raw.nextRunEpochSecs
    )
  }

  /// 将 Swift 定时计划规则映射为 FFI 记录结构并强制固化只读标志。
  private static func mapFfiScheduledTaskRule(_ rule: ScheduledTaskRule) -> FfiScheduledTaskRule {
    FfiScheduledTaskRule(
      id: rule.id,
      kind: mapFfiScheduledTaskKind(rule.kind),
      enabled: rule.enabled,
      frequency: mapFfiScheduleFrequency(rule.frequency),
      preferredHour: rule.preferredHour,
      readOnlyEnforced: true,
      lastRunEpochSecs: rule.lastRunEpochSecs,
      lastRunStatus: rule.lastRunStatus,
      lastRunSummary: rule.lastRunSummary,
      nextRunEpochSecs: rule.nextRunEpochSecs
    )
  }

  /// 将 FFI 定时计划执行结果映射为 Swift 领域模型。
  private static func mapScheduledTaskRunResult(
    _ raw: FfiScheduledTaskRunResult
  ) -> ScheduledTaskRunResult {
    ScheduledTaskRunResult(
      ruleID: raw.ruleId,
      kind: mapScheduledTaskKind(raw.kind),
      startedAtEpochSecs: raw.startedAtEpochSecs,
      finishedAtEpochSecs: raw.finishedAtEpochSecs,
      status: raw.status,
      summary: raw.summary,
      findingsCount: raw.findingsCount,
      reclaimableBytes: raw.reclaimableBytes,
      filesDeletedCount: raw.filesDeletedCount
    )
  }
}
