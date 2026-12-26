// 为模拟引擎提供后台健康告警、废纸篓应用卸载残留提议与只读定时计划任务的确定性测试夹具。

import Foundation

/// 维护模拟引擎中健康告警配置、告警记录、废纸篓监听状态与只读定时任务的可变状态容器。
public final class MockDaemonState: @unchecked Sendable {
  let lock = NSLock()
  var config = HealthAlertConfig()
  var alerts: [HealthAlertEvent] = MockOhMyMacEngine.makeSampleHealthAlerts()
  var offers: [TrashAppLeftoverOffer] = MockOhMyMacEngine.makeSampleTrashLeftoverOffers()
  var rules: [ScheduledTaskRule] = MockOhMyMacEngine.makeSampleScheduledTaskRules()
  var runs: [ScheduledTaskRunResult] = MockOhMyMacEngine.makeSampleScheduledTaskRuns()
  var trashWatcherRunning = true
  var trashWatcherStarts = 0
  var trashWatcherStops = 0
  var consecutiveMemorySamples: UInt32 = 0
  var cooldowns: [String: Int64] = [:]
  var forcedError: String?

  /// 初始化默认包含丰富样例数据的守护状态容器。
  public init() {}

  /// 将模拟守护状态重置为空告警、空提议且未启动监听的洁净场景。
  public func configureEmpty() {
    lock.withLock {
      config = HealthAlertConfig(enabled: false, trashAppWatcherEnabled: false)
      alerts = []
      offers = []
      rules = [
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
      runs = []
      trashWatcherRunning = false
      consecutiveMemorySamples = 0
      cooldowns = [:]
    }
  }

  /// 按测试场景按需覆盖模拟配置、告警列表、废纸篓提议与定时规则。
  public func configure(
    config: HealthAlertConfig? = nil,
    alerts: [HealthAlertEvent]? = nil,
    offers: [TrashAppLeftoverOffer]? = nil,
    rules: [ScheduledTaskRule]? = nil,
    trashWatcherRunning: Bool? = nil
  ) {
    lock.withLock {
      if let config { self.config = config }
      if let alerts { self.alerts = alerts }
      if let offers { self.offers = offers }
      if let rules { self.rules = rules }
      if let trashWatcherRunning { self.trashWatcherRunning = trashWatcherRunning }
    }
  }

  /// 注入模拟守护接口失败错误。
  public func setForcedError(_ message: String?) {
    lock.withLock { forcedError = message }
  }

  /// 返回废纸篓监听器的累计启动与停止调用次数。
  public func recordedTrashWatcherLifecycle() -> (starts: Int, stops: Int) {
    lock.withLock { (trashWatcherStarts, trashWatcherStops) }
  }
}

extension MockOhMyMacEngine {
  private static let fixedDaemonEpochSecs: Int64 = 1_766_550_000  // 视觉回归与单测使用的确定性守护时间戳

  /// 构造包含低磁盘空间与无响应应用样例的确定性后台健康告警列表。
  public static func makeSampleHealthAlerts() -> [HealthAlertEvent] {
    [
      HealthAlertEvent(
        id: "halert:disk:sample-1",
        kind: .lowDiskSpace,
        severity: .warning,
        title: "Low Startup Disk Space",
        detail: "Only 11.8 GB (8%) remaining on Macintosh HD.",
        subjectKey: "startup_disk",
        reclaimableBytes: 4_820_000_000,
        actionLabel: "Clean Space",
        targetSection: "deep_cleanup",
        createdAtEpochSecs: fixedDaemonEpochSecs - 180,
        acknowledged: false
      ),
      HealthAlertEvent(
        id: "halert:hung:sample-2",
        kind: .hungApplication,
        severity: .warning,
        title: "Legacy Design Studio Is Not Responding",
        detail: "Process PID 9308 appears unresponsive.",
        subjectKey: "hung:9308:Legacy Design Studio",
        reclaimableBytes: 0,
        actionLabel: "Force Quit",
        targetSection: "performance",
        createdAtEpochSecs: fixedDaemonEpochSecs - 60,
        acknowledged: false
      ),
    ]
  }

  /// 构造包含多类非受保护应用残留文件的确定性废纸篓应用卸载提议列表。
  public static func makeSampleTrashLeftoverOffers() -> [TrashAppLeftoverOffer] {
    let items: [AssociatedArtifact] = [
      .init(
        id: "art:sketch:cache", path: "/Users/demo/Library/Caches/com.example.sketchpro",
        displayName: "com.example.sketchpro", sizeBytes: 342_000_000, confidence: .exact,
        category: .cache, reason: "精确匹配 Bundle ID (com.example.sketchpro)", safeToClean: true),
      .init(
        id: "art:sketch:support", path: "/Users/demo/Library/Application Support/SketchPro",
        displayName: "SketchPro", sizeBytes: 128_500_000, confidence: .exact,
        category: .userData, reason: "精确匹配应用支持目录"),
      .init(
        id: "art:sketch:prefs",
        path: "/Users/demo/Library/Preferences/com.example.sketchpro.plist",
        displayName: "com.example.sketchpro.plist", sizeBytes: 42_000, confidence: .exact,
        category: .preferences, reason: "精确匹配偏好设置文件"),
      .init(
        id: "art:sketch:logs", path: "/Users/demo/Library/Logs/SketchPro",
        displayName: "SketchPro", sizeBytes: 14_200_000, confidence: .heuristic,
        category: .logs, reason: "按应用名称启发式匹配（请人工确认）", safeToClean: true),
    ]
    return [
      TrashAppLeftoverOffer(
        id: "trashoffer:/Users/demo/.Trash/SketchPro.app", appName: "SketchPro",
        bundleID: "com.example.sketchpro", trashedAppPath: "/Users/demo/.Trash/SketchPro.app",
        leftoverPaths: items, totalLeftoverBytes: 484_742_000,
        detectedAtEpochSecs: fixedDaemonEpochSecs - 45)
    ]
  }

  /// 构造包含确定性上次执行与下次计划时间戳的只读定时计划任务规则列表。
  public static func makeSampleScheduledTaskRules() -> [ScheduledTaskRule] {
    [
      ScheduledTaskRule(
        id: "sched:smart_care_silent_scan",
        kind: .smartCareSilentScan,
        enabled: true,
        frequency: .weekly,
        preferredHour: 3,
        readOnlyEnforced: true,
        lastRunEpochSecs: fixedDaemonEpochSecs - 86_400,
        lastRunStatus: "succeeded",
        lastRunSummary:
          "Read-only Smart Care scan completed: health score 91/100, 6 finding(s), 2.4 GB reclaimable (0 files deleted).",
        nextRunEpochSecs: fixedDaemonEpochSecs + 518_400
      ),
      ScheduledTaskRule(
        id: "sched:malware_rule_db_check",
        kind: .malwareRuleDbCheck,
        enabled: true,
        frequency: .daily,
        preferredHour: 4,
        readOnlyEnforced: true,
        lastRunEpochSecs: fixedDaemonEpochSecs - 7_200,
        lastRunStatus: "succeeded",
        lastRunSummary:
          "Read-only malware rule check completed: DB v20260401 (24 rules, 128 hashes), 0 quarantined (0 files deleted).",
        nextRunEpochSecs: fixedDaemonEpochSecs + 79_200
      ),
    ]
  }

  /// 构造确定性的只读定时计划任务历史执行结果列表。
  public static func makeSampleScheduledTaskRuns() -> [ScheduledTaskRunResult] {
    [
      ScheduledTaskRunResult(
        ruleID: "sched:malware_rule_db_check",
        kind: .malwareRuleDbCheck,
        startedAtEpochSecs: fixedDaemonEpochSecs - 7_205,
        finishedAtEpochSecs: fixedDaemonEpochSecs - 7_200,
        status: "succeeded",
        summary: "Read-only malware rule check completed (0 files deleted).",
        findingsCount: 0,
        reclaimableBytes: 0,
        filesDeletedCount: 0
      )
    ]
  }

  /// 读取模拟后台健康告警配置。
  public func healthAlertConfig() throws -> HealthAlertConfig {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      return daemonMock.config
    }
  }

  /// 规整并保存模拟后台健康告警配置。
  public func saveHealthAlertConfig(_ config: HealthAlertConfig) throws -> HealthAlertConfig {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      let clamped = HealthAlertConfig(
        enabled: config.enabled,
        lowDiskFreePercentThreshold: min(max(config.lowDiskFreePercentThreshold, 3), 40),
        lowDiskFreeGBThreshold: min(max(config.lowDiskFreeGBThreshold, 1), 200),
        trashOverflowGBThreshold: min(max(config.trashOverflowGBThreshold, 1), 200),
        memoryPressurePercentThreshold: min(max(config.memoryPressurePercentThreshold, 60), 98),
        memoryPressureSustainedSamples: min(max(config.memoryPressureSustainedSamples, 1), 12),
        hungAppAlertsEnabled: config.hungAppAlertsEnabled,
        malwareAlertsEnabled: config.malwareAlertsEnabled,
        trashAppWatcherEnabled: config.trashAppWatcherEnabled,
        cooldownMinutes: min(max(config.cooldownMinutes, 5), 1_440)
      )
      daemonMock.config = clamped
      return clamped
    }
  }

  /// 查询模拟后台健康告警列表。
  public func listHealthAlerts(limit: UInt32, activeOnly: Bool) throws -> [HealthAlertEvent] {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      let filtered = activeOnly ? daemonMock.alerts.filter { !$0.acknowledged } : daemonMock.alerts
      return Array(filtered.prefix(Int(limit == 0 ? 50 : limit)))
    }
  }

  /// 启动模拟废纸篓 `.app` 卸载残留监听会话。
  public func startTrashAppWatcher(
    customTrashDir: String?,
    customHomeDir: String?
  ) throws -> TrashAppWatcherStatus {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      daemonMock.trashWatcherRunning = true
      daemonMock.trashWatcherStarts += 1
      return Self.buildMockTrashStatusLocked(daemonMock, customTrashDir: customTrashDir)
    }
  }

  /// 停止模拟废纸篓 `.app` 卸载残留监听会话。
  public func stopTrashAppWatcher() throws -> TrashAppWatcherStatus {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      daemonMock.trashWatcherRunning = false
      daemonMock.trashWatcherStops += 1
      return Self.buildMockTrashStatusLocked(daemonMock, customTrashDir: nil)
    }
  }

  /// 查询模拟废纸篓 `.app` 监听运行态快照。
  public func trashAppWatcherStatus() throws -> TrashAppWatcherStatus {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      return Self.buildMockTrashStatusLocked(daemonMock, customTrashDir: nil)
    }
  }

  /// 按需查询匹配的模拟废纸篓应用卸载残留提议。
  public func inspectTrashedAppNow(
    trashedAppPath: String,
    homeDirOverride: String?
  ) throws -> TrashAppLeftoverOffer? {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      return daemonMock.offers.first { $0.trashedAppPath == trashedAppPath }
    }
  }

  /// 查询模拟废纸篓应用卸载残留提议列表。
  public func listTrashAppLeftoverOffers(activeOnly: Bool) throws -> [TrashAppLeftoverOffer] {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      return activeOnly ? daemonMock.offers.filter { !$0.dismissed } : daemonMock.offers
    }
  }

  /// 标记指定模拟废纸篓应用卸载残留提议为已忽略。
  public func dismissTrashAppLeftoverOffer(offerID: String) throws -> Bool {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      guard let idx = daemonMock.offers.firstIndex(where: { $0.id == offerID }) else {
        return false
      }
      let old = daemonMock.offers[idx]
      daemonMock.offers[idx] = TrashAppLeftoverOffer(
        id: old.id,
        appName: old.appName,
        bundleID: old.bundleID,
        trashedAppPath: old.trashedAppPath,
        leftoverPaths: old.leftoverPaths,
        totalLeftoverBytes: old.totalLeftoverBytes,
        detectedAtEpochSecs: old.detectedAtEpochSecs,
        dismissed: true
      )
      let pairedSubject = "trash_app:\(old.trashedAppPath)"
      daemonMock.alerts = daemonMock.alerts.map { alert in
        guard alert.kind == .trashAppLeftovers, alert.subjectKey == pairedSubject else {
          return alert
        }
        return HealthAlertEvent(
          id: alert.id,
          kind: alert.kind,
          severity: alert.severity,
          title: alert.title,
          detail: alert.detail,
          subjectKey: alert.subjectKey,
          reclaimableBytes: alert.reclaimableBytes,
          actionLabel: alert.actionLabel,
          targetSection: alert.targetSection,
          createdAtEpochSecs: alert.createdAtEpochSecs,
          acknowledged: true
        )
      }
      return true
    }
  }

  /// 查询模拟只读定时计划任务规则列表。
  public func listScheduledTaskRules() throws -> [ScheduledTaskRule] {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      return daemonMock.rules
    }
  }

  /// 强制只读并保存模拟定时计划任务规则。
  public func saveScheduledTaskRule(_ rule: ScheduledTaskRule) throws -> ScheduledTaskRule {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      let nextRun: Int64? =
        if rule.enabled, let interval = rule.frequency.intervalSecs {
          rule.nextRunEpochSecs ?? (rule.lastRunEpochSecs ?? Self.fixedDaemonEpochSecs) + interval
        } else {
          nil
        }
      let saved = ScheduledTaskRule(
        id: rule.id,
        kind: rule.kind,
        enabled: rule.enabled,
        frequency: rule.frequency,
        preferredHour: min(rule.preferredHour, 23),
        readOnlyEnforced: true,
        lastRunEpochSecs: rule.lastRunEpochSecs,
        lastRunStatus: rule.lastRunStatus,
        lastRunSummary: rule.lastRunSummary,
        nextRunEpochSecs: nextRun
      )
      if let idx = daemonMock.rules.firstIndex(where: { $0.kind == saved.kind }) {
        daemonMock.rules[idx] = saved
      } else {
        daemonMock.rules.append(saved)
      }
      return saved
    }
  }

  /// 查询模拟只读定时计划任务历史执行结果。
  public func listScheduledTaskRuns(limit: UInt32) throws -> [ScheduledTaskRunResult] {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      return Array(daemonMock.runs.prefix(Int(limit == 0 ? 20 : limit)))
    }
  }

  /// 执行单次模拟严格只读定时计划任务并恒返回零文件删除结果。
  public func executeScheduledTask(
    kind: ScheduledTaskKind,
    nowEpochSecs: Int64
  ) async throws -> ScheduledTaskRunResult {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      let ruleID = "sched:\(kind.rawValue)"
      let summary =
        kind == .smartCareSilentScan
        ? "Read-only Smart Care scan completed: health score 92/100 (0 files deleted)."
        : "Read-only malware rule check completed: DB v20260401 (0 files deleted)."
      let run = ScheduledTaskRunResult(
        ruleID: ruleID,
        kind: kind,
        startedAtEpochSecs: nowEpochSecs,
        finishedAtEpochSecs: nowEpochSecs,
        status: "succeeded",
        summary: summary,
        findingsCount: kind == .smartCareSilentScan ? 3 : 0,
        reclaimableBytes: kind == .smartCareSilentScan ? 1_200_000_000 : 0,
        filesDeletedCount: 0
      )
      daemonMock.runs.insert(run, at: 0)
      if let idx = daemonMock.rules.firstIndex(where: { $0.kind == kind }) {
        let old = daemonMock.rules[idx]
        let nextRun = old.enabled ? old.frequency.intervalSecs.map { nowEpochSecs + $0 } : nil
        daemonMock.rules[idx] = ScheduledTaskRule(
          id: old.id,
          kind: old.kind,
          enabled: old.enabled,
          frequency: old.frequency,
          preferredHour: old.preferredHour,
          readOnlyEnforced: true,
          lastRunEpochSecs: nowEpochSecs,
          lastRunStatus: "succeeded",
          lastRunSummary: summary,
          nextRunEpochSecs: nextRun
        )
      }
      return run
    }
  }

  /// 顺序执行模拟环境中全部已到期的只读定时计划任务。
  public func runDueScheduledTasks(nowEpochSecs: Int64) async throws -> [ScheduledTaskRunResult] {
    let dueKinds = try daemonMock.lock.withLock { () -> [ScheduledTaskKind] in
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      return daemonMock.rules.compactMap { rule in
        guard rule.enabled, rule.frequency != .off else { return nil }
        if let next = rule.nextRunEpochSecs, nowEpochSecs < next {
          return nil
        }
        return rule.kind
      }
    }
    var results: [ScheduledTaskRunResult] = []
    for kind in dueKinds {
      results.append(try await executeScheduledTask(kind: kind, nowEpochSecs: nowEpochSecs))
    }
    return results
  }

  /// 在持有状态锁前提下构造模拟废纸篓监听器状态快照。
  private static func buildMockTrashStatusLocked(
    _ state: MockDaemonState,
    customTrashDir: String?
  ) -> TrashAppWatcherStatus {
    TrashAppWatcherStatus(
      isRunning: state.trashWatcherRunning,
      backendName: "macOS FSEvents",
      watchedTrashPath: customTrashDir ?? "/Users/demo/.Trash",
      offersDetectedCount: UInt64(state.offers.count),
      activeOfferCount: UInt32(state.offers.filter { !$0.dismissed }.count)
    )
  }
}
