// 为模拟引擎提供后台健康告警的阈值评估、自动消解已恢复告警、冷却防骚扰及去重确认逻辑。

import Foundation

extension MockOhMyMacEngine {
  private static let evalBytesPerDecimalGB: UInt64 = 1_000_000_000  // 模拟告警阈值计算使用的十进制吉字节常量

  /// 按配置阈值、状态对账自动消解与防骚扰冷却窗口在内存中评估单轮模拟健康告警。
  public func evaluateHealthAlerts(
    _ input: HealthAlertEvaluationInput
  ) throws -> HealthAlertEvaluationOutcome {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      let cfg = daemonMock.config
      guard cfg.enabled else {
        daemonMock.consecutiveMemorySamples = 0
        Self.acknowledgeAllEvaluatedMockAlertsLocked(daemonMock)
        return HealthAlertEvaluationOutcome()
      }
      let hasSystemMetrics = input.startupDiskTotalBytes > 0
      let hasMemorySample = hasSystemMetrics || input.memoryUsedPercent > 0
      if hasMemorySample {
        if input.memoryUsedPercent >= cfg.memoryPressurePercentThreshold {
          let (next, overflow) = daemonMock.consecutiveMemorySamples.addingReportingOverflow(1)
          daemonMock.consecutiveMemorySamples = overflow ? UInt32.max : next
        } else {
          daemonMock.consecutiveMemorySamples = 0
        }
      }
      let candidates = Self.buildMockAlertCandidates(
        config: cfg,
        input: input,
        consecutiveMemory: daemonMock.consecutiveMemorySamples
      )
      Self.reconcileActiveMockAlertsLocked(
        daemonMock,
        config: cfg,
        input: input,
        candidates: candidates
      )
      let cooldownSecs = Int64(cfg.cooldownMinutes) * 60
      var triggered: [HealthAlertEvent] = []
      var suppressed: UInt32 = 0
      for item in candidates {
        let key = "\(item.kind.rawValue):\(item.subjectKey)"
        if let last = daemonMock.cooldowns[key],
          input.nowEpochSecs >= last,
          input.nowEpochSecs - last < cooldownSecs
        {
          let (nextSup, supOverflow) = suppressed.addingReportingOverflow(1)
          suppressed = supOverflow ? UInt32.max : nextSup
          continue
        }
        daemonMock.cooldowns[key] = input.nowEpochSecs
        Self.acknowledgeMockAlertsBySubjectLocked(
          daemonMock,
          kind: item.kind,
          subjectKey: item.subjectKey
        )
        daemonMock.alerts.insert(item, at: 0)
        triggered.append(item)
      }
      return HealthAlertEvaluationOutcome(
        triggeredAlerts: triggered,
        suppressedByCooldownCount: suppressed,
        consecutiveMemoryPressureSamples: daemonMock.consecutiveMemorySamples
      )
    }
  }

  /// 确认并忽略指定的模拟后台健康告警及其同类别同主题的重复活跃告警。
  public func acknowledgeHealthAlert(alertID: String) throws -> Bool {
    try daemonMock.lock.withLock {
      if let err = daemonMock.forcedError { throw OhMyMacEngineError.operationFailed(err) }
      guard let idx = daemonMock.alerts.firstIndex(where: { $0.id == alertID }) else {
        return false
      }
      let target = daemonMock.alerts[idx]
      Self.acknowledgeMockAlertsBySubjectLocked(
        daemonMock,
        kind: target.kind,
        subjectKey: target.subjectKey
      )
      return true
    }
  }

  /// 在全局健康告警关闭时将内存中非废纸篓残留类的活跃模拟告警标记为已确认。
  private static func acknowledgeAllEvaluatedMockAlertsLocked(_ state: MockDaemonState) {
    state.alerts = state.alerts.map { alert in
      guard !alert.acknowledged, alert.kind != .trashAppLeftovers else { return alert }
      return Self.acknowledgedCopy(of: alert)
    }
  }

  /// 在持有状态锁前提下按最新候选集合自动清除已恢复或重复的活跃模拟告警。
  private static func reconcileActiveMockAlertsLocked(
    _ state: MockDaemonState,
    config: HealthAlertConfig,
    input: HealthAlertEvaluationInput,
    candidates: [HealthAlertEvent]
  ) {
    let hasSystemMetrics = input.startupDiskTotalBytes > 0
    let hasMemorySample = hasSystemMetrics || input.memoryUsedPercent > 0
    let candidateByKey: [String: HealthAlertEvent] = Dictionary(
      candidates.map { ("\($0.kind.rawValue):\($0.subjectKey)", $0) },
      uniquingKeysWith: { first, _ in first }
    )
    var seenKeys: Set<String> = []
    state.alerts = state.alerts.map { alert in
      guard !alert.acknowledged else { return alert }
      let key = "\(alert.kind.rawValue):\(alert.subjectKey)"
      let stillActive = Self.isMockAlertStillActive(
        alert,
        config: config,
        input: input,
        candidateKeys: Set(candidateByKey.keys),
        hasSystemMetrics: hasSystemMetrics,
        hasMemorySample: hasMemorySample
      )
      if !stillActive || !seenKeys.insert(key).inserted {
        return Self.acknowledgedCopy(of: alert)
      }
      if let fresh = candidateByKey[key] {
        return HealthAlertEvent(
          id: alert.id,
          kind: alert.kind,
          severity: fresh.severity,
          title: alert.title,
          detail: fresh.detail,
          subjectKey: alert.subjectKey,
          reclaimableBytes: fresh.reclaimableBytes,
          actionLabel: alert.actionLabel,
          targetSection: alert.targetSection,
          createdAtEpochSecs: alert.createdAtEpochSecs,
          acknowledged: false
        )
      }
      return alert
    }
  }

  /// 判断单条活跃模拟告警在本轮输入下是否仍未恢复。
  private static func isMockAlertStillActive(
    _ alert: HealthAlertEvent,
    config: HealthAlertConfig,
    input: HealthAlertEvaluationInput,
    candidateKeys: Set<String>,
    hasSystemMetrics: Bool,
    hasMemorySample: Bool
  ) -> Bool {
    let key = "\(alert.kind.rawValue):\(alert.subjectKey)"
    switch alert.kind {
    case .lowDiskSpace, .trashOverflow:
      return !hasSystemMetrics || candidateKeys.contains(key)
    case .sustainedMemoryPressure:
      return !hasMemorySample || input.memoryUsedPercent >= config.memoryPressurePercentThreshold
    case .hungApplication:
      return config.hungAppAlertsEnabled && candidateKeys.contains(key)
    case .realtimeMalwareThreat:
      return config.malwareAlertsEnabled && candidateKeys.contains(key)
    case .trashAppLeftovers:
      return true
    }
  }

  /// 批量将模拟告警列表中匹配指定类别与主题键的记录标记为已确认。
  private static func acknowledgeMockAlertsBySubjectLocked(
    _ state: MockDaemonState,
    kind: HealthAlertKind,
    subjectKey: String
  ) {
    state.alerts = state.alerts.map { alert in
      guard alert.kind == kind, alert.subjectKey == subjectKey else { return alert }
      return Self.acknowledgedCopy(of: alert)
    }
  }

  /// 构造单条模拟健康告警的已确认副本。
  private static func acknowledgedCopy(of alert: HealthAlertEvent) -> HealthAlertEvent {
    HealthAlertEvent(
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

  /// 按当前阈值与采样输入构造模拟待评估健康告警候选列表。
  private static func buildMockAlertCandidates(
    config: HealthAlertConfig,
    input: HealthAlertEvaluationInput,
    consecutiveMemory: UInt32
  ) -> [HealthAlertEvent] {
    var out: [HealthAlertEvent] = []
    let ts = input.nowEpochSecs
    let freePct: UInt64 =
      if input.startupDiskTotalBytes > 0 {
        UInt64(
          min(
            100,
            max(
              0,
              Int(
                (Double(input.startupDiskFreeBytes) / Double(input.startupDiskTotalBytes) * 100.0)
                  .rounded(.towardZero)
              )
            )
          )
        )
      } else {
        100
      }
    if input.startupDiskTotalBytes > 0
      && (freePct <= UInt64(config.lowDiskFreePercentThreshold)
        || input.startupDiskFreeBytes
          <= UInt64(config.lowDiskFreeGBThreshold) * evalBytesPerDecimalGB)
    {
      out.append(
        .init(
          id: "halert:disk:\(ts)", kind: .lowDiskSpace,
          severity: freePct <= 5 ? .critical : .warning,
          title: "Low Startup Disk Space", detail: "Only \(freePct)% remaining on startup disk.",
          subjectKey: "startup_disk", actionLabel: "Clean Space", targetSection: "deep_cleanup",
          createdAtEpochSecs: ts))
    }
    if input.trashTotalBytes >= UInt64(config.trashOverflowGBThreshold) * evalBytesPerDecimalGB {
      out.append(
        .init(
          id: "halert:trash:\(ts)", kind: .trashOverflow, severity: .warning,
          title: "Trash Exceeded Threshold", detail: "Trash size exceeded configured threshold.",
          subjectKey: "trash", reclaimableBytes: input.trashTotalBytes, actionLabel: "Empty Trash",
          targetSection: "deep_cleanup", createdAtEpochSecs: ts))
    }
    if consecutiveMemory >= config.memoryPressureSustainedSamples {
      out.append(
        .init(
          id: "halert:mem:\(ts)", kind: .sustainedMemoryPressure,
          severity: input.memoryUsedPercent >= 92 ? .critical : .warning,
          title: "Sustained Memory Pressure",
          detail: "Memory usage remained at \(input.memoryUsedPercent)%.",
          subjectKey: "memory_pressure", actionLabel: "Free RAM", targetSection: "performance",
          createdAtEpochSecs: ts))
    }
    if config.hungAppAlertsEnabled {
      for app in input.hungApps where app.pid > 0 && !app.name.isEmpty {
        out.append(
          .init(
            id: "halert:hung:\(app.pid):\(ts)", kind: .hungApplication, severity: .warning,
            title: "\(app.name) Is Not Responding",
            detail: "Process PID \(app.pid) appears unresponsive.",
            subjectKey: "hung:\(app.pid):\(app.name)", actionLabel: "Force Quit",
            targetSection: "performance", createdAtEpochSecs: ts))
      }
    }
    if config.malwareAlertsEnabled && input.activeMalwareAlertCount > 0 {
      out.append(
        .init(
          id: "halert:malware:\(ts)", kind: .realtimeMalwareThreat, severity: .critical,
          title: "Real-Time Malware Threat Detected",
          detail: "\(input.activeMalwareAlertCount) active threat(s) detected.",
          subjectKey: "realtime_malware", actionLabel: "Inspect Threats",
          targetSection: "protection", createdAtEpochSecs: ts))
    }
    return out
  }
}
