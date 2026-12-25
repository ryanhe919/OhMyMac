// 为模拟引擎提供实时恶意软件监控状态、实时威胁告警与后台增量扫描的确定性测试夹具。

import Foundation

/// 维护模拟引擎中实时防护配置、运行态统计、告警列表与增量缓存计数的可变容器。
public final class MockRealtimeProtectionState: @unchecked Sendable {
  let lock = NSLock()
  var config = RealtimeProtectionConfig(
    enabled: true,
    periodicFrequency: .daily,
    watchPaths: [],
    excludedDirNames: [],
    debounceMs: 400,
    maxFilesPerSec: 20,
    autoNotify: true
  )
  var isRunning = true
  var backendName = "macOS FSEvents"
  var watchedPathCount: UInt32 = 6
  var eventsReceived: UInt64 = 1_248
  var eventsDebounced: UInt64 = 312
  var eventsExcluded: UInt64 = 894
  var eventsRateLimited: UInt64 = 0
  var filesScanned: UInt64 = 42
  var threatsDetected: UInt64 = 2
  var lastEventEpochSecs: Int64? = 1_766_550_000
  var lastIncrementalScanEpochSecs: Int64? = 1_766_546_400
  var lastIncrementalSkippedUnmodified: UInt64 = 1_842
  var cacheEntriesCount: UInt64 = 1_842
  var alerts: [RealtimeMalwareAlert] = MockOhMyMacEngine.makeSampleRealtimeAlerts()
  var forcedError: String?
  var incrementalScanCalls = 0
  var startCalls = 0
  var stopCalls = 0

  /// 初始化默认模拟实时恶意软件监控状态容器。
  public init() {}

  /// 将模拟实时监控状态切换为未启用且零告警的洁净场景。
  public func configureEmpty() {
    lock.withLock {
      config = RealtimeProtectionConfig(enabled: false, periodicFrequency: .off)
      isRunning = false
      watchedPathCount = 0
      eventsReceived = 0
      eventsDebounced = 0
      eventsExcluded = 0
      eventsRateLimited = 0
      filesScanned = 0
      threatsDetected = 0
      lastEventEpochSecs = nil
      lastIncrementalScanEpochSecs = nil
      lastIncrementalSkippedUnmodified = 0
      cacheEntriesCount = 0
      alerts = []
    }
  }

  /// 按测试场景自定义模拟实时配置、运行态、告警列表与最近增量扫描指标。
  public func configure(
    config: RealtimeProtectionConfig? = nil,
    isRunning: Bool? = nil,
    alerts: [RealtimeMalwareAlert]? = nil,
    lastIncrementalScanEpochSecs: Int64?? = nil,
    lastIncrementalSkippedUnmodified: UInt64? = nil
  ) {
    lock.withLock {
      if let config { self.config = config }
      if let isRunning { self.isRunning = isRunning }
      if let alerts { self.alerts = alerts }
      if let lastInc = lastIncrementalScanEpochSecs {
        self.lastIncrementalScanEpochSecs = lastInc
      }
      if let skipped = lastIncrementalSkippedUnmodified {
        self.lastIncrementalSkippedUnmodified = skipped
      }
    }
  }

  /// 注入模拟实时防护接口失败错误。
  public func setForcedError(_ message: String?) {
    lock.withLock {
      forcedError = message
    }
  }

  /// 返回累计执行的后台增量扫描调用次数。
  public func recordedIncrementalScanCalls() -> Int {
    lock.withLock { incrementalScanCalls }
  }

  /// 返回累计执行的启动与停止调用次数二元组。
  public func recordedLifecycleCalls() -> (starts: Int, stops: Int) {
    lock.withLock { (startCalls, stopCalls) }
  }

  /// 将匹配指定路径或 SHA-256 摘要的模拟实时告警同步标记为已处置或已隔离，与 Rust 持久化引擎保持一致。
  public func markAlertsResolved(filePath: String, sha256Hex: String, quarantined: Bool) {
    let lowerPath = filePath.lowercased()
    let lowerHash = sha256Hex.lowercased()
    lock.withLock {
      alerts = alerts.map { alert in
        let pathMatches = !lowerPath.isEmpty && alert.threat.filePath.lowercased() == lowerPath
        let hashMatches = !lowerHash.isEmpty && alert.threat.sha256Hex.lowercased() == lowerHash
        guard pathMatches || hashMatches else { return alert }
        return RealtimeMalwareAlert(
          id: alert.id,
          threat: alert.threat,
          source: alert.source,
          detectedAtEpochSecs: alert.detectedAtEpochSecs,
          acknowledged: true,
          quarantined: alert.quarantined || quarantined
        )
      }
    }
  }
}

extension MockOhMyMacEngine {
  private static let fixedRealtimeEpochSecs: Int64 = 1_766_550_000  // 视觉回归与单测使用的确定性实时告警时间戳

  /// 构造覆盖 FSEvents 实时捕获与后台定期增量查杀来源的确定性实时告警列表。
  public static func makeSampleRealtimeAlerts() -> [RealtimeMalwareAlert] {
    let threats = makeSampleMalwareThreats()
    return [
      RealtimeMalwareAlert(
        id: "rta-live-launchagent-01",
        threat: threats[0],
        source: .fsEventsRealtime,
        detectedAtEpochSecs: fixedRealtimeEpochSecs,
        acknowledged: false,
        quarantined: false
      ),
      RealtimeMalwareAlert(
        id: "rta-inc-eicar-02",
        threat: threats[1],
        source: .periodicIncremental,
        detectedAtEpochSecs: fixedRealtimeEpochSecs - 900,
        acknowledged: false,
        quarantined: false
      ),
    ]
  }

  /// 构造活跃运行态且包含确定性事件过滤与增量跳过指标的实时防护状态快照。
  public static func makeSampleRealtimeStatus(
    isRunning: Bool = true,
    activeAlertCount: UInt32 = 2
  ) -> RealtimeProtectionStatus {
    RealtimeProtectionStatus(
      isRunning: isRunning,
      backendName: "macOS FSEvents",
      watchedPathCount: 6,
      eventsReceived: 1_248,
      eventsDebounced: 312,
      eventsExcluded: 894,
      eventsRateLimited: 0,
      filesScanned: 42,
      threatsDetected: 2,
      activeAlertCount: activeAlertCount,
      lastEventEpochSecs: fixedRealtimeEpochSecs,
      lastIncrementalScanEpochSecs: fixedRealtimeEpochSecs - 3_600,
      lastIncrementalSkippedUnmodified: 1_842
    )
  }

  /// 读取模拟持久化实时防护配置。
  public func realtimeProtectionConfig() throws -> RealtimeProtectionConfig {
    try realtimeProtectionMock.lock.withLock {
      if let err = realtimeProtectionMock.forcedError {
        throw OhMyMacEngineError.operationFailed(err)
      }
      return realtimeProtectionMock.config
    }
  }

  /// 校验路径边界、钳位去抖动与限流阈值并保存模拟实时防护配置。
  public func saveRealtimeProtectionConfig(
    _ config: RealtimeProtectionConfig
  ) throws -> RealtimeProtectionConfig {
    for rawPath in config.watchPaths {
      let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
      if trimmed.isEmpty || !trimmed.hasPrefix("/") || trimmed.contains("..")
        || trimmed.contains("\0")
      {
        throw OhMyMacEngineError.invalidArgument(
          "realtime watch path contains illegal traversal or relative segment: \(rawPath)"
        )
      }
    }
    for dirName in config.excludedDirNames {
      let trimmed = dirName.trimmingCharacters(in: .whitespacesAndNewlines)
      if trimmed.isEmpty || trimmed.contains("/") || trimmed == ".." || trimmed == "." {
        throw OhMyMacEngineError.invalidArgument(
          "excluded directory name must be a single path component: \(dirName)"
        )
      }
    }
    return try realtimeProtectionMock.lock.withLock {
      if let err = realtimeProtectionMock.forcedError {
        throw OhMyMacEngineError.operationFailed(err)
      }
      let clamped = RealtimeProtectionConfig(
        enabled: config.enabled,
        periodicFrequency: config.periodicFrequency,
        watchPaths: config.watchPaths,
        excludedDirNames: config.excludedDirNames,
        debounceMs: min(max(config.debounceMs, 50), 10_000),
        maxFilesPerSec: min(max(config.maxFilesPerSec, 1), 500),
        autoNotify: config.autoNotify
      )
      realtimeProtectionMock.config = clamped
      if !clamped.enabled {
        realtimeProtectionMock.isRunning = false
      }
      return clamped
    }
  }

  /// 启动模拟实时监控会话并返回运行态快照。
  public func startRealtimeProtection() throws -> RealtimeProtectionStatus {
    try realtimeProtectionMock.lock.withLock {
      if let err = realtimeProtectionMock.forcedError {
        throw OhMyMacEngineError.operationFailed(err)
      }
      realtimeProtectionMock.isRunning = true
      realtimeProtectionMock.startCalls += 1
      return buildMockRealtimeStatusLocked()
    }
  }

  /// 停止模拟实时监控会话并返回停止态快照。
  public func stopRealtimeProtection() throws -> RealtimeProtectionStatus {
    try realtimeProtectionMock.lock.withLock {
      if let err = realtimeProtectionMock.forcedError {
        throw OhMyMacEngineError.operationFailed(err)
      }
      realtimeProtectionMock.isRunning = false
      realtimeProtectionMock.stopCalls += 1
      return buildMockRealtimeStatusLocked()
    }
  }

  /// 查询模拟实时防护状态快照。
  public func realtimeProtectionStatus() throws -> RealtimeProtectionStatus {
    try realtimeProtectionMock.lock.withLock {
      if let err = realtimeProtectionMock.forcedError {
        throw OhMyMacEngineError.operationFailed(err)
      }
      return buildMockRealtimeStatusLocked()
    }
  }

  /// 查询模拟持久化实时恶意威胁告警列表。
  public func listRealtimeAlerts(
    limit: UInt32,
    activeOnly: Bool
  ) throws -> [RealtimeMalwareAlert] {
    try realtimeProtectionMock.lock.withLock {
      if let err = realtimeProtectionMock.forcedError {
        throw OhMyMacEngineError.operationFailed(err)
      }
      let filtered =
        activeOnly
        ? realtimeProtectionMock.alerts.filter(\.isActive)
        : realtimeProtectionMock.alerts
      let cap = limit == 0 ? 100 : Int(limit)
      return Array(filtered.prefix(cap))
    }
  }

  /// 确认并忽略指定模拟实时恶意威胁告警。
  public func acknowledgeRealtimeAlert(alertID: String) throws -> Bool {
    try realtimeProtectionMock.lock.withLock {
      if let err = realtimeProtectionMock.forcedError {
        throw OhMyMacEngineError.operationFailed(err)
      }
      guard let idx = realtimeProtectionMock.alerts.firstIndex(where: { $0.id == alertID }) else {
        return false
      }
      let current = realtimeProtectionMock.alerts[idx]
      realtimeProtectionMock.alerts[idx] = RealtimeMalwareAlert(
        id: current.id,
        threat: current.threat,
        source: current.source,
        detectedAtEpochSecs: current.detectedAtEpochSecs,
        acknowledged: true,
        quarantined: current.quarantined
      )
      return true
    }
  }

  /// 模拟执行实时告警的一键安全隔离并同步写入隔离区条目列表。
  public func quarantineRealtimeAlert(alertID: String) throws -> QuarantineEntry {
    let targetAlert: RealtimeMalwareAlert = try realtimeProtectionMock.lock.withLock {
      if let err = realtimeProtectionMock.forcedError {
        throw OhMyMacEngineError.operationFailed(err)
      }
      guard let found = realtimeProtectionMock.alerts.first(where: { $0.id == alertID }) else {
        throw OhMyMacEngineError.invalidArgument("unknown realtime alert id: \(alertID)")
      }
      return found
    }
    let entry = try quarantineMalwareFile(
      QuarantineFileRequest(
        filePath: targetAlert.threat.filePath,
        ruleID: targetAlert.threat.ruleID,
        ruleName: targetAlert.threat.ruleName,
        family: targetAlert.threat.family,
        severity: targetAlert.threat.severity,
        reason: targetAlert.threat.description
      )
    )
    realtimeProtectionMock.lock.withLock {
      if let idx = realtimeProtectionMock.alerts.firstIndex(where: { $0.id == alertID }) {
        let current = realtimeProtectionMock.alerts[idx]
        realtimeProtectionMock.alerts[idx] = RealtimeMalwareAlert(
          id: current.id,
          threat: current.threat,
          source: current.source,
          detectedAtEpochSecs: current.detectedAtEpochSecs,
          acknowledged: true,
          quarantined: true
        )
      }
    }
    return entry
  }

  /// 模拟异步执行后台增量恶意软件扫描并返回跳过未修改文件统计。
  public func scanMalwareIncremental(
    _ request: IncrementalScanRequest,
    operationID: String?
  ) async throws -> IncrementalScanReport {
    if let opID = operationID,
      stateLock.withLock({ mockCancelledOperationIDs.contains(opID) })
    {
      throw CancellationError()
    }
    return try realtimeProtectionMock.lock.withLock {
      if let err = realtimeProtectionMock.forcedError {
        throw OhMyMacEngineError.operationFailed(err)
      }
      realtimeProtectionMock.incrementalScanCalls += 1
      let skipped = realtimeProtectionMock.lastIncrementalSkippedUnmodified
      let activeAlerts = realtimeProtectionMock.alerts.filter(\.isActive)
      let threats = activeAlerts.map(\.threat)
      realtimeProtectionMock.lastIncrementalScanEpochSecs = Self.fixedRealtimeEpochSecs
      let scanReport = MalwareScanReport(
        mode: .quick,
        threats: threats,
        scannedFileCount: UInt64(max(threats.count, 1) + 4),
        scannedArchiveEntries: 0,
        skippedWhitelistedCount: 0,
        restrictedDirCount: 0,
        ruleDb: MalwareRuleDbInfo(),
        warnings: [],
        durationMs: 48,
        scannedAtEpochSecs: Self.fixedRealtimeEpochSecs
      )
      return IncrementalScanReport(
        scanReport: scanReport,
        skippedUnmodifiedCount: skipped,
        cacheEntriesCount: realtimeProtectionMock.cacheEntriesCount,
        reindexedDueToRuleUpdate: false,
        newAlerts: activeAlerts
      )
    }
  }

  /// 清空模拟增量扫描洁净文件缓存并返回移除数量。
  public func clearIncrementalScanCache() throws -> UInt64 {
    realtimeProtectionMock.lock.withLock {
      let count = realtimeProtectionMock.cacheEntriesCount
      realtimeProtectionMock.cacheEntriesCount = 0
      realtimeProtectionMock.lastIncrementalSkippedUnmodified = 0
      return count
    }
  }

  /// 在持有状态锁前提下构造模拟实时防护运行状态快照。
  private func buildMockRealtimeStatusLocked() -> RealtimeProtectionStatus {
    let activeCount = UInt32(realtimeProtectionMock.alerts.filter(\.isActive).count)
    return RealtimeProtectionStatus(
      isRunning: realtimeProtectionMock.isRunning,
      backendName: realtimeProtectionMock.backendName,
      watchedPathCount: realtimeProtectionMock.watchedPathCount,
      eventsReceived: realtimeProtectionMock.eventsReceived,
      eventsDebounced: realtimeProtectionMock.eventsDebounced,
      eventsExcluded: realtimeProtectionMock.eventsExcluded,
      eventsRateLimited: realtimeProtectionMock.eventsRateLimited,
      filesScanned: realtimeProtectionMock.filesScanned,
      threatsDetected: realtimeProtectionMock.threatsDetected,
      activeAlertCount: activeCount,
      lastEventEpochSecs: realtimeProtectionMock.lastEventEpochSecs,
      lastIncrementalScanEpochSecs: realtimeProtectionMock.lastIncrementalScanEpochSecs,
      lastIncrementalSkippedUnmodified: realtimeProtectionMock.lastIncrementalSkippedUnmodified
    )
  }
}
