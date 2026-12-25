// 通过 UniFFI 桥接实时恶意软件监控启停、配置读写、实时告警处置与后台增量扫描接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 读取持久化保存的实时恶意软件监控与后台定期增量查杀配置。
  public func realtimeProtectionConfig() throws -> RealtimeProtectionConfig {
    do {
      return Self.mapRealtimeProtectionConfig(try handle.getRealtimeProtectionConfig())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 严格校验并持久化保存实时恶意软件监控配置。
  public func saveRealtimeProtectionConfig(
    _ config: RealtimeProtectionConfig
  ) throws -> RealtimeProtectionConfig {
    do {
      let saved = try handle.saveRealtimeProtectionConfig(
        config: Self.mapFfiRealtimeProtectionConfig(config)
      )
      return Self.mapRealtimeProtectionConfig(saved)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 启动实时恶意软件监控后端并返回当前运行态统计快照。
  public func startRealtimeProtection() throws -> RealtimeProtectionStatus {
    do {
      return Self.mapRealtimeProtectionStatus(try handle.startRealtimeProtection())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 优雅停止实时恶意软件监控后端并返回最新运行态统计快照。
  public func stopRealtimeProtection() throws -> RealtimeProtectionStatus {
    do {
      return Self.mapRealtimeProtectionStatus(try handle.stopRealtimeProtection())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询当前实时监控运行状态、事件过滤去抖统计、活跃告警数与最近增量扫描摘要。
  public func realtimeProtectionStatus() throws -> RealtimeProtectionStatus {
    do {
      return Self.mapRealtimeProtectionStatus(try handle.getRealtimeProtectionStatus())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 按检出时间倒序查询持久化的实时恶意威胁告警列表。
  public func listRealtimeAlerts(
    limit: UInt32,
    activeOnly: Bool
  ) throws -> [RealtimeMalwareAlert] {
    do {
      return try handle.listRealtimeAlerts(limit: limit, activeOnly: activeOnly)
        .map(Self.mapRealtimeMalwareAlert)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将指定实时恶意威胁告警标记为已确认忽略。
  public func acknowledgeRealtimeAlert(alertID: String) throws -> Bool {
    do {
      return try handle.acknowledgeRealtimeAlert(alertId: alertID)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 对指定实时告警指向的威胁文件执行一键安全隔离并返回隔离区条目元信息。
  public func quarantineRealtimeAlert(alertID: String) throws -> QuarantineEntry {
    do {
      return Self.mapQuarantineEntry(try handle.quarantineRealtimeAlert(alertId: alertID))
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 异步执行后台静默增量恶意软件扫描并跳过未修改洁净文件。
  public func scanMalwareIncremental(
    _ request: IncrementalScanRequest,
    operationID: String?
  ) async throws -> IncrementalScanReport {
    do {
      let raw = try await handle.scanMalwareIncremental(
        request: FfiIncrementalScanRequest(
          customPaths: request.customPaths,
          includeDefaultTargets: request.includeDefaultTargets
        ),
        operationId: operationID
      )
      return Self.mapIncrementalScanReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 清空持久化增量扫描洁净文件缓存并返回移除记录条数。
  public func clearIncrementalScanCache() throws -> UInt64 {
    do {
      return try handle.clearIncrementalScanCache()
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 Swift 定期增量扫描频率转换为 FFI 枚举值。
  static func mapFfiPeriodicScanFrequency(
    _ value: PeriodicScanFrequency
  ) -> FfiPeriodicScanFrequency {
    switch value {
    case .off: .off
    case .every6Hours: .every6Hours
    case .daily: .daily
    case .weekly: .weekly
    }
  }

  /// 将 FFI 定期增量扫描频率转换为 Swift 领域枚举。
  static func mapPeriodicScanFrequency(
    _ raw: FfiPeriodicScanFrequency
  ) -> PeriodicScanFrequency {
    switch raw {
    case .off: .off
    case .every6Hours: .every6Hours
    case .daily: .daily
    case .weekly: .weekly
    }
  }

  /// 将 FFI 实时告警来源枚举转换为 Swift 领域枚举。
  static func mapRealtimeAlertSource(_ raw: FfiRealtimeAlertSource) -> RealtimeAlertSource {
    switch raw {
    case .fsEventsRealtime: .fsEventsRealtime
    case .periodicIncremental: .periodicIncremental
    }
  }

  /// 将 Swift 实时防护配置转换为 FFI 传输结构。
  static func mapFfiRealtimeProtectionConfig(
    _ config: RealtimeProtectionConfig
  ) -> FfiRealtimeProtectionConfig {
    FfiRealtimeProtectionConfig(
      enabled: config.enabled,
      periodicFrequency: mapFfiPeriodicScanFrequency(config.periodicFrequency),
      watchPaths: config.watchPaths,
      excludedDirNames: config.excludedDirNames,
      debounceMs: config.debounceMs,
      maxFilesPerSec: config.maxFilesPerSec,
      autoNotify: config.autoNotify
    )
  }

  /// 将 FFI 实时防护配置转换为 Swift 领域模型。
  static func mapRealtimeProtectionConfig(
    _ raw: FfiRealtimeProtectionConfig
  ) -> RealtimeProtectionConfig {
    RealtimeProtectionConfig(
      enabled: raw.enabled,
      periodicFrequency: mapPeriodicScanFrequency(raw.periodicFrequency),
      watchPaths: raw.watchPaths,
      excludedDirNames: raw.excludedDirNames,
      debounceMs: raw.debounceMs,
      maxFilesPerSec: raw.maxFilesPerSec,
      autoNotify: raw.autoNotify
    )
  }

  /// 将 FFI 实时恶意威胁告警记录转换为 Swift 领域模型。
  static func mapRealtimeMalwareAlert(_ raw: FfiRealtimeMalwareAlert) -> RealtimeMalwareAlert {
    RealtimeMalwareAlert(
      id: raw.id,
      threat: mapMalwareThreat(raw.threat),
      source: mapRealtimeAlertSource(raw.source),
      detectedAtEpochSecs: raw.detectedAtEpochSecs,
      acknowledged: raw.acknowledged,
      quarantined: raw.quarantined
    )
  }

  /// 将 FFI 实时防护状态快照转换为 Swift 领域模型。
  static func mapRealtimeProtectionStatus(
    _ raw: FfiRealtimeProtectionStatus
  ) -> RealtimeProtectionStatus {
    RealtimeProtectionStatus(
      isRunning: raw.isRunning,
      backendName: raw.backendName,
      watchedPathCount: raw.watchedPathCount,
      eventsReceived: raw.eventsReceived,
      eventsDebounced: raw.eventsDebounced,
      eventsExcluded: raw.eventsExcluded,
      eventsRateLimited: raw.eventsRateLimited,
      filesScanned: raw.filesScanned,
      threatsDetected: raw.threatsDetected,
      activeAlertCount: raw.activeAlertCount,
      lastEventEpochSecs: raw.lastEventEpochSecs,
      lastIncrementalScanEpochSecs: raw.lastIncrementalScanEpochSecs,
      lastIncrementalSkippedUnmodified: raw.lastIncrementalSkippedUnmodified
    )
  }

  /// 将 FFI 增量扫描汇总报告转换为 Swift 领域模型。
  static func mapIncrementalScanReport(_ raw: FfiIncrementalScanReport) -> IncrementalScanReport {
    IncrementalScanReport(
      scanReport: mapMalwareScanReport(raw.scanReport),
      skippedUnmodifiedCount: raw.skippedUnmodifiedCount,
      cacheEntriesCount: raw.cacheEntriesCount,
      reindexedDueToRuleUpdate: raw.reindexedDueToRuleUpdate,
      newAlerts: raw.newAlerts.map(mapRealtimeMalwareAlert)
    )
  }
}
