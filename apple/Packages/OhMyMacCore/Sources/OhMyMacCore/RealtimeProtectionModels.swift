// 定义轻量级实时恶意软件监控配置、运行状态、持久化威胁告警与后台增量扫描的 Swift 核心模型。

import Foundation

/// 标识后台定期静默增量恶意软件查杀的执行频率选项。
public enum PeriodicScanFrequency: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case off = "off"
  case every6Hours = "6h"
  case daily = "daily"
  case weekly = "weekly"

  public var id: String { rawValue }

  /// 返回两次后台增量扫描之间的最小间隔秒数，关闭时返回空值。
  public var intervalSecs: UInt64? {
    switch self {
    case .off: return nil
    case .every6Hours: return 6 * 3_600
    case .daily: return 24 * 3_600
    case .weekly: return 7 * 24 * 3_600
    }
  }

  /// 返回定期扫描频率面向界面展示的本地化标题。
  public var displayName: String {
    switch self {
    case .off: return L10n.tr("malware.realtime.freq.off")
    case .every6Hours: return L10n.tr("malware.realtime.freq.every6Hours")
    case .daily: return L10n.tr("malware.realtime.freq.daily")
    case .weekly: return L10n.tr("malware.realtime.freq.weekly")
    }
  }
}

/// 标识单条实时恶意软件告警的检出触发来源。
public enum RealtimeAlertSource: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case fsEventsRealtime = "fsevents_realtime"
  case periodicIncremental = "periodic_incremental"

  public var id: String { rawValue }

  /// 返回告警触发来源面向界面展示的本地化标签。
  public var displayName: String {
    switch self {
    case .fsEventsRealtime: return L10n.tr("malware.realtime.source.fsevents")
    case .periodicIncremental: return L10n.tr("malware.realtime.source.incremental")
    }
  }
}

/// 描述持久化保存的实时恶意软件监控与后台定期增量查杀偏好配置。
public struct RealtimeProtectionConfig: Equatable, Hashable, Sendable, Codable {
  public static let defaultDebounceMs: UInt64 = 400  // 实时事件默认去抖动合并窗口毫秒数
  public static let defaultMaxFilesPerSec: UInt32 = 20  // 实时查杀每秒允许扫描的最大文件速率上限

  public var enabled: Bool
  public var periodicFrequency: PeriodicScanFrequency
  public var watchPaths: [String]
  public var excludedDirNames: [String]
  public var debounceMs: UInt64
  public var maxFilesPerSec: UInt32
  public var autoNotify: Bool

  /// 初始化实时恶意软件监控偏好配置模型。
  public init(
    enabled: Bool = false,
    periodicFrequency: PeriodicScanFrequency = .daily,
    watchPaths: [String] = [],
    excludedDirNames: [String] = [],
    debounceMs: UInt64 = RealtimeProtectionConfig.defaultDebounceMs,
    maxFilesPerSec: UInt32 = RealtimeProtectionConfig.defaultMaxFilesPerSec,
    autoNotify: Bool = true
  ) {
    self.enabled = enabled
    self.periodicFrequency = periodicFrequency
    self.watchPaths = watchPaths
    self.excludedDirNames = excludedDirNames
    self.debounceMs = debounceMs
    self.maxFilesPerSec = maxFilesPerSec
    self.autoNotify = autoNotify
  }
}

/// 描述实时监听或后台增量扫描触发的单条持久化恶意威胁告警记录。
public struct RealtimeMalwareAlert: Identifiable, Equatable, Hashable, Sendable, Codable {
  public let id: String
  public let threat: MalwareThreat
  public let source: RealtimeAlertSource
  public let detectedAtEpochSecs: Int64
  public let acknowledged: Bool
  public let quarantined: Bool

  /// 初始化实时恶意软件告警记录模型。
  public init(
    id: String,
    threat: MalwareThreat,
    source: RealtimeAlertSource,
    detectedAtEpochSecs: Int64,
    acknowledged: Bool = false,
    quarantined: Bool = false
  ) {
    self.id = id
    self.threat = threat
    self.source = source
    self.detectedAtEpochSecs = detectedAtEpochSecs
    self.acknowledged = acknowledged
    self.quarantined = quarantined
  }

  /// 判断该条告警当前是否尚未确认且尚未移入安全隔离区。
  public var isActive: Bool {
    !acknowledged && !quarantined
  }
}

/// 汇总实时监控运行状态、事件过滤限流计数、活跃告警数与最近增量扫描摘要的快照模型。
public struct RealtimeProtectionStatus: Equatable, Hashable, Sendable, Codable {
  public let isRunning: Bool
  public let backendName: String
  public let watchedPathCount: UInt32
  public let eventsReceived: UInt64
  public let eventsDebounced: UInt64
  public let eventsExcluded: UInt64
  public let eventsRateLimited: UInt64
  public let filesScanned: UInt64
  public let threatsDetected: UInt64
  public let activeAlertCount: UInt32
  public let lastEventEpochSecs: Int64?
  public let lastIncrementalScanEpochSecs: Int64?
  public let lastIncrementalSkippedUnmodified: UInt64

  /// 初始化实时防护运行状态快照模型。
  public init(
    isRunning: Bool = false,
    backendName: String = "macOS FSEvents",
    watchedPathCount: UInt32 = 0,
    eventsReceived: UInt64 = 0,
    eventsDebounced: UInt64 = 0,
    eventsExcluded: UInt64 = 0,
    eventsRateLimited: UInt64 = 0,
    filesScanned: UInt64 = 0,
    threatsDetected: UInt64 = 0,
    activeAlertCount: UInt32 = 0,
    lastEventEpochSecs: Int64? = nil,
    lastIncrementalScanEpochSecs: Int64? = nil,
    lastIncrementalSkippedUnmodified: UInt64 = 0
  ) {
    self.isRunning = isRunning
    self.backendName = backendName
    self.watchedPathCount = watchedPathCount
    self.eventsReceived = eventsReceived
    self.eventsDebounced = eventsDebounced
    self.eventsExcluded = eventsExcluded
    self.eventsRateLimited = eventsRateLimited
    self.filesScanned = filesScanned
    self.threatsDetected = threatsDetected
    self.activeAlertCount = activeAlertCount
    self.lastEventEpochSecs = lastEventEpochSecs
    self.lastIncrementalScanEpochSecs = lastIncrementalScanEpochSecs
    self.lastIncrementalSkippedUnmodified = lastIncrementalSkippedUnmodified
  }
}

/// 封装发起一次后台静默增量扫描的目标路径与默认高危范围开关参数。
public struct IncrementalScanRequest: Equatable, Sendable, Codable {
  public let customPaths: [String]
  public let includeDefaultTargets: Bool

  /// 初始化后台增量扫描请求参数模型。
  public init(
    customPaths: [String] = [],
    includeDefaultTargets: Bool = true
  ) {
    self.customPaths = customPaths
    self.includeDefaultTargets = includeDefaultTargets
  }
}

/// 描述一次后台增量扫描任务的检出明细、未改跳过计数、缓存总数与新告警集合。
public struct IncrementalScanReport: Equatable, Sendable, Codable {
  public let scanReport: MalwareScanReport
  public let skippedUnmodifiedCount: UInt64
  public let cacheEntriesCount: UInt64
  public let reindexedDueToRuleUpdate: Bool
  public let newAlerts: [RealtimeMalwareAlert]

  /// 初始化后台增量扫描汇总报告模型。
  public init(
    scanReport: MalwareScanReport = MalwareScanReport(),
    skippedUnmodifiedCount: UInt64 = 0,
    cacheEntriesCount: UInt64 = 0,
    reindexedDueToRuleUpdate: Bool = false,
    newAlerts: [RealtimeMalwareAlert] = []
  ) {
    self.scanReport = scanReport
    self.skippedUnmodifiedCount = skippedUnmodifiedCount
    self.cacheEntriesCount = cacheEntriesCount
    self.reindexedDueToRuleUpdate = reindexedDueToRuleUpdate
    self.newAlerts = newAlerts
  }
}
