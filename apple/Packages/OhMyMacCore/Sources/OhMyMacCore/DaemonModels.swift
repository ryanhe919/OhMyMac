// 定义后台健康告警阈值、废纸篓卸载残留联动提议与严格只读定时计划任务的 Swift 原生领域模型。

import Foundation

/// 标识后台主动守护进程触发的健康告警类别。
public enum HealthAlertKind: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable,
  Codable
{
  case lowDiskSpace = "low_disk_space"
  case trashOverflow = "trash_overflow"
  case sustainedMemoryPressure = "sustained_memory_pressure"
  case hungApplication = "hung_application"
  case realtimeMalwareThreat = "realtime_malware_threat"
  case trashAppLeftovers = "trash_app_leftovers"

  public var id: String { rawValue }

  /// 返回健康告警类别对应的本地化展示名称。
  public var displayName: String {
    switch self {
    case .lowDiskSpace: L10n.tr("daemon.alert.kind.lowDiskSpace")
    case .trashOverflow: L10n.tr("daemon.alert.kind.trashOverflow")
    case .sustainedMemoryPressure: L10n.tr("daemon.alert.kind.sustainedMemoryPressure")
    case .hungApplication: L10n.tr("daemon.alert.kind.hungApplication")
    case .realtimeMalwareThreat: L10n.tr("daemon.alert.kind.realtimeMalwareThreat")
    case .trashAppLeftovers: L10n.tr("daemon.alert.kind.trashAppLeftovers")
    }
  }

  /// 返回适合在菜单栏横幅中呈现该类告警的 SF Symbols 图标名。
  public var systemImage: String {
    switch self {
    case .lowDiskSpace: "internaldrive.fill"
    case .trashOverflow: "trash.fill"
    case .sustainedMemoryPressure: "memorychip.fill"
    case .hungApplication: "exclamationmark.triangle.fill"
    case .realtimeMalwareThreat: "exclamationmark.shield.fill"
    case .trashAppLeftovers: "app.badge.checkmark"
    }
  }
}

/// 标识后台健康告警的严重度等级。
public enum HealthAlertSeverity: String, CaseIterable, Sendable, Equatable, Hashable, Codable {
  case info
  case warning
  case critical

  /// 返回严重度等级对应的本地化展示文案。
  public var displayName: String {
    switch self {
    case .info: L10n.tr("daemon.severity.info")
    case .warning: L10n.tr("daemon.severity.warning")
    case .critical: L10n.tr("daemon.severity.critical")
    }
  }
}

/// 持久化保存的后台健康告警阈值、通知通道开关与防骚扰冷却策略配置。
public struct HealthAlertConfig: Equatable, Hashable, Sendable, Codable {
  public static let lowDiskPercentOptions: [UInt8] = [5, 10, 15, 20, 25, 30]  // 低磁盘剩余比例快捷选项
  public static let lowDiskGBOptions: [UInt32] = [5, 10, 15, 20, 30, 50, 100]  // 低磁盘剩余容量快捷选项
  public static let trashOverflowGBOptions: [UInt32] = [1, 2, 5, 10, 20, 50]  // 废纸篓超限容量快捷选项
  public static let memoryPercentOptions: [UInt8] = [75, 80, 85, 90, 95]  // 内存压力比例快捷选项
  public static let memorySampleOptions: [UInt32] = [1, 2, 3, 5, 8]  // 持续内存压力连续确认次数选项
  public static let cooldownMinuteOptions: [UInt32] = [5, 15, 30, 60, 120, 240, 1_440]  // 告警冷却分钟选项

  public var enabled: Bool
  public var lowDiskFreePercentThreshold: UInt8
  public var lowDiskFreeGBThreshold: UInt32
  public var trashOverflowGBThreshold: UInt32
  public var memoryPressurePercentThreshold: UInt8
  public var memoryPressureSustainedSamples: UInt32
  public var hungAppAlertsEnabled: Bool
  public var malwareAlertsEnabled: Bool
  public var trashAppWatcherEnabled: Bool
  public var cooldownMinutes: UInt32

  /// 初始化后台健康告警配置模型。
  public init(
    enabled: Bool = true,
    lowDiskFreePercentThreshold: UInt8 = 10,
    lowDiskFreeGBThreshold: UInt32 = 15,
    trashOverflowGBThreshold: UInt32 = 5,
    memoryPressurePercentThreshold: UInt8 = 85,
    memoryPressureSustainedSamples: UInt32 = 3,
    hungAppAlertsEnabled: Bool = true,
    malwareAlertsEnabled: Bool = true,
    trashAppWatcherEnabled: Bool = true,
    cooldownMinutes: UInt32 = 60
  ) {
    self.enabled = enabled
    self.lowDiskFreePercentThreshold = lowDiskFreePercentThreshold
    self.lowDiskFreeGBThreshold = lowDiskFreeGBThreshold
    self.trashOverflowGBThreshold = trashOverflowGBThreshold
    self.memoryPressurePercentThreshold = memoryPressurePercentThreshold
    self.memoryPressureSustainedSamples = memoryPressureSustainedSamples
    self.hungAppAlertsEnabled = hungAppAlertsEnabled
    self.malwareAlertsEnabled = malwareAlertsEnabled
    self.trashAppWatcherEnabled = trashAppWatcherEnabled
    self.cooldownMinutes = cooldownMinutes
  }
}

/// 表示被检测为无响应（Hung）的单个桌面应用进程信息。
public struct HungAppCandidate: Equatable, Hashable, Sendable, Codable {
  public let pid: UInt32
  public let name: String
  public let bundleID: String?

  /// 初始化单个无响应应用进程候选项。
  public init(pid: UInt32, name: String, bundleID: String? = nil) {
    self.pid = pid
    self.name = name
    self.bundleID = bundleID
  }
}

/// 驱动单轮后台健康告警评估的宿主机状态快照输入。
public struct HealthAlertEvaluationInput: Equatable, Sendable {
  public let startupDiskTotalBytes: UInt64
  public let startupDiskFreeBytes: UInt64
  public let trashTotalBytes: UInt64
  public let memoryUsedPercent: UInt8
  public let hungApps: [HungAppCandidate]
  public let activeMalwareAlertCount: UInt32
  public let nowEpochSecs: Int64

  /// 初始化单轮健康告警评估输入模型。
  public init(
    startupDiskTotalBytes: UInt64,
    startupDiskFreeBytes: UInt64,
    trashTotalBytes: UInt64,
    memoryUsedPercent: UInt8,
    hungApps: [HungAppCandidate] = [],
    activeMalwareAlertCount: UInt32 = 0,
    nowEpochSecs: Int64 = Int64(Date().timeIntervalSince1970)
  ) {
    self.startupDiskTotalBytes = startupDiskTotalBytes
    self.startupDiskFreeBytes = startupDiskFreeBytes
    self.trashTotalBytes = trashTotalBytes
    self.memoryUsedPercent = memoryUsedPercent
    self.hungApps = hungApps
    self.activeMalwareAlertCount = activeMalwareAlertCount
    self.nowEpochSecs = nowEpochSecs
  }
}

/// 持久化记录并呈现给菜单栏与系统通知中心的单条后台健康告警事件。
public struct HealthAlertEvent: Identifiable, Equatable, Hashable, Sendable, Codable {
  public let id: String
  public let kind: HealthAlertKind
  public let severity: HealthAlertSeverity
  public let title: String
  public let detail: String
  public let subjectKey: String
  public let reclaimableBytes: UInt64
  public let actionLabel: String
  public let targetSection: String
  public let createdAtEpochSecs: Int64
  public let acknowledged: Bool

  /// 初始化单条后台健康告警事件。
  public init(
    id: String,
    kind: HealthAlertKind,
    severity: HealthAlertSeverity,
    title: String,
    detail: String,
    subjectKey: String,
    reclaimableBytes: UInt64 = 0,
    actionLabel: String,
    targetSection: String,
    createdAtEpochSecs: Int64,
    acknowledged: Bool = false
  ) {
    self.id = id
    self.kind = kind
    self.severity = severity
    self.title = title
    self.detail = detail
    self.subjectKey = subjectKey
    self.reclaimableBytes = reclaimableBytes
    self.actionLabel = actionLabel
    self.targetSection = targetSection
    self.createdAtEpochSecs = createdAtEpochSecs
    self.acknowledged = acknowledged
  }

  /// 从无响应告警主题键 `hung:<pid>:<name>` 解析进程号与名称以便快捷强退。
  public var parsedHungAppTarget: (pid: UInt32, name: String)? {
    guard kind == .hungApplication, subjectKey.hasPrefix("hung:") else { return nil }
    let remainder = subjectKey.dropFirst("hung:".count)
    guard let colonIdx = remainder.firstIndex(of: ":") else { return nil }
    let pidText = String(remainder[..<colonIdx])
    let nameText = String(remainder[remainder.index(after: colonIdx)...])
    guard let pid = UInt32(pidText), pid > 0, !nameText.isEmpty else { return nil }
    return (pid, nameText)
  }

  /// 将目标功能区字符串映射为强类型工作区跳转路由。
  public var navigationTarget: AppNavigationTarget? {
    AppNavigationTarget(rawTarget: targetSection)
  }
}

/// 单轮健康告警评估返回的新增触发告警、冷却抑制计数与连续内存压力计数。
public struct HealthAlertEvaluationOutcome: Equatable, Sendable {
  public let triggeredAlerts: [HealthAlertEvent]
  public let suppressedByCooldownCount: UInt32
  public let consecutiveMemoryPressureSamples: UInt32

  /// 初始化单轮健康告警评估结果。
  public init(
    triggeredAlerts: [HealthAlertEvent] = [],
    suppressedByCooldownCount: UInt32 = 0,
    consecutiveMemoryPressureSamples: UInt32 = 0
  ) {
    self.triggeredAlerts = triggeredAlerts
    self.suppressedByCooldownCount = suppressedByCooldownCount
    self.consecutiveMemoryPressureSamples = consecutiveMemoryPressureSamples
  }
}

/// 描述拖入废纸篓的 `.app` 应用及其发现的非受保护可清理关联残留提议。
public struct TrashAppLeftoverOffer: Identifiable, Equatable, Hashable, Sendable {
  public let id: String
  public let appName: String
  public let bundleID: String?
  public let trashedAppPath: String
  public let leftoverPaths: [AssociatedArtifact]
  public let totalLeftoverBytes: UInt64
  public let detectedAtEpochSecs: Int64
  public let dismissed: Bool

  /// 初始化单条废纸篓应用卸载残留清理提议。
  public init(
    id: String,
    appName: String,
    bundleID: String?,
    trashedAppPath: String,
    leftoverPaths: [AssociatedArtifact],
    totalLeftoverBytes: UInt64,
    detectedAtEpochSecs: Int64,
    dismissed: Bool = false
  ) {
    self.id = id
    self.appName = appName
    self.bundleID = bundleID
    self.trashedAppPath = trashedAppPath
    self.leftoverPaths = leftoverPaths
    self.totalLeftoverBytes = totalLeftoverBytes
    self.detectedAtEpochSecs = detectedAtEpochSecs
    self.dismissed = dismissed
  }
}

/// 描述废纸篓 `.app` 卸载残留监听器的当前运行状态快照。
public struct TrashAppWatcherStatus: Equatable, Sendable {
  public let isRunning: Bool
  public let backendName: String
  public let watchedTrashPath: String?
  public let offersDetectedCount: UInt64
  public let activeOfferCount: UInt32

  /// 初始化废纸篓监听器状态快照。
  public init(
    isRunning: Bool = false,
    backendName: String = "macOS FSEvents",
    watchedTrashPath: String? = nil,
    offersDetectedCount: UInt64 = 0,
    activeOfferCount: UInt32 = 0
  ) {
    self.isRunning = isRunning
    self.backendName = backendName
    self.watchedTrashPath = watchedTrashPath
    self.offersDetectedCount = offersDetectedCount
    self.activeOfferCount = activeOfferCount
  }
}

/// 标识严格只读定时计划任务支持的任务类型。
public enum ScheduledTaskKind: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable,
  Codable
{
  case smartCareSilentScan = "smart_care_silent_scan"
  case malwareRuleDbCheck = "malware_rule_db_check"

  public var id: String { rawValue }

  /// 返回计划任务类型对应的本地化标题。
  public var displayName: String {
    switch self {
    case .smartCareSilentScan: L10n.tr("daemon.schedule.kind.smartCareSilentScan")
    case .malwareRuleDbCheck: L10n.tr("daemon.schedule.kind.malwareRuleDbCheck")
    }
  }

  /// 返回计划任务类型对应的本地化说明文本。
  public var detailHint: String {
    switch self {
    case .smartCareSilentScan: L10n.tr("daemon.schedule.kind.smartCareSilentScan.hint")
    case .malwareRuleDbCheck: L10n.tr("daemon.schedule.kind.malwareRuleDbCheck.hint")
    }
  }
}

/// 标识只读定时计划任务的执行频率周期。
public enum ScheduleFrequency: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable,
  Codable
{
  case off
  case daily
  case weekly
  case monthly

  public var id: String { rawValue }

  /// 返回周期频率对应的秒数间隔，关闭时返回空值。
  public var intervalSecs: Int64? {
    switch self {
    case .off: nil
    case .daily: 86_400
    case .weekly: 604_800
    case .monthly: 2_592_000
    }
  }

  /// 返回周期频率面向用户展示的本地化短标签。
  public var displayName: String {
    switch self {
    case .off: L10n.tr("daemon.schedule.freq.off")
    case .daily: L10n.tr("daemon.schedule.freq.daily")
    case .weekly: L10n.tr("daemon.schedule.freq.weekly")
    case .monthly: L10n.tr("daemon.schedule.freq.monthly")
    }
  }
}

/// 描述持久化保存的只读定时计划任务规则（始终强制只读不可删文件）。
public struct ScheduledTaskRule: Identifiable, Equatable, Hashable, Sendable, Codable {
  /// 定义只读计划任务规则编解码字段映射键。
  private enum CodingKeys: String, CodingKey {
    case id
    case kind
    case enabled
    case frequency
    case preferredHour
    case readOnlyEnforced
    case lastRunEpochSecs
    case lastRunStatus
    case lastRunSummary
    case nextRunEpochSecs
  }

  public let id: String
  public let kind: ScheduledTaskKind
  public var enabled: Bool
  public var frequency: ScheduleFrequency
  public var preferredHour: UInt8
  public let readOnlyEnforced: Bool
  public let lastRunEpochSecs: Int64?
  public let lastRunStatus: String?
  public let lastRunSummary: String?
  public let nextRunEpochSecs: Int64?

  /// 初始化单条只读定时计划任务规则并强制固化只读标志为开启。
  public init(
    id: String,
    kind: ScheduledTaskKind,
    enabled: Bool = false,
    frequency: ScheduleFrequency = .weekly,
    preferredHour: UInt8 = 3,
    readOnlyEnforced: Bool = true,
    lastRunEpochSecs: Int64? = nil,
    lastRunStatus: String? = nil,
    lastRunSummary: String? = nil,
    nextRunEpochSecs: Int64? = nil
  ) {
    self.id = id
    self.kind = kind
    self.enabled = enabled
    self.frequency = frequency
    self.preferredHour = min(preferredHour, 23)
    self.readOnlyEnforced = true
    self.lastRunEpochSecs = lastRunEpochSecs
    self.lastRunStatus = lastRunStatus
    self.lastRunSummary = lastRunSummary
    self.nextRunEpochSecs = nextRunEpochSecs
  }

  /// 反序列化计划任务规则时无条件钳位偏好小时并强制固化只读标志为开启，防止篡改持久化载荷绕过只读保护。
  public init(from decoder: any Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    self.id = try container.decode(String.self, forKey: .id)
    self.kind = try container.decode(ScheduledTaskKind.self, forKey: .kind)
    self.enabled = try container.decode(Bool.self, forKey: .enabled)
    self.frequency = try container.decode(ScheduleFrequency.self, forKey: .frequency)
    let rawHour = try container.decode(UInt8.self, forKey: .preferredHour)
    self.preferredHour = min(rawHour, 23)
    _ = try container.decodeIfPresent(Bool.self, forKey: .readOnlyEnforced)
    self.readOnlyEnforced = true
    self.lastRunEpochSecs = try container.decodeIfPresent(Int64.self, forKey: .lastRunEpochSecs)
    self.lastRunStatus = try container.decodeIfPresent(String.self, forKey: .lastRunStatus)
    self.lastRunSummary = try container.decodeIfPresent(String.self, forKey: .lastRunSummary)
    self.nextRunEpochSecs = try container.decodeIfPresent(Int64.self, forKey: .nextRunEpochSecs)
  }
}

/// 记录单次只读定时计划任务的执行结果摘要（恒保证零文件删除）。
public struct ScheduledTaskRunResult: Identifiable, Equatable, Hashable, Sendable, Codable {
  public var id: String { "\(ruleID):\(startedAtEpochSecs)" }
  public let ruleID: String
  public let kind: ScheduledTaskKind
  public let startedAtEpochSecs: Int64
  public let finishedAtEpochSecs: Int64
  public let status: String
  public let summary: String
  public let findingsCount: UInt32
  public let reclaimableBytes: UInt64
  public let filesDeletedCount: UInt32

  /// 初始化单次只读定时计划任务执行结果。
  public init(
    ruleID: String,
    kind: ScheduledTaskKind,
    startedAtEpochSecs: Int64,
    finishedAtEpochSecs: Int64,
    status: String,
    summary: String,
    findingsCount: UInt32 = 0,
    reclaimableBytes: UInt64 = 0,
    filesDeletedCount: UInt32 = 0
  ) {
    self.ruleID = ruleID
    self.kind = kind
    self.startedAtEpochSecs = startedAtEpochSecs
    self.finishedAtEpochSecs = finishedAtEpochSecs
    self.status = status
    self.summary = summary
    self.findingsCount = findingsCount
    self.reclaimableBytes = reclaimableBytes
    self.filesDeletedCount = filesDeletedCount
  }
}

/// 描述一键清理废纸篓应用关联残留后的实际移除计数、已不存在计数、精准路径集合、回收字节与跳过/失败明细。
public struct TrashLeftoverCleanupResult: Equatable, Sendable {
  public let offerID: String
  public let appName: String
  public let removedCount: Int
  public let reclaimedBytes: UInt64
  public let skippedOrFailedCount: Int
  public let alreadyMissingCount: Int
  public let failureMessages: [String]
  public let removedPaths: [String]
  public let alreadyMissingPaths: [String]

  /// 初始化废纸篓应用卸载残留一键清理结果模型。
  public init(
    offerID: String,
    appName: String,
    removedCount: Int,
    reclaimedBytes: UInt64,
    skippedOrFailedCount: Int,
    alreadyMissingCount: Int = 0,
    failureMessages: [String] = [],
    removedPaths: [String] = [],
    alreadyMissingPaths: [String] = []
  ) {
    self.offerID = offerID
    self.appName = appName
    self.removedCount = removedCount
    self.reclaimedBytes = reclaimedBytes
    self.skippedOrFailedCount = skippedOrFailedCount
    self.alreadyMissingCount = alreadyMissingCount
    self.failureMessages = failureMessages
    self.removedPaths = removedPaths
    self.alreadyMissingPaths = alreadyMissingPaths
  }
}
