// 定义系统性能维护任务、卷选项、执行请求、流式日志与结果报告的 Swift 原生领域模型。

import Foundation

/// 标识系统性能维护套件内置的八项维护任务枚举。
public enum MaintenanceTaskID: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case freeUpRam = "free_up_ram"
  case flushDnsCache = "flush_dns_cache"
  case reindexSpotlight = "reindex_spotlight"
  case freeUpPurgeableSpace = "free_up_purgeable_space"
  case speedUpMail = "speed_up_mail"
  case verifyStartupDisk = "verify_startup_disk"
  case repairHomePermissionsAndLaunchServices = "repair_home_permissions_and_launch_services"
  case periodicMaintenance = "periodic_maintenance"

  public var id: String { rawValue }

  /// 返回维护任务面向界面展示的本地化短标题。
  public var displayName: String {
    switch self {
    case .freeUpRam: return L10n.tr("perf.task.freeUpRam")
    case .flushDnsCache: return L10n.tr("perf.task.flushDnsCache")
    case .reindexSpotlight: return L10n.tr("perf.task.reindexSpotlight")
    case .freeUpPurgeableSpace: return L10n.tr("perf.task.freeUpPurgeableSpace")
    case .speedUpMail: return L10n.tr("perf.task.speedUpMail")
    case .verifyStartupDisk: return L10n.tr("perf.task.verifyStartupDisk")
    case .repairHomePermissionsAndLaunchServices:
      return L10n.tr("perf.task.repairHomePermissions")
    case .periodicMaintenance: return L10n.tr("perf.task.periodicMaintenance")
    }
  }

  /// 返回维护任务对应的系统图标符号名称。
  public var systemImage: String {
    switch self {
    case .freeUpRam: return "memorychip"
    case .flushDnsCache: return "network"
    case .reindexSpotlight: return "magnifyingglass.circle"
    case .freeUpPurgeableSpace: return "internaldrive"
    case .speedUpMail: return "envelope.badge.shield.half.filled"
    case .verifyStartupDisk: return "checkmark.shield"
    case .repairHomePermissionsAndLaunchServices: return "wrench.and.screwdriver"
    case .periodicMaintenance: return "clock.arrow.circlepath"
    }
  }
}

/// 标识单项系统维护任务执行后的终态分类。
public enum MaintenanceTaskStatus: String, CaseIterable, Sendable, Hashable, Codable {
  case succeeded = "succeeded"
  case partial = "partial"
  case failed = "failed"
  case blocked = "blocked"
  case cancelled = "cancelled"

  /// 返回任务终态面向界面展示的本地化标签文案。
  public var displayName: String {
    switch self {
    case .succeeded: return L10n.tr("perf.status.succeeded")
    case .partial: return L10n.tr("perf.status.partial")
    case .failed: return L10n.tr("perf.status.failed")
    case .blocked: return L10n.tr("perf.status.blocked")
    case .cancelled: return L10n.tr("perf.status.cancelled")
    }
  }
}

/// 标识单项系统维护任务的风险与权限要求等级。
public enum MaintenanceRiskLevel: String, CaseIterable, Sendable, Hashable, Codable {
  case safe = "safe"
  case requiresAdmin = "requires_admin"
  case destructiveReview = "destructive_review"

  /// 返回风险等级面向界面展示的本地化标签文案。
  public var displayName: String {
    switch self {
    case .safe: return L10n.tr("perf.risk.safe")
    case .requiresAdmin: return L10n.tr("perf.risk.requiresAdmin")
    case .destructiveReview: return L10n.tr("perf.risk.destructiveReview")
    }
  }
}

/// 描述单项系统维护任务的展示信息、风险分级与权限提示元数据。
public struct MaintenanceTaskDescriptor: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: MaintenanceTaskID
  public let title: String
  public let summary: String
  public let risk: MaintenanceRiskLevel
  public let requiresAdmin: Bool
  public let supportsVolumeSelection: Bool
  public let recommendedSelected: Bool
  public let privilegeNote: String?

  /// 初始化单项维护任务描述元数据。
  public init(
    id: MaintenanceTaskID,
    title: String,
    summary: String,
    risk: MaintenanceRiskLevel,
    requiresAdmin: Bool,
    supportsVolumeSelection: Bool,
    recommendedSelected: Bool,
    privilegeNote: String? = nil
  ) {
    self.id = id
    self.title = title
    self.summary = summary
    self.risk = risk
    self.requiresAdmin = requiresAdmin
    self.supportsVolumeSelection = supportsVolumeSelection
    self.recommendedSelected = recommendedSelected
    self.privilegeNote = privilegeNote
  }
}

/// 描述可供 Spotlight 索引重建选择的安全挂载卷信息。
public struct MaintenanceVolumeOption: Identifiable, Sendable, Equatable, Hashable, Codable {
  public var id: String { path }
  public let path: String
  public let name: String
  public let indexingStatus: String
  public let isStartupDisk: Bool

  /// 初始化单个 Spotlight 可选挂载卷模型。
  public init(path: String, name: String, indexingStatus: String, isStartupDisk: Bool) {
    self.path = path
    self.name = name
    self.indexingStatus = indexingStatus
    self.isStartupDisk = isStartupDisk
  }
}

/// 描述一次批量执行系统维护任务的请求参数载荷。
public struct MaintenanceRunRequest: Sendable, Equatable, Hashable, Codable {
  public let taskIDs: [MaintenanceTaskID]
  public let targetVolume: String?
  public let operationID: String?

  /// 初始化批量系统维护任务执行请求。
  public init(
    taskIDs: [MaintenanceTaskID],
    targetVolume: String? = nil,
    operationID: String? = nil
  ) {
    self.taskIDs = taskIDs
    self.targetVolume = targetVolume
    self.operationID = operationID
  }
}

/// 描述单项系统维护任务执行后的回执与前后指标对比信息。
public struct MaintenanceTaskResult: Identifiable, Sendable, Equatable, Hashable, Codable {
  public var id: MaintenanceTaskID { taskID }
  public let taskID: MaintenanceTaskID
  public let status: MaintenanceTaskStatus
  public let summary: String
  public let detail: String
  public let beforeMetric: String?
  public let afterMetric: String?
  public let reclaimedBytes: UInt64
  public let durationMs: UInt64
  public let requiresAdminElevation: Bool
  public let logs: [String]

  /// 初始化单项维护任务的执行回执模型。
  public init(
    taskID: MaintenanceTaskID,
    status: MaintenanceTaskStatus,
    summary: String,
    detail: String,
    beforeMetric: String? = nil,
    afterMetric: String? = nil,
    reclaimedBytes: UInt64 = 0,
    durationMs: UInt64 = 0,
    requiresAdminElevation: Bool = false,
    logs: [String] = []
  ) {
    self.taskID = taskID
    self.status = status
    self.summary = summary
    self.detail = detail
    self.beforeMetric = beforeMetric
    self.afterMetric = afterMetric
    self.reclaimedBytes = reclaimedBytes
    self.durationMs = durationMs
    self.requiresAdminElevation = requiresAdminElevation
    self.logs = logs
  }
}

/// 描述一次批量系统维护执行产出的汇总报告。
public struct MaintenanceRunReport: Sendable, Equatable, Hashable, Codable {
  public let results: [MaintenanceTaskResult]
  public let succeededCount: UInt32
  public let failedCount: UInt32
  public let blockedCount: UInt32
  public let totalReclaimedBytes: UInt64
  public let durationMs: UInt64
  public let completedAtEpochSecs: Int64

  /// 初始化批量系统维护执行汇总报告模型。
  public init(
    results: [MaintenanceTaskResult],
    succeededCount: UInt32 = 0,
    failedCount: UInt32 = 0,
    blockedCount: UInt32 = 0,
    totalReclaimedBytes: UInt64 = 0,
    durationMs: UInt64 = 0,
    completedAtEpochSecs: Int64 = 0
  ) {
    self.results = results
    self.succeededCount = succeededCount
    self.failedCount = failedCount
    self.blockedCount = blockedCount
    self.totalReclaimedBytes = totalReclaimedBytes
    self.durationMs = durationMs
    self.completedAtEpochSecs = completedAtEpochSecs
  }
}

/// 描述系统维护执行期间实时推送的单条流式日志事件。
public struct MaintenanceLogEvent: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: String
  public let operationID: String
  public let taskID: MaintenanceTaskID
  public let stream: String
  public let line: String
  public let timestampEpochSecs: Int64

  /// 初始化单条系统维护实时流式日志事件模型。
  public init(
    id: String = UUID().uuidString,
    operationID: String,
    taskID: MaintenanceTaskID,
    stream: String,
    line: String,
    timestampEpochSecs: Int64 = 0
  ) {
    self.id = id
    self.operationID = operationID
    self.taskID = taskID
    self.stream = stream
    self.line = line
    self.timestampEpochSecs = timestampEpochSecs
  }
}

/// 描述性能维护工作区首屏所需的任务目录、可选卷与宿主机实时内存总览。
public struct MaintenanceOverview: Sendable, Equatable, Hashable, Codable {
  public let tasks: [MaintenanceTaskDescriptor]
  public let volumes: [MaintenanceVolumeOption]
  public let ramTotalBytes: UInt64
  public let ramAvailableBytes: UInt64
  public let lastRunEpochSecs: Int64?
  public let recommendedTaskCount: UInt32

  /// 初始化系统性能维护工作区总览模型。
  public init(
    tasks: [MaintenanceTaskDescriptor] = [],
    volumes: [MaintenanceVolumeOption] = [],
    ramTotalBytes: UInt64 = 0,
    ramAvailableBytes: UInt64 = 0,
    lastRunEpochSecs: Int64? = nil,
    recommendedTaskCount: UInt32 = 0
  ) {
    self.tasks = tasks
    self.volumes = volumes
    self.ramTotalBytes = ramTotalBytes
    self.ramAvailableBytes = ramAvailableBytes
    self.lastRunEpochSecs = lastRunEpochSecs
    self.recommendedTaskCount = recommendedTaskCount
  }
}
