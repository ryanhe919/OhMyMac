// 定义操作历史、跨模块忽略清单与智能养护偏好的 Swift 原生领域模型。

import Foundation

/// 标识产生操作历史记录的功能模块。
public enum ActivityModule: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case smartCare = "smart_care"
  case cleanup = "cleanup"
  case protection = "protection"
  case performance = "performance"
  case applications = "applications"
  case clutter = "clutter"
  case spaceLens = "space_lens"
  case cloud = "cloud"
  case email = "email"
  case system = "system"

  public var id: String { rawValue }

  /// 返回功能模块面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .smartCare: return L10n.tr("activity.module.smartCare")
    case .cleanup: return L10n.tr("activity.module.cleanup")
    case .protection: return L10n.tr("activity.module.protection")
    case .performance: return L10n.tr("activity.module.performance")
    case .applications: return L10n.tr("activity.module.applications")
    case .clutter: return L10n.tr("activity.module.clutter")
    case .spaceLens: return L10n.tr("activity.module.spaceLens")
    case .cloud: return L10n.tr("activity.module.cloud")
    case .email: return L10n.tr("activity.module.email")
    case .system: return L10n.tr("activity.module.system")
    }
  }
}

/// 标识历史操作记录的最终执行状态。
public enum ActivityStatus: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case succeeded = "succeeded"
  case partial = "partial"
  case failed = "failed"
  case cancelled = "cancelled"

  public var id: String { rawValue }

  /// 返回操作终态面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .succeeded: return L10n.tr("activity.status.succeeded")
    case .partial: return L10n.tr("activity.status.partial")
    case .failed: return L10n.tr("activity.status.failed")
    case .cancelled: return L10n.tr("activity.status.cancelled")
    }
  }
}

/// 描述单条持久化的用户操作历史记录。
public struct ActivityEvent: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: String
  public let module: ActivityModule
  public let action: String
  public let title: String
  public let detail: String?
  public let reclaimedBytes: UInt64
  public let itemCount: UInt32
  public let status: ActivityStatus
  public let createdAtEpochSecs: Int64

  /// 初始化单条持久化活动历史记录模型。
  public init(
    id: String,
    module: ActivityModule,
    action: String,
    title: String,
    detail: String? = nil,
    reclaimedBytes: UInt64 = 0,
    itemCount: UInt32 = 0,
    status: ActivityStatus = .succeeded,
    createdAtEpochSecs: Int64 = 0
  ) {
    self.id = id
    self.module = module
    self.action = action
    self.title = title
    self.detail = detail
    self.reclaimedBytes = reclaimedBytes
    self.itemCount = itemCount
    self.status = status
    self.createdAtEpochSecs = createdAtEpochSecs
  }
}

/// 描述写入新历史活动记录时的输入载体。
public struct NewActivityEvent: Sendable, Equatable, Hashable, Codable {
  public let module: ActivityModule
  public let action: String
  public let title: String
  public let detail: String?
  public let reclaimedBytes: UInt64
  public let itemCount: UInt32
  public let status: ActivityStatus

  /// 初始化新增活动记录请求参数。
  public init(
    module: ActivityModule,
    action: String,
    title: String,
    detail: String? = nil,
    reclaimedBytes: UInt64 = 0,
    itemCount: UInt32 = 0,
    status: ActivityStatus = .succeeded
  ) {
    self.module = module
    self.action = action
    self.title = title
    self.detail = detail
    self.reclaimedBytes = reclaimedBytes
    self.itemCount = itemCount
    self.status = status
  }
}

/// 描述单个功能模块在活动汇总中的累计统计指标。
public struct ModuleActivityTotal: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let module: ActivityModule
  public let eventCount: UInt32
  public let reclaimedBytes: UInt64

  public var id: ActivityModule { module }

  /// 初始化单个模块的累计活动统计记录。
  public init(module: ActivityModule, eventCount: UInt32, reclaimedBytes: UInt64) {
    self.module = module
    self.eventCount = eventCount
    self.reclaimedBytes = reclaimedBytes
  }
}

/// 描述全部历史活动的累计释放空间与分模块汇总统计。
public struct ActivitySummary: Sendable, Equatable, Hashable, Codable {
  public let totalEvents: UInt32
  public let totalReclaimedBytes: UInt64
  public let totalItemsProcessed: UInt64
  public let lastActivityEpochSecs: Int64?
  public let moduleTotals: [ModuleActivityTotal]

  /// 初始化历史活动累计汇总模型。
  public init(
    totalEvents: UInt32 = 0,
    totalReclaimedBytes: UInt64 = 0,
    totalItemsProcessed: UInt64 = 0,
    lastActivityEpochSecs: Int64? = nil,
    moduleTotals: [ModuleActivityTotal] = []
  ) {
    self.totalEvents = totalEvents
    self.totalReclaimedBytes = totalReclaimedBytes
    self.totalItemsProcessed = totalItemsProcessed
    self.lastActivityEpochSecs = lastActivityEpochSecs
    self.moduleTotals = moduleTotals
  }
}

/// 标识跨模块忽略规则的作用域分类。
public enum IgnoreScope: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case global = "global"
  case cleanup = "cleanup"
  case applications = "applications"
  case clutter = "clutter"
  case protection = "protection"
  case performance = "performance"

  public var id: String { rawValue }

  /// 返回忽略作用域面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .global: return L10n.tr("ignore.scope.global")
    case .cleanup: return L10n.tr("ignore.scope.cleanup")
    case .applications: return L10n.tr("ignore.scope.applications")
    case .clutter: return L10n.tr("ignore.scope.clutter")
    case .protection: return L10n.tr("ignore.scope.protection")
    case .performance: return L10n.tr("ignore.scope.performance")
    }
  }
}

/// 标识忽略规则匹配目标路径或标识符的策略。
public enum IgnoreMatchKind: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case pathPrefix = "path_prefix"
  case exactId = "exact_id"

  public var id: String { rawValue }

  /// 返回忽略匹配策略面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .pathPrefix: return L10n.tr("ignore.matchKind.pathPrefix")
    case .exactId: return L10n.tr("ignore.matchKind.exactId")
    }
  }
}

/// 描述单条持久化的跨模块忽略规则。
public struct IgnoreRule: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: String
  public let scope: IgnoreScope
  public let matchKind: IgnoreMatchKind
  public let target: String
  public let note: String?
  public let createdAtEpochSecs: Int64

  /// 初始化持久化忽略规则模型。
  public init(
    id: String,
    scope: IgnoreScope,
    matchKind: IgnoreMatchKind,
    target: String,
    note: String? = nil,
    createdAtEpochSecs: Int64 = 0
  ) {
    self.id = id
    self.scope = scope
    self.matchKind = matchKind
    self.target = target
    self.note = note
    self.createdAtEpochSecs = createdAtEpochSecs
  }
}

/// 描述新增跨模块忽略规则时的输入参数。
public struct NewIgnoreRule: Sendable, Equatable, Hashable, Codable {
  public let scope: IgnoreScope
  public let matchKind: IgnoreMatchKind
  public let target: String
  public let note: String?

  /// 初始化新增忽略规则输入参数。
  public init(
    scope: IgnoreScope,
    matchKind: IgnoreMatchKind,
    target: String,
    note: String? = nil
  ) {
    self.scope = scope
    self.matchKind = matchKind
    self.target = target
    self.note = note
  }
}

/// 描述智能养护五维扫描范围与深度的持久化偏好配置。
public struct SmartCarePreferences: Sendable, Equatable, Hashable, Codable {
  public var includeCleanup: Bool
  public var includeProtection: Bool
  public var includePerformance: Bool
  public var includeUpdates: Bool
  public var includeClutter: Bool
  public var deepScanEnabled: Bool

  /// 初始化智能养护偏好配置模型。
  public init(
    includeCleanup: Bool = true,
    includeProtection: Bool = true,
    includePerformance: Bool = true,
    includeUpdates: Bool = true,
    includeClutter: Bool = true,
    deepScanEnabled: Bool = false
  ) {
    self.includeCleanup = includeCleanup
    self.includeProtection = includeProtection
    self.includePerformance = includePerformance
    self.includeUpdates = includeUpdates
    self.includeClutter = includeClutter
    self.deepScanEnabled = deepScanEnabled
  }
}
