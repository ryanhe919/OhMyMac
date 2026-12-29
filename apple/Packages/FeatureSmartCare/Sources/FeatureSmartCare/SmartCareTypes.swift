// 定义智能养护执行摘要、应用内通知、活动趋势图表数据与通用视觉格式化辅助方法。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI
import Synchronization

/// 描述单次智能养护安全一键清理的执行汇总结果。
public struct SmartCareExecutionSummary: Equatable, Sendable {
  public let succeededCount: Int
  public let failedCount: Int
  public let skippedUnsafeCount: Int
  public let alreadyGoneCount: Int
  public let freedBytes: UInt64
  public let outcomes: [CleanupActionOutcome]

  /// 初始化智能养护安全执行结果汇总。
  public init(
    succeededCount: Int,
    failedCount: Int,
    skippedUnsafeCount: Int = 0,
    alreadyGoneCount: Int = 0,
    freedBytes: UInt64,
    outcomes: [CleanupActionOutcome]
  ) {
    self.succeededCount = succeededCount
    self.failedCount = failedCount
    self.skippedUnsafeCount = skippedUnsafeCount
    self.alreadyGoneCount = alreadyGoneCount
    self.freedBytes = freedBytes
    self.outcomes = outcomes
  }
}

/// 标识应用内通知中心条目的消息分类。
public enum SmartCareNotificationCategory: String, CaseIterable, Sendable, Hashable {
  case scanCompleted
  case cleanupCompleted
  case updatesFound
  case healthAlert
  case info

  /// 返回通知分类对应的系统图标名称。
  public var systemImage: String {
    switch self {
    case .scanCompleted: return "checkmark.seal.fill"
    case .cleanupCompleted: return "sparkles"
    case .updatesFound: return "arrow.down.circle.fill"
    case .healthAlert: return "exclamationmark.triangle.fill"
    case .info: return "info.circle.fill"
    }
  }

  /// 返回通知分类对应的语义强调色。
  public var tint: Color {
    switch self {
    case .scanCompleted: return OhMyMacTheme.accentBlue
    case .cleanupCompleted: return OhMyMacTheme.safeEmerald
    case .updatesFound: return OhMyMacTheme.storeIndigo
    case .healthAlert: return OhMyMacTheme.brewAmber
    case .info: return OhMyMacTheme.detail
    }
  }
}

/// 描述应用内通知中心展示的单条事件提醒。
public struct SmartCareNotification: Identifiable, Equatable, Hashable, Sendable {
  public let id: String
  public let title: String
  public let detail: String
  public let category: SmartCareNotificationCategory
  public let createdAt: Date
  public var isRead: Bool
  public let targetSection: String?

  /// 初始化单条应用内通知记录。
  public init(
    id: String = UUID().uuidString,
    title: String,
    detail: String,
    category: SmartCareNotificationCategory,
    createdAt: Date = Date(),
    isRead: Bool = false,
    targetSection: String? = nil
  ) {
    self.id = id
    self.title = title
    self.detail = detail
    self.category = category
    self.createdAt = createdAt
    self.isRead = isRead
    self.targetSection = targetSection
  }
}

/// 描述我的活动趋势图中按日期聚合的单日释放空间数据点。
public struct ActivityTrendPoint: Identifiable, Equatable, Sendable {
  public let id: String
  public let dayDate: Date
  public let label: String
  public let reclaimedBytes: UInt64
  public let eventCount: Int

  public var reclaimedMegabytes: Double {
    Double(reclaimedBytes) / 1_000_000.0
  }

  /// 初始化单个日期维度的释放空间趋势数据点。
  public init(
    id: String,
    dayDate: Date,
    label: String,
    reclaimedBytes: UInt64,
    eventCount: Int
  ) {
    self.id = id
    self.dayDate = dayDate
    self.label = label
    self.reclaimedBytes = reclaimedBytes
    self.eventCount = eventCount
  }
}

/// 标识我的活动时间线使用的模块筛选条件。
public enum ActivityModuleFilter: Hashable, Identifiable, CaseIterable, Sendable {
  case all
  case module(ActivityModule)

  public static var allCases: [ActivityModuleFilter] {
    [.all]
      + [
        .smartCare,
        .cleanup,
        .applications,
        .clutter,
        .spaceLens,
        .cloud,
        .email,
        .protection,
        .performance,
        .system,
      ].map { .module($0) }
  }

  public var id: String {
    switch self {
    case .all: return "all"
    case .module(let mod): return mod.rawValue
    }
  }

  public var displayName: String {
    switch self {
    case .all: return L10n.tr("myActivity.timeline.filterAll")
    case .module(let mod): return mod.displayName
    }
  }

  public var activityModule: ActivityModule? {
    switch self {
    case .all: return nil
    case .module(let mod): return mod
    }
  }
}

/// 提供智能养护与活动分析视图共用的字节格式化、日期格式化与语义颜色映射。
public enum SmartCareFormatting {
  private static let timestampFormatter = Mutex<DateFormatter>(  // 缓存复用的本地日期时间格式化器
    {
      let formatter = DateFormatter()
      formatter.dateFormat = "MM-dd HH:mm"
      return formatter
    }()
  )
  private static let shortDayFormatter = Mutex<DateFormatter>(  // 缓存复用的短日期轴标签格式化器
    {
      let formatter = DateFormatter()
      formatter.dateFormat = "MM/dd"
      return formatter
    }()
  )

  /// 将字节数格式化为易读的十进制存储容量文本。
  public static func formatBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }

  /// 将趋势图纵轴字节数值格式化为避免重复零值的紧凑容量标签。
  public static func formatChartAxisBytes(_ bytes: Double) -> String {
    guard bytes > 0 else { return "0 B" }
    if bytes >= 1_000_000_000 {
      return String(format: "%.1f GB", bytes / 1_000_000_000.0)
    }
    if bytes >= 1_000_000 {
      let mb = bytes / 1_000_000.0
      return mb >= 10 ? String(format: "%.0f MB", mb) : String(format: "%.1f MB", mb)
    }
    if bytes >= 1_000 {
      return String(format: "%.0f KB", bytes / 1_000.0)
    }
    return String(format: "%.0f B", bytes)
  }

  /// 将日期格式化为缓存复用的月日短标签文本。
  public static func formatShortDay(_ date: Date) -> String {
    shortDayFormatter.withLock { $0.string(from: date) }
  }

  /// 将 Unix 秒级时间戳格式化为本地短日期时间文本。
  public static func formatTimestamp(_ epochSecs: Int64) -> String {
    guard epochSecs > 0 else { return "—" }
    let date = Date(timeIntervalSince1970: TimeInterval(epochSecs))
    return timestampFormatter.withLock { $0.string(from: date) }
  }

  /// 返回健康评分等级对应的语义强调色。
  public static func gradeTint(_ grade: HealthGrade) -> Color {
    switch grade {
    case .excellent: return OhMyMacTheme.safeEmerald
    case .good: return OhMyMacTheme.accentBlue
    case .fair: return OhMyMacTheme.brewAmber
    case .needsAttention: return OhMyMacTheme.dangerCoral
    }
  }

  /// 返回智能养护维度对应的图标强调色。
  public static func dimensionTint(_ dimension: SmartCareDimension) -> Color {
    switch dimension {
    case .clean: return OhMyMacTheme.accentBlue
    case .protect: return OhMyMacTheme.safeEmerald
    case .speedUp: return OhMyMacTheme.caskViolet
    case .update: return OhMyMacTheme.storeIndigo
    case .declutter: return OhMyMacTheme.brewAmber
    }
  }

  /// 返回智能养护维度状态对应的胶囊标签色。
  public static func statusTint(_ status: SmartCareDimensionStatus) -> Color {
    switch status {
    case .clean: return OhMyMacTheme.safeEmerald
    case .actionable: return OhMyMacTheme.accentBlue
    case .plannedSlot: return OhMyMacTheme.caskViolet
    case .skipped: return OhMyMacTheme.detail
    case .unavailable: return OhMyMacTheme.brewAmber
    }
  }

  /// 返回智能助手建议优先级对应的强调色。
  public static func priorityTint(_ priority: RecommendationPriority) -> Color {
    switch priority {
    case .high: return OhMyMacTheme.dangerCoral
    case .medium: return OhMyMacTheme.brewAmber
    case .low: return OhMyMacTheme.accentBlue
    }
  }

  /// 返回历史活动终态对应的状态标签色。
  public static func activityStatusTint(_ status: ActivityStatus) -> Color {
    switch status {
    case .succeeded: return OhMyMacTheme.safeEmerald
    case .partial: return OhMyMacTheme.brewAmber
    case .failed: return OhMyMacTheme.dangerCoral
    case .cancelled: return OhMyMacTheme.detail
    }
  }

  /// 返回历史活动功能模块对应的系统符号名。
  public static func activityModuleSymbol(_ module: ActivityModule) -> String {
    switch module {
    case .smartCare: return "wand.and.stars"
    case .cleanup: return "sparkles"
    case .protection: return "shield.lefthalf.filled"
    case .performance: return "gauge.with.dots.needle.67percent"
    case .applications: return "square.grid.2x2"
    case .clutter: return "doc.on.doc"
    case .spaceLens: return "circle.hexagongrid"
    case .cloud: return "icloud"
    case .email: return "envelope"
    case .system: return "cpu"
    }
  }
}
