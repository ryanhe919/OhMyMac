// 定义智能养护五维编排、健康评分因子、智能建议与扫描报告的 Swift 原生领域模型。

import Foundation

/// 标识智能养护五合一编排覆盖的核心维度。
public enum SmartCareDimension: String, CaseIterable, Identifiable, Sendable, Hashable, Codable {
  case clean = "clean"
  case protect = "protect"
  case speedUp = "speed_up"
  case update = "update"
  case declutter = "declutter"

  public var id: String { rawValue }

  /// 返回智能养护维度面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .clean: return L10n.tr("smartCare.dimension.clean")
    case .protect: return L10n.tr("smartCare.dimension.protect")
    case .speedUp: return L10n.tr("smartCare.dimension.speedUp")
    case .update: return L10n.tr("smartCare.dimension.update")
    case .declutter: return L10n.tr("smartCare.dimension.declutter")
    }
  }

  /// 返回智能养护维度对应的系统符号名称。
  public var systemImage: String {
    switch self {
    case .clean: return "sparkles"
    case .protect: return "shield.lefthalf.filled"
    case .speedUp: return "gauge.with.dots.needle.67percent"
    case .update: return "arrow.triangle.2.circlepath.circle"
    case .declutter: return "doc.on.doc"
    }
  }

  /// 返回智能养护维度查看详情时跳转的目标工作区路由标识。
  public var targetSection: String {
    switch self {
    case .clean: return "deep_cleanup"
    case .declutter: return "clutter"
    case .speedUp: return "performance"
    case .update: return "software"
    case .protect: return "protection"
    }
  }
}

/// 标识智能养护单个维度的扫描结果状态。
public enum SmartCareDimensionStatus: String, CaseIterable, Sendable, Hashable, Codable {
  case clean = "clean"
  case actionable = "actionable"
  case plannedSlot = "planned_slot"
  case skipped = "skipped"
  case unavailable = "unavailable"

  /// 返回维度状态面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .clean: return L10n.tr("smartCare.status.clean")
    case .actionable: return L10n.tr("smartCare.status.actionable")
    case .plannedSlot: return L10n.tr("smartCare.status.plannedSlot")
    case .skipped: return L10n.tr("smartCare.status.skipped")
    case .unavailable: return L10n.tr("smartCare.status.unavailable")
    }
  }
}

/// 描述智能养护总览中的单张维度状态卡片。
public struct SmartCareCard: Identifiable, Sendable, Equatable, Hashable, Codable {
  public var id: String { dimension.rawValue }
  public let dimension: SmartCareDimension
  public let status: SmartCareDimensionStatus
  public let headline: String
  public let detail: String
  public let reclaimableBytes: UInt64
  public let safeReclaimableBytes: UInt64
  public let issueCount: UInt32
  public let safeItemCount: UInt32
  public let targetSection: String

  /// 初始化单张智能养护维度卡片模型。
  public init(
    dimension: SmartCareDimension,
    status: SmartCareDimensionStatus,
    headline: String,
    detail: String,
    reclaimableBytes: UInt64 = 0,
    safeReclaimableBytes: UInt64 = 0,
    issueCount: UInt32 = 0,
    safeItemCount: UInt32 = 0,
    targetSection: String = "smart_care"
  ) {
    self.dimension = dimension
    self.status = status
    self.headline = headline
    self.detail = detail
    self.reclaimableBytes = reclaimableBytes
    self.safeReclaimableBytes = safeReclaimableBytes
    self.issueCount = issueCount
    self.safeItemCount = safeItemCount
    self.targetSection = targetSection
  }
}

/// 标识 Mac 健康评分对应的总体健康等级。
public enum HealthGrade: String, CaseIterable, Sendable, Hashable, Codable {
  case excellent = "excellent"
  case good = "good"
  case fair = "fair"
  case needsAttention = "needs_attention"

  /// 根据百分制得分映射对应的健康评级。
  public static func fromScore(_ score: UInt8) -> Self {
    if score >= 90 {
      return .excellent
    } else if score >= 75 {
      return .good
    } else if score >= 55 {
      return .fair
    }
    return .needsAttention
  }

  /// 返回健康评级面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .excellent: return L10n.tr("smartCare.grade.excellent")
    case .good: return L10n.tr("smartCare.grade.good")
    case .fair: return L10n.tr("smartCare.grade.fair")
    case .needsAttention: return L10n.tr("smartCare.grade.needsAttention")
    }
  }
}

/// 描述影响 Mac 健康评分的单个透明可解释评估因子。
public struct HealthScoreFactor: Identifiable, Sendable, Equatable, Hashable, Codable {
  public var id: String { key }
  public let key: String
  public let title: String
  public let impact: Int32
  public let detail: String

  /// 初始化单条健康评分影响因子模型。
  public init(key: String, title: String, impact: Int32, detail: String) {
    self.key = key
    self.title = title
    self.impact = impact
    self.detail = detail
  }
}

/// 描述透明可解释的 Mac 综合健康评分模型。
public struct MacHealthScore: Sendable, Equatable, Hashable, Codable {
  public let score: UInt8
  public let grade: HealthGrade
  public let summary: String
  public let factors: [HealthScoreFactor]

  /// 初始化 Mac 综合健康评分模型。
  public init(
    score: UInt8 = 100,
    grade: HealthGrade? = nil,
    summary: String = "",
    factors: [HealthScoreFactor] = []
  ) {
    let clamped = min(score, 100)
    self.score = clamped
    self.grade = grade ?? HealthGrade.fromScore(clamped)
    self.summary = summary
    self.factors = factors
  }
}

/// 标识智能助手建议条目的处理优先级。
public enum RecommendationPriority: String, CaseIterable, Sendable, Hashable, Codable {
  case high = "high"
  case medium = "medium"
  case low = "low"

  /// 返回建议优先级面向界面展示的本地化名称。
  public var displayName: String {
    switch self {
    case .high: return L10n.tr("smartCare.priority.high")
    case .medium: return L10n.tr("smartCare.priority.medium")
    case .low: return L10n.tr("smartCare.priority.low")
    }
  }
}

/// 描述面向智能助手抽屉的可执行养护建议条目。
public struct SmartCareRecommendation: Identifiable, Sendable, Equatable, Hashable, Codable {
  public let id: String
  public let priority: RecommendationPriority
  public let title: String
  public let detail: String
  public let targetSection: String

  /// 初始化单条智能助手建议模型。
  public init(
    id: String,
    priority: RecommendationPriority,
    title: String,
    detail: String,
    targetSection: String
  ) {
    self.id = id
    self.priority = priority
    self.title = title
    self.detail = detail
    self.targetSection = targetSection
  }
}

/// 描述智能养护五维编排扫描产出的完整报告模型。
public struct SmartCareReport: Sendable, Equatable {
  public let cards: [SmartCareCard]
  public let healthScore: MacHealthScore
  public let totalReclaimableBytes: UInt64
  public let safeReclaimableBytes: UInt64
  public let totalIssueCount: UInt32
  public let safeActionableItemIDs: [String]
  public let cleanupReport: CleanupScanReport?
  public let recommendations: [SmartCareRecommendation]
  public let scannedAtEpochSecs: Int64
  public let durationMs: UInt64

  /// 初始化完整的智能养护五维编排扫描报告。
  public init(
    cards: [SmartCareCard],
    healthScore: MacHealthScore,
    totalReclaimableBytes: UInt64 = 0,
    safeReclaimableBytes: UInt64 = 0,
    totalIssueCount: UInt32 = 0,
    safeActionableItemIDs: [String] = [],
    cleanupReport: CleanupScanReport? = nil,
    recommendations: [SmartCareRecommendation] = [],
    scannedAtEpochSecs: Int64 = 0,
    durationMs: UInt64 = 0
  ) {
    self.cards = cards
    self.healthScore = healthScore
    self.totalReclaimableBytes = totalReclaimableBytes
    self.safeReclaimableBytes = safeReclaimableBytes
    self.totalIssueCount = totalIssueCount
    self.safeActionableItemIDs = safeActionableItemIDs
    self.cleanupReport = cleanupReport
    self.recommendations = recommendations
    self.scannedAtEpochSecs = scannedAtEpochSecs
    self.durationMs = durationMs
  }
}
