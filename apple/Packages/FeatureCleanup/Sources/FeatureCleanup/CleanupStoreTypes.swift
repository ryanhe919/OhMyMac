// 定义深度清理模块的筛选条件、排序规则与执行汇总结果模型。

import Foundation
import OhMyMacCore

/// 表示深度清理列表的分类筛选条件。
public enum CleanupFilter: Hashable, Identifiable, Sendable {
  case all
  case category(CleanupCategory)

  public var id: String {
    switch self {
    case .all: "all"
    case .category(let cat): cat.rawValue
    }
  }

  public var title: String {
    switch self {
    case .all: L10n.tr("cleanup.filter.all")
    case .category(let cat): cat.displayName
    }
  }

  public var systemImage: String {
    switch self {
    case .all: "sparkles"
    case .category(let cat): cat.systemImage
    }
  }

  public static var allCases: [CleanupFilter] {
    [.all] + CleanupCategory.allCases.map { .category($0) }
  }
}

/// 表示深度清理候选列表的排序方式。
public enum CleanupSortOrder: String, CaseIterable, Identifiable, Sendable {
  case sizeDescending
  case inactiveDaysDescending
  case riskThenSize
  case nameAscending

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .sizeDescending: L10n.tr("cleanup.sort.size")
    case .inactiveDaysDescending: L10n.tr("cleanup.sort.inactive")
    case .riskThenSize: L10n.tr("cleanup.sort.risk")
    case .nameAscending: L10n.tr("cleanup.sort.name")
    }
  }
}

/// 汇总一次批量清理执行后的成功数、已移除同步数、失败数、释放字节数与明细列表。
public struct CleanupExecutionSummary: Equatable, Sendable {
  public let succeededCount: Int
  public let failedCount: Int
  public let alreadyGoneCount: Int
  public let freedBytes: UInt64
  public let outcomes: [CleanupActionOutcome]

  /// 初始化一次清理执行的汇总结果数据。
  public init(
    succeededCount: Int,
    failedCount: Int,
    alreadyGoneCount: Int = 0,
    freedBytes: UInt64,
    outcomes: [CleanupActionOutcome]
  ) {
    self.succeededCount = succeededCount
    self.failedCount = failedCount
    self.alreadyGoneCount = alreadyGoneCount
    self.freedBytes = freedBytes
    self.outcomes = outcomes
  }
}
