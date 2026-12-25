// 定义文件粉碎机覆写模式、目标预检详情、执行报告及模拟引擎状态容器 Swift 领域模型。

import Foundation

/// 标识文件粉碎执行时采用的随机字节覆写轮数模式。
public enum ShredOverwriteMode: String, CaseIterable, Identifiable, Codable, Hashable, Sendable {
  case singlePassRandom = "single_pass_random"
  case threePassRandom = "three_pass_random"

  public var id: String { rawValue }

  /// 返回覆写模式对应的覆写轮数。
  public var passCount: UInt32 {
    switch self {
    case .singlePassRandom: 1
    case .threePassRandom: 3
    }
  }

  /// 返回覆写模式面向界面的完整本地化名称。
  public var displayName: String {
    switch self {
    case .singlePassRandom: L10n.tr("shredder.mode.singlePass")
    case .threePassRandom: L10n.tr("shredder.mode.threePass")
    }
  }

  /// 返回适用于紧凑分段按钮的短本地化标签。
  public var shortLabel: String {
    switch self {
    case .singlePassRandom: L10n.tr("shredder.mode.singleShort")
    case .threePassRandom: L10n.tr("shredder.mode.threeShort")
    }
  }
}

/// 标识待粉碎目标的文件系统条目类别。
public enum ShredTargetKind: String, CaseIterable, Identifiable, Codable, Hashable, Sendable {
  case file = "file"
  case directory = "directory"
  case symlink = "symlink"

  public var id: String { rawValue }

  /// 返回条目类别对应的本地化展示名称。
  public var displayName: String {
    switch self {
    case .file: L10n.tr("shredder.kind.file")
    case .directory: L10n.tr("shredder.kind.directory")
    case .symlink: L10n.tr("shredder.kind.symlink")
    }
  }

  /// 返回条目类别对应的 SF Symbols 图标名。
  public var systemImage: String {
    switch self {
    case .file: "doc.fill"
    case .directory: "folder.fill"
    case .symlink: "link"
    }
  }
}

/// 表示待粉碎目标经由安全护栏校验后的准入或阻断结果。
public enum ShredTargetSafety: Equatable, Hashable, Sendable {
  case allowed
  case blocked(reason: String)

  /// 判断当前目标是否允许进入不可逆粉碎流程。
  public var isAllowed: Bool {
    if case .allowed = self {
      return true
    }
    return false
  }

  /// 若目标被安全护栏阻断则返回具体阻断说明。
  public var blockReason: String? {
    if case .blocked(let reason) = self {
      return reason
    }
    return nil
  }
}

/// 描述单个待粉碎路径的元数据、锁定状态、占用进程与安全准入结果。
public struct ShredTargetInspection: Identifiable, Equatable, Hashable, Sendable {
  public var id: String { path }
  public let path: String
  public let canonicalPath: String?
  public let name: String
  public let kind: ShredTargetKind
  public let sizeBytes: UInt64
  public let itemCount: UInt64
  public let isUserImmutable: Bool
  public let isSystemImmutable: Bool
  public let occupyingProcesses: [String]
  public let safety: ShredTargetSafety

  /// 初始化单个待粉碎目标预检记录。
  public init(
    path: String,
    canonicalPath: String? = nil,
    name: String,
    kind: ShredTargetKind,
    sizeBytes: UInt64,
    itemCount: UInt64 = 1,
    isUserImmutable: Bool = false,
    isSystemImmutable: Bool = false,
    occupyingProcesses: [String] = [],
    safety: ShredTargetSafety = .allowed
  ) {
    self.path = path
    self.canonicalPath = canonicalPath
    self.name = name
    self.kind = kind
    self.sizeBytes = sizeBytes
    self.itemCount = itemCount
    self.isUserImmutable = isUserImmutable
    self.isSystemImmutable = isSystemImmutable
    self.occupyingProcesses = occupyingProcesses
    self.safety = safety
  }

  /// 判断目标是否允许执行不可逆粉碎。
  public var isAllowed: Bool { safety.isAllowed }

  /// 返回目标被安全护栏阻断的具体原因（允许时为空）。
  public var blockReason: String? { safety.blockReason }

  /// 判断目标当前是否存在外部占用进程。
  public var hasOccupyingProcesses: Bool { !occupyingProcesses.isEmpty }
}

/// 描述批量粉碎预检汇总计划与 APFS 固态硬盘写时复制物理限制提示。
public struct ShredPlanReport: Equatable, Hashable, Sendable {
  public let targets: [ShredTargetInspection]
  public let allowedCount: UInt32
  public let blockedCount: UInt32
  public let totalAllowedBytes: UInt64
  public let apfsCowNotice: String

  /// 初始化文件粉碎预检总览计划。
  public init(
    targets: [ShredTargetInspection] = [],
    allowedCount: UInt32 = 0,
    blockedCount: UInt32 = 0,
    totalAllowedBytes: UInt64 = 0,
    apfsCowNotice: String = ""
  ) {
    self.targets = targets
    self.allowedCount = allowedCount
    self.blockedCount = blockedCount
    self.totalAllowedBytes = totalAllowedBytes
    self.apfsCowNotice = apfsCowNotice
  }
}

/// 描述单个目标在粉碎执行后的状态、覆写字节数与解锁结果。
public struct ShredItemOutcome: Identifiable, Equatable, Hashable, Sendable {
  public var id: String { path }
  public let path: String
  public let succeeded: Bool
  public let bytesShredded: UInt64
  public let unlockedImmutable: Bool
  public let error: String?

  /// 初始化单项粉碎执行结果记录。
  public init(
    path: String,
    succeeded: Bool,
    bytesShredded: UInt64 = 0,
    unlockedImmutable: Bool = false,
    error: String? = nil
  ) {
    self.path = path
    self.succeeded = succeeded
    self.bytesShredded = bytesShredded
    self.unlockedImmutable = unlockedImmutable
    self.error = error
  }
}

/// 描述一次文件粉碎批量执行的汇总统计与告警列表。
public struct ShredExecutionReport: Equatable, Hashable, Sendable {
  public let dryRun: Bool
  public let mode: ShredOverwriteMode
  public let outcomes: [ShredItemOutcome]
  public let shreddedCount: UInt32
  public let failedCount: UInt32
  public let totalShreddedBytes: UInt64
  public let durationMs: UInt64
  public let warnings: [String]

  /// 初始化文件粉碎执行汇总报告。
  public init(
    dryRun: Bool = false,
    mode: ShredOverwriteMode = .singlePassRandom,
    outcomes: [ShredItemOutcome] = [],
    shreddedCount: UInt32 = 0,
    failedCount: UInt32 = 0,
    totalShreddedBytes: UInt64 = 0,
    durationMs: UInt64 = 0,
    warnings: [String] = []
  ) {
    self.dryRun = dryRun
    self.mode = mode
    self.outcomes = outcomes
    self.shreddedCount = shreddedCount
    self.failedCount = failedCount
    self.totalShreddedBytes = totalShreddedBytes
    self.durationMs = durationMs
    self.warnings = warnings
  }
}

/// 隔离托管模拟引擎的文件粉碎可变预设表与执行追踪状态，避免主模拟文件膨胀。
public final class MockShredderState: @unchecked Sendable {
  let lock = NSLock()
  var customInspectionsByPath: [String: ShredTargetInspection] = [:]
  var forcedFailurePaths: [String: String] = [:]
  var executeCallCount: Int = 0
  var lastExecutedPaths: [String] = []
  var lastExecutedMode: ShredOverwriteMode?
  var lastConfirmedIrreversible: Bool?

  /// 初始化空的文件粉碎模拟状态容器。
  public init() {}

  /// 登记自定义路径的预检夹具用于单元测试验证锁定、占用或受保护行为。
  public func registerInspection(_ inspection: ShredTargetInspection) {
    lock.withLock {
      customInspectionsByPath[inspection.path] = inspection
    }
  }

  /// 配置指定路径在模拟执行粉碎时返回预期错误。
  public func setForcedFailure(path: String, reason: String) {
    lock.withLock {
      forcedFailurePaths[path] = reason
    }
  }

  /// 读取模拟粉碎执行接口被调用的累计次数与最近一次输入参数快照。
  public func executionSnapshot() -> (
    count: Int, paths: [String], mode: ShredOverwriteMode?, confirmed: Bool?
  ) {
    lock.withLock {
      (executeCallCount, lastExecutedPaths, lastExecutedMode, lastConfirmedIrreversible)
    }
  }
}
