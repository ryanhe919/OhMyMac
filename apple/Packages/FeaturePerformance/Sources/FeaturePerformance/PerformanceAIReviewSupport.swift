// 提供性能治理工作区的启动项、进程与维护任务纯元数据 AI 复核构造器及安全勾选工具。

import Foundation
import OhMyMacCore
import OhMyMacUI

/// 汇总指定性能治理条目集合在各档 AI 审核结论下的分布数量。
public struct PerformanceAIReviewCounts: Equatable, Sendable {
  public let safe: Int
  public let caution: Int
  public let keep: Int
  public let suspicious: Int
  public let uncertain: Int

  /// 初始化性能治理各档 AI 结论统计计数。
  public init(
    safe: Int = 0,
    caution: Int = 0,
    keep: Int = 0,
    suspicious: Int = 0,
    uncertain: Int = 0
  ) {
    self.safe = safe
    self.caution = caution
    self.keep = keep
    self.suspicious = suspicious
    self.uncertain = uncertain
  }

  public var total: Int {
    safe + caution + keep + suspicious + uncertain
  }
}

/// 封装启动项、资源大户进程与系统维护例程的纯元数据 AI 复核辅助逻辑。
public enum PerformanceAIReviewSupport {
  public static let maxBatchItems = 35  // 单次批量提交 AI 审核的最大启动项或进程数量上限

  /// 将核心 AI 结论等级映射为界面展示语义色调。
  public static func verdictTone(for kind: AIReviewVerdictKind) -> AIVerdictTone {
    switch kind {
    case .safeToProceed: .safe
    case .reviewCarefully: .caution
    case .recommendKeep: .keep
    case .suspicious: .suspicious
    case .uncertain: .uncertain
    }
  }

  /// 生成用于展示的模型提供商与具体模型名称说明。
  public static func providerCaption(for verdict: AIReviewVerdict) -> String {
    "\(verdict.provider.displayName) · \(verdict.modelID)"
  }

  /// 生成登录项与后台启动项的稳定 AI 缓存标识。
  public static func startupItemID(for item: GlobalStartupItem) -> String {
    "startup:\(item.id)"
  }

  /// 生成实时活跃进程采样条目的稳定 AI 缓存标识（结合 PID 与进程名避免复用混淆）。
  public static func processItemID(for process: ProcessSample) -> String {
    "process:\(process.pid):\(process.name)"
  }

  /// 生成系统维护任务的稳定 AI 缓存标识。
  public static func maintenanceTaskItemID(for descriptor: MaintenanceTaskDescriptor) -> String {
    "maintenance:\(descriptor.id.rawValue)"
  }

  /// 从单条全局登录项或后台启动项构造纯元数据 AI 复核输入。
  public static func makeStartupItemInput(_ item: GlobalStartupItem) -> AIReviewItemInput {
    let riskLabel = startupRiskLabel(for: item)
    var metadata: [String: String] = [
      "label": item.label,
      "kind": item.kind.rawValue,
      "isEnabled": item.isEnabled ? "true" : "false",
      "isRunning": item.isRunning ? "true" : "false",
      "isOrphaned": item.isOrphaned ? "true" : "false",
      "isAppleSystem": item.isAppleSystem ? "true" : "false",
      "requiresAdmin": item.requiresAdmin ? "true" : "false",
      "canToggleDirectly": item.canToggleDirectly ? "true" : "false",
      "canRemoveToTrash": item.canRemoveToTrash ? "true" : "false",
    ]
    if let plistPath = item.plistPath, !plistPath.isEmpty {
      metadata["plistPath"] = plistPath
    }
    if let programPath = item.programPath, !programPath.isEmpty {
      metadata["programPath"] = programPath
    }
    if let hostAppName = item.hostAppName, !hostAppName.isEmpty {
      metadata["hostAppName"] = hostAppName
    }
    if let hostBundleID = item.hostBundleID, !hostBundleID.isEmpty {
      metadata["hostBundleID"] = hostBundleID
    }
    if let statusNote = item.statusNote, !statusNote.isEmpty {
      metadata["statusNote"] = statusNote
    }
    return AIReviewItemInput(
      id: startupItemID(for: item),
      title: item.displayName,
      subtitle: item.label,
      path: item.plistPath ?? item.programPath,
      sizeBytes: item.isRunning ? item.memoryBytes : nil,
      categoryLabel: item.kind.rawValue,
      riskOrConfidenceLabel: riskLabel,
      actionSummary:
        "Explain what this startup item does and whether disabling or trashing is safe",
      metadata: metadata
    )
  }

  /// 按孤立残留与非 Apple 第三方启动项优先的顺序截取待批量 AI 审核的启动项清单。
  public static func prioritizedStartupItems(
    from items: [GlobalStartupItem]
  ) -> [GlobalStartupItem] {
    let sorted = items.sorted { lhs, rhs in
      if lhs.isOrphaned != rhs.isOrphaned { return lhs.isOrphaned }
      if lhs.isAppleSystem != rhs.isAppleSystem { return !lhs.isAppleSystem }
      if lhs.isRunning != rhs.isRunning { return lhs.isRunning }
      return lhs.label < rhs.label
    }
    return Array(sorted.prefix(maxBatchItems))
  }

  /// 从单条活跃进程采样记录构造纯元数据 AI 复核输入，自动脱敏当前登录用户名。
  public static func makeProcessInput(_ process: ProcessSample) -> AIReviewItemInput {
    makeProcessInput(process, currentUserName: NSUserName())
  }

  /// 从单条活跃进程采样记录构造纯元数据 AI 复核输入，并按指定当前登录名脱敏进程属主。
  public static func makeProcessInput(
    _ process: ProcessSample,
    currentUserName: String
  ) -> AIReviewItemInput {
    let cpuFormatted = PerformanceFormatting.formatCPUTenths(process.cpuPercentTenths)
    let riskLabel = processRiskLabel(for: process)
    let safeUserName = scrubbedProcessUserName(process.userName, currentUserName: currentUserName)
    var metadata: [String: String] = [
      "pid": "\(process.pid)",
      "userName": safeUserName,
      "cpuPercent": cpuFormatted,
      "memoryBytes": "\(process.memoryBytes)",
      "cpuTimeSecs": "\(process.cpuTimeSecs)",
      "isHung": process.isHung ? "true" : "false",
      "isGuiApp": process.isGuiApp ? "true" : "false",
      "isSystemProtected": process.isSystemProtected ? "true" : "false",
      "isSelfProcess": process.isSelfProcess ? "true" : "false",
    ]
    if let bundleID = process.bundleID, !bundleID.isEmpty {
      metadata["bundleID"] = bundleID
    }
    if let protectionReason = process.protectionReason, !protectionReason.isEmpty {
      metadata["protectionReason"] = protectionReason
    }
    return AIReviewItemInput(
      id: processItemID(for: process),
      title: process.name,
      subtitle: process.bundleID ?? "PID \(process.pid) · \(safeUserName)",
      path: process.executablePath,
      sizeBytes: process.memoryBytes,
      categoryLabel: process.isGuiApp ? "gui_app_process" : "background_process",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: "Explain process purpose and whether Graceful Quit or Force Quit is safe",
      metadata: metadata
    )
  }

  /// 从单条系统维护例程描述符构造纯元数据 AI 复核输入。
  public static func makeMaintenanceTaskInput(
    _ descriptor: MaintenanceTaskDescriptor
  ) -> AIReviewItemInput {
    let riskLabel = maintenanceRiskLabel(for: descriptor)
    var metadata: [String: String] = [
      "taskID": descriptor.id.rawValue,
      "risk": descriptor.risk.rawValue,
      "requiresAdmin": descriptor.requiresAdmin ? "true" : "false",
      "recommendedSelected": descriptor.recommendedSelected ? "true" : "false",
      "supportsVolumeSelection": descriptor.supportsVolumeSelection ? "true" : "false",
    ]
    if let privilegeNote = descriptor.privilegeNote, !privilegeNote.isEmpty {
      metadata["privilegeNote"] = privilegeNote
    }
    return AIReviewItemInput(
      id: maintenanceTaskItemID(for: descriptor),
      title: descriptor.title,
      subtitle: descriptor.summary,
      path: nil,
      sizeBytes: nil,
      categoryLabel: "maintenance_task",
      riskOrConfidenceLabel: riskLabel,
      actionSummary: "Assess whether running this macOS maintenance routine is safe and useful",
      metadata: metadata
    )
  }

  /// 统计指定条目 ID 列表在性能复核域下的五档 AI 结论计数。
  @MainActor
  public static func batchCounts(
    for itemIDs: [String],
    coordinator: AIReviewCoordinator
  ) -> PerformanceAIReviewCounts {
    var safe = 0
    var caution = 0
    var keep = 0
    var suspicious = 0
    var uncertain = 0
    for itemID in itemIDs {
      guard let verdict = coordinator.verdict(for: itemID, in: .performanceStartupAndProcesses)
      else { continue }
      switch verdict.verdict {
      case .safeToProceed: safe += 1
      case .reviewCarefully: caution += 1
      case .recommendKeep: keep += 1
      case .suspicious: suspicious += 1
      case .uncertain: uncertain += 1
      }
    }
    return PerformanceAIReviewCounts(
      safe: safe,
      caution: caution,
      keep: keep,
      suspicious: suspicious,
      uncertain: uncertain
    )
  }

  /// 严格筛选经 AI 判定安全且满足免提权安全等级的系统维护任务集合。
  @MainActor
  public static func safeSelectableMaintenanceTaskIDs(
    from tasks: [MaintenanceTaskDescriptor],
    coordinator: AIReviewCoordinator
  ) -> Set<MaintenanceTaskID> {
    let eligible = tasks.filter { $0.risk == .safe && !$0.requiresAdmin }
    let itemIDs = eligible.map(maintenanceTaskItemID(for:))
    let safeKeys = coordinator.safeItemIDs(
      among: itemIDs,
      in: .performanceStartupAndProcesses
    )
    return Set(
      eligible
        .filter { safeKeys.contains(maintenanceTaskItemID(for: $0)) }
        .map(\.id)
    )
  }

  /// 仅按 AI 建议勾选通过安全与权限守卫的维护例程，绝不自动执行任务。
  @MainActor
  public static func applyAISafeMaintenanceSelection(
    to store: PerformanceStore,
    coordinator: AIReviewCoordinator
  ) {
    guard !store.isRunning else { return }
    let safeIDs = safeSelectableMaintenanceTaskIDs(
      from: store.overview.tasks,
      coordinator: coordinator
    )
    store.clearSelection()
    for task in store.overview.tasks where safeIDs.contains(task.id) {
      store.toggleTaskSelection(task.id)
    }
  }

  /// 触发性能治理域的 AI 复核；若当前模型尚未配置则拉起快捷接入弹窗。
  @MainActor
  public static func triggerReview(
    coordinator: AIReviewCoordinator,
    configActions: AIConfigActions?,
    items: [AIReviewItemInput],
    contextHint: String? = nil
  ) {
    guard !items.isEmpty else { return }
    if !coordinator.isActiveProviderConfigured {
      if let configActions {
        configActions.openQuickSetup()
      } else {
        Task {
          _ = await coordinator.review(
            domain: .performanceStartupAndProcesses,
            items: items,
            contextHint: contextHint
          )
        }
      }
      return
    }
    Task {
      _ = await coordinator.review(
        domain: .performanceStartupAndProcesses,
        items: items,
        contextHint: contextHint
      )
    }
  }

  /// 将匹配当前本地登录账户的进程用户名脱敏为占位标识，保留系统守护账号。
  private static func scrubbedProcessUserName(
    _ rawUserName: String,
    currentUserName: String
  ) -> String {
    let trimmed = rawUserName.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty
      || trimmed.hasPrefix("_")
      || trimmed == "root"
      || trimmed == "nobody"
      || trimmed == "daemon"
    {
      return trimmed
    }
    let current = currentUserName.trimmingCharacters(in: .whitespacesAndNewlines)
    if !current.isEmpty && trimmed.caseInsensitiveCompare(current) == .orderedSame {
      return "current_user"
    }
    return trimmed
  }

  /// 依据启动项的系统保护态与孤立残留标记构造风险标签。
  private static func startupRiskLabel(for item: GlobalStartupItem) -> String {
    if item.isAppleSystem {
      return "apple system protected"
    }
    if item.isOrphaned {
      return "orphan leftover startup"
    }
    if item.requiresAdmin {
      return "caution startup review"
    }
    return "startup review"
  }

  /// 依据进程保护态、无响应标志与资源负载构造风险标签。
  private static func processRiskLabel(for process: ProcessSample) -> String {
    if process.isSystemProtected || process.isSelfProcess || process.pid <= 1 {
      return "system protected keep"
    }
    if process.isHung {
      return "caution hung review"
    }
    return "caution review"
  }

  /// 依据维护例程的风险分级与管理员权限需求构造风险标签。
  private static func maintenanceRiskLabel(for descriptor: MaintenanceTaskDescriptor) -> String {
    if descriptor.risk == .safe && !descriptor.requiresAdmin {
      return "safe low"
    }
    return "caution \(descriptor.risk.rawValue) review"
  }
}
