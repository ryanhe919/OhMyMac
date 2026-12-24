// 管理性能维护任务目录、安全默认预选、Spotlight 卷选择、流式日志与取消控制的主线程状态容器。

import Foundation
import Observation
import OhMyMacCore

/// 统筹系统性能维护 8 大例程勾选、流式执行日志、取消中止与前后对比回执的可观测状态容器。
@MainActor
@Observable
public final class PerformanceStore {
  public static let maxRetainedLogLines = 800  // 日志抽屉最多保留的有界流式日志行数上限

  public let engine: any OhMyMacEngineProtocol
  private var cancelledOperationIDs: Set<String> = []

  public var overview: MaintenanceOverview
  public var selectedTaskIDs: Set<MaintenanceTaskID>
  public var selectedVolumePath: String
  public var isRunning = false
  public var activeOperationID: String?
  public var lastReport: MaintenanceRunReport?
  public var taskResultsByID: [MaintenanceTaskID: MaintenanceTaskResult]
  public var logEvents: [MaintenanceLogEvent]
  public var totalReceivedLogCount: Int
  public var isLogDrawerExpanded: Bool
  public var lastError: String?

  /// 初始化性能维护状态容器，默认仅安全预选低风险推荐例程。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialOverview: MaintenanceOverview? = nil,
    initialReport: MaintenanceRunReport? = nil,
    initialLogEvents: [MaintenanceLogEvent] = [],
    initialLogDrawerExpanded: Bool = false,
    autoLoadOnInit: Bool = true
  ) {
    self.engine = engine
    let resolvedOverview =
      initialOverview ?? (autoLoadOnInit ? engine.maintenanceOverview() : MaintenanceOverview())
    self.overview = resolvedOverview
    self.selectedTaskIDs = Self.safeRecommendedSelection(from: resolvedOverview.tasks)
    self.selectedVolumePath =
      resolvedOverview.volumes.first(where: \.isStartupDisk)?.path
      ?? resolvedOverview.volumes.first?.path
      ?? "/"
    self.lastReport = initialReport
    self.taskResultsByID = Dictionary(
      uniqueKeysWithValues: (initialReport?.results ?? []).map { ($0.taskID, $0) }
    )
    let boundedLogs = Self.trimLogsToLimit(initialLogEvents)
    self.logEvents = boundedLogs
    self.totalReceivedLogCount = initialLogEvents.count
    self.isLogDrawerExpanded = initialLogDrawerExpanded
  }

  /// 按目录展示顺序返回当前已勾选的维护任务标识列表。
  public var orderedSelectedTaskIDs: [MaintenanceTaskID] {
    overview.tasks.map(\.id).filter { selectedTaskIDs.contains($0) }
  }

  /// 返回当前是否存在至少一项已勾选的维护任务。
  public var hasSelectedTasks: Bool {
    !orderedSelectedTaskIDs.isEmpty
  }

  /// 返回宿主机当前可用物理内存占总内存的比例（0.0 至 1.0）。
  public var ramAvailableRatio: Double {
    guard overview.ramTotalBytes > 0 else { return 0 }
    return min(max(Double(overview.ramAvailableBytes) / Double(overview.ramTotalBytes), 0), 1)
  }

  /// 返回维护任务目录中安全推荐任务的数量。
  public var recommendedSafeCount: Int {
    Self.safeRecommendedSelection(from: overview.tasks).count
  }

  /// 重新采集最新的维护任务目录、可选 Spotlight 卷列表与宿主机实时内存统计。
  public func refreshOverview() {
    let latest = engine.maintenanceOverview()
    overview = latest
    if !latest.volumes.isEmpty
      && !latest.volumes.contains(where: { $0.path == selectedVolumePath })
    {
      selectedVolumePath =
        latest.volumes.first(where: \.isStartupDisk)?.path ?? latest.volumes[0].path
    }
  }

  /// 切换指定维护任务的勾选状态。
  public func toggleTaskSelection(_ id: MaintenanceTaskID) {
    guard !isRunning else { return }
    if selectedTaskIDs.contains(id) {
      selectedTaskIDs.remove(id)
    } else {
      selectedTaskIDs.insert(id)
    }
    lastError = nil
  }

  /// 将勾选重置为仅包含低风险、无需管理员权限的安全推荐维护任务。
  public func selectSafeRecommendedTasks() {
    guard !isRunning else { return }
    selectedTaskIDs = Self.safeRecommendedSelection(from: overview.tasks)
    lastError = nil
  }

  /// 清空当前全部已勾选维护任务。
  public func clearSelection() {
    guard !isRunning else { return }
    selectedTaskIDs.removeAll()
  }

  /// 异步执行当前勾选的系统维护任务，实时汇聚流式日志并更新前后对比回执。
  public func runSelectedTasks() async {
    guard !isRunning else { return }
    let taskIDs = orderedSelectedTaskIDs
    guard !taskIDs.isEmpty else {
      lastError = L10n.tr("perf.error.emptySelection")
      return
    }

    let opID = "perf-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID
    isRunning = true
    isLogDrawerExpanded = true
    lastError = nil
    cancelledOperationIDs.remove(opID)

    defer {
      if activeOperationID == opID {
        isRunning = false
        activeOperationID = nil
      }
      cancelledOperationIDs.remove(opID)
    }

    let request = MaintenanceRunRequest(
      taskIDs: taskIDs,
      targetVolume: taskIDs.contains(.reindexSpotlight) ? selectedVolumePath : nil,
      operationID: opID
    )

    do {
      let coreEngine = engine
      let report = try await withTaskCancellationHandler {
        try await coreEngine.runMaintenanceTasks(request) { [weak self] event in
          Task { @MainActor [weak self] in
            self?.ingestLogEvent(event, expectedOperationID: opID)
          }
        }
      } onCancel: {
        _ = coreEngine.cancelOperation(operationID: opID)
      }

      lastReport = report
      for item in report.results {
        taskResultsByID[item.taskID] = item
      }
      refreshOverview()
    } catch {
      if Task.isCancelled || cancelledOperationIDs.contains(opID) || error is CancellationError {
        return
      }
      lastError = error.localizedDescription
    }
  }

  /// 主动取消当前正在执行中的维护任务批次并通知底层终止关联子进程。
  public func cancelRunningTasks() {
    guard let opID = activeOperationID else { return }
    cancelledOperationIDs.insert(opID)
    _ = engine.cancelOperation(operationID: opID)
  }

  /// 清空流式日志抽屉中保留的日志条目并归零计数。
  public func clearLogs() {
    logEvents.removeAll()
    totalReceivedLogCount = 0
  }

  /// 关闭顶部最近一次批量维护完成汇总横幅。
  public func dismissLastReportBanner() {
    lastReport = nil
  }

  /// 将当前保留的流式日志格式化为适合剪贴板复制的纯文本。
  public func formattedLogsText() -> String {
    logEvents
      .map { "[\($0.taskID.rawValue):\($0.stream)] \($0.line)" }
      .joined(separator: "\n")
  }

  /// 批量注入流式日志事件并按有界上限裁切旧日志，避免高频流写入导致内存膨胀。
  public func appendLogBatch(_ events: [MaintenanceLogEvent]) {
    guard !events.isEmpty else { return }
    totalReceivedLogCount += events.count
    if events.count >= Self.maxRetainedLogLines {
      logEvents = Array(events.suffix(Self.maxRetainedLogLines))
      return
    }
    logEvents.append(contentsOf: events)
    if logEvents.count > Self.maxRetainedLogLines {
      logEvents.removeFirst(logEvents.count - Self.maxRetainedLogLines)
    }
  }

  /// 接收单条实时流式日志并在操作编号匹配时按有界窗口追加。
  private func ingestLogEvent(_ event: MaintenanceLogEvent, expectedOperationID: String) {
    guard activeOperationID == expectedOperationID || event.operationID == expectedOperationID
    else {
      return
    }
    totalReceivedLogCount += 1
    logEvents.append(event)
    if logEvents.count > Self.maxRetainedLogLines {
      logEvents.removeFirst(logEvents.count - Self.maxRetainedLogLines)
    }
  }

  /// 严格筛选仅低风险且无需管理员权限的安全默认勾选任务集合。
  private static func safeRecommendedSelection(
    from tasks: [MaintenanceTaskDescriptor]
  ) -> Set<MaintenanceTaskID> {
    Set(
      tasks
        .filter { $0.recommendedSelected && $0.risk == .safe && !$0.requiresAdmin }
        .map(\.id)
    )
  }

  /// 按最大日志行数上限保留尾部最新日志事件。
  private static func trimLogsToLimit(_ events: [MaintenanceLogEvent]) -> [MaintenanceLogEvent] {
    if events.count <= Self.maxRetainedLogLines {
      return events
    }
    return Array(events.suffix(Self.maxRetainedLogLines))
  }
}
