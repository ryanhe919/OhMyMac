// 管理性能维护任务目录、安全默认预选、Spotlight 卷选择、流式日志与取消控制的主线程状态容器。

import Foundation
import Observation
import OhMyMacCore

/// 标识性能维护工作区顶部分段栏的四个治理子模式。
public enum PerformanceMode: String, CaseIterable, Identifiable, Sendable, Hashable {
  case maintenance
  case startupItems
  case processes
  case browserCare

  public var id: String { rawValue }

  /// 返回性能治理子模式面向界面展示的本地化标题。
  public var displayName: String {
    switch self {
    case .maintenance: return L10n.tr("perf.mode.maintenance")
    case .startupItems: return L10n.tr("perf.mode.startupItems")
    case .processes: return L10n.tr("perf.mode.processes")
    case .browserCare: return L10n.tr("perf.mode.browserCare")
    }
  }
}

/// 标识全局登录与后台项列表的快捷筛选条件。
public enum StartupItemFilter: String, CaseIterable, Identifiable, Sendable, Hashable {
  case all
  case loginItems
  case backgroundItems
  case orphaned
  case running

  public var id: String { rawValue }

  /// 返回启动项筛选条件面向界面展示的本地化短标题。
  public var displayName: String {
    switch self {
    case .all: return L10n.tr("perf.startup.filter.all")
    case .loginItems: return L10n.tr("perf.startup.filter.loginItems")
    case .backgroundItems: return L10n.tr("perf.startup.filter.backgroundItems")
    case .orphaned: return L10n.tr("perf.startup.filter.orphaned")
    case .running: return L10n.tr("perf.startup.filter.running")
    }
  }
}

/// 标识实时资源大户进程列表的排序维度。
public enum ProcessSortOrder: String, CaseIterable, Identifiable, Sendable, Hashable {
  case cpu
  case memory
  case hungFirst

  public var id: String { rawValue }

  /// 返回进程排序维度面向界面展示的本地化短标题。
  public var displayName: String {
    switch self {
    case .cpu: return L10n.tr("perf.process.sort.cpu")
    case .memory: return L10n.tr("perf.process.sort.memory")
    case .hungFirst: return L10n.tr("perf.process.sort.hungFirst")
    }
  }
}

/// 描述性能维护例程或全机共享后台启动项提权期间待用户授权的管理员密码请求上下文。
public struct PerformancePendingSudoPrompt: Identifiable, Sendable, Equatable {
  public let id: UUID
  public let operationID: String
  public let label: String
  public let commandPreview: String
  public let prompt: String
  public let attempt: UInt32
  public let subtitle: String?

  /// 初始化待确认的管理员密码授权请求对象。
  public init(
    id: UUID = UUID(),
    operationID: String,
    label: String,
    commandPreview: String,
    prompt: String,
    attempt: UInt32,
    subtitle: String? = nil
  ) {
    self.id = id
    self.operationID = operationID
    self.label = label
    self.commandPreview = commandPreview
    self.prompt = prompt
    self.attempt = attempt
    self.subtitle = subtitle
  }
}

/// 描述待用户二次确认的进程优雅退出或强制终止请求载荷。
public struct PendingProcessQuitRequest: Identifiable, Sendable, Equatable {
  public var id: String { "\(process.pid):\(signal.rawValue)" }
  public let process: ProcessSample
  public let signal: ProcessSignalKind

  /// 初始化待确认的进程终止请求。
  public init(process: ProcessSample, signal: ProcessSignalKind) {
    self.process = process
    self.signal = signal
  }
}

/// 统筹系统性能维护 8 大例程勾选、全局登录与后台项治理及实时高负载进程监控的可观测状态容器。
@MainActor
@Observable
public final class PerformanceStore {
  public static let maxRetainedLogLines = 800  // 日志抽屉最多保留的有界流式日志行数上限

  public let engine: any OhMyMacEngineProtocol
  internal let privilegedHelperManager: PrivilegedHelperManager?
  internal let privilegedRouterOverride: PrivilegedExecutionRouter?
  let mutationBus: WorkspaceMutationBus
  public internal(set) var needsOverviewRefresh = false
  public internal(set) var needsStartupRefresh = false
  internal var cancelledOperationIDs: Set<String> = []
  private var hasCustomizedSelection: Bool
  private var runningTask: Task<Void, Never>?
  @ObservationIgnored internal var maintenanceSudoPasswordBytes: [UInt8]?
  @ObservationIgnored internal var cancelledMaintenanceSudoOperationIDs: Set<String> = []
  @ObservationIgnored internal var maintenanceSudoAuthErrorCount = 0

  public var mode: PerformanceMode
  public var overview: MaintenanceOverview
  public var selectedTaskIDs: Set<MaintenanceTaskID>
  public var selectedVolumePath: String
  public var isLoadingOverview = false
  public private(set) var hasLoadedOverview: Bool
  public var isRunning = false
  public var activeOperationID: String?
  public var lastReport: MaintenanceRunReport?
  public var taskResultsByID: [MaintenanceTaskID: MaintenanceTaskResult]
  public var logEvents: [MaintenanceLogEvent]
  public var totalReceivedLogCount: Int
  public var isLogDrawerExpanded: Bool
  public var lastError: String?

  public var startupInventory: GlobalStartupInventory
  public internal(set) var hasLoadedStartupItems: Bool
  public var isLoadingStartupItems = false
  public var startupFilter: StartupItemFilter = .all
  public var startupSearchText = ""
  public var togglingStartupItemIDs: Set<String> = []
  public var pendingTrashStartupItem: GlobalStartupItem?
  public var startupNotice: String?
  public var startupError: String?
  public var pendingSudoPrompt: PerformancePendingSudoPrompt?
  internal var pendingSudoContinuation: ((String?) -> Void)?
  internal var activeLaunchToggleOperationID: String?
  internal var sudoPasswordValidator:
    @Sendable (String) async -> MacOSHostServices.AdminPasswordValidationResult

  public var processSnapshot: ProcessSnapshot
  public internal(set) var hasLoadedProcesses: Bool
  public var isSamplingProcesses = false
  public var processSortOrder: ProcessSortOrder = .cpu
  public var processSearchText = ""
  public var showProtectedProcesses = true
  public var autoRefreshProcesses = false
  public var pendingQuitRequest: PendingProcessQuitRequest?
  public var processNotice: String?
  public var processError: String?
  internal var processRefreshTask: Task<Void, Never>?
  internal var runningAppOverlayProvider: @MainActor () -> [UInt32: RunningAppProcessOverlay]

  public var browserCareOverview: BrowserCareOverview
  public internal(set) var hasLoadedBrowserCare: Bool
  public var isLoadingBrowserCare = false
  public var isRunningBrowserCareAction = false
  public var browserCareFilter: ChromiumBrowserKind?
  public var browserCareIdleMinutes: UInt32 = BrowserCareOverview.defaultIdleMinutes
  public internal(set) var browserCareSnapshotIdleMinutes: UInt32 =
    BrowserCareOverview.defaultIdleMinutes
  public var pendingCloseDomainRequest: PendingBrowserCareDomainCloseRequest?
  public var isShowingBrowserCareHostSheet = false
  public var browserCareNotice: String?
  public var browserCareError: String?
  internal var browserCareRefreshGeneration: UInt64 = 0

  /// 初始化性能维护状态容器；未注入初始数据时保持轻量零阻塞，待视图挂载后异步加载。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialOverview: MaintenanceOverview? = nil,
    initialReport: MaintenanceRunReport? = nil,
    initialLogEvents: [MaintenanceLogEvent] = [],
    initialLogDrawerExpanded: Bool = false,
    initialMode: PerformanceMode = .maintenance,
    initialStartupInventory: GlobalStartupInventory? = nil,
    initialProcessSnapshot: ProcessSnapshot? = nil,
    initialBrowserCareOverview: BrowserCareOverview? = nil,
    mutationBus: WorkspaceMutationBus = .shared,
    runningAppOverlayProvider: (@MainActor () -> [UInt32: RunningAppProcessOverlay])? = nil,
    sudoPasswordValidator: (
      @Sendable (String) async -> MacOSHostServices.AdminPasswordValidationResult
    )? = nil,
    privilegedHelperManager: PrivilegedHelperManager? = nil,
    privilegedRouter: PrivilegedExecutionRouter? = nil
  ) {
    self.engine = engine
    self.privilegedHelperManager = privilegedHelperManager
    self.privilegedRouterOverride = privilegedRouter
    self.mutationBus = mutationBus
    self.mode = initialMode
    let resolvedOverview = initialOverview ?? MaintenanceOverview()
    self.overview = resolvedOverview
    self.hasLoadedOverview = initialOverview != nil
    self.hasCustomizedSelection = false
    self.selectedTaskIDs = Self.safeRecommendedSelection(from: resolvedOverview.tasks)
    self.selectedVolumePath =
      resolvedOverview.volumes.first(where: \.isStartupDisk)?.path
      ?? resolvedOverview.volumes.first?.path
      ?? "/"
    self.lastReport = initialReport
    self.taskResultsByID = Dictionary(
      uniqueKeysWithValues: (initialReport?.results ?? []).map { ($0.taskID, $0) }
    )
    self.logEvents = Self.trimLogsToLimit(initialLogEvents)
    self.totalReceivedLogCount = initialLogEvents.count
    self.isLogDrawerExpanded = initialLogDrawerExpanded
    self.startupInventory = initialStartupInventory ?? GlobalStartupInventory()
    self.hasLoadedStartupItems = initialStartupInventory != nil
    self.processSnapshot = initialProcessSnapshot ?? ProcessSnapshot()
    self.hasLoadedProcesses = initialProcessSnapshot != nil
    self.browserCareOverview = initialBrowserCareOverview ?? BrowserCareOverview()
    self.hasLoadedBrowserCare = initialBrowserCareOverview != nil
    self.runningAppOverlayProvider =
      runningAppOverlayProvider
      ?? { MacOSHostServices.runningApplicationProcessOverlays() }
    self.sudoPasswordValidator =
      sudoPasswordValidator
      ?? { password in await MacOSHostServices.validateAdminPassword(password) }
    subscribeToWorkspaceMutations()
  }

  /// 按目录展示顺序返回当前已勾选的维护任务标识列表。
  public var orderedSelectedTaskIDs: [MaintenanceTaskID] {
    overview.tasks.map(\.id).filter { selectedTaskIDs.contains($0) }
  }

  /// 返回当前是否存在至少一项已勾选的维护任务。
  public var hasSelectedTasks: Bool {
    !orderedSelectedTaskIDs.isEmpty
  }

  /// 指示性能治理工作区当前是否存在正在执行的维护、采样、启动项切换、提权或浏览器治理任务。
  public var hasActiveOperations: Bool {
    isRunning
      || isRunningBrowserCareAction
      || !togglingStartupItemIDs.isEmpty
      || pendingSudoPrompt != nil
      || isLoadingOverview
      || isLoadingStartupItems
      || isSamplingProcesses
      || isLoadingBrowserCare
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

  /// 返回最近一次批量维护报告中被用户主动取消的任务数量。
  public var lastReportCancelledCount: Int {
    lastReport?.results.filter { $0.status == .cancelled }.count ?? 0
  }

  /// 首次进入工作区时异步加载维护目录、可选卷与内存统计，避免初始化阶段同步阻塞主线程。
  public func loadOverviewIfNeeded() async {
    guard !hasLoadedOverview, !isLoadingOverview else { return }
    await refreshOverview()
  }

  /// 异步重新采集最新的维护任务目录、可选 Spotlight 卷列表与宿主机实时内存统计。
  public func refreshOverview() async {
    guard !isLoadingOverview else { return }
    isLoadingOverview = true
    needsOverviewRefresh = false
    defer { isLoadingOverview = false }

    let latest = await engine.maintenanceOverview()
    let wasLoaded = hasLoadedOverview
    overview = latest
    hasLoadedOverview = true
    if !wasLoaded && !hasCustomizedSelection {
      selectedTaskIDs = Self.safeRecommendedSelection(from: latest.tasks)
    }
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
    hasCustomizedSelection = true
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
    hasCustomizedSelection = true
    selectedTaskIDs = Self.safeRecommendedSelection(from: overview.tasks)
    lastError = nil
  }

  /// 清空当前全部已勾选维护任务。
  public func clearSelection() {
    guard !isRunning else { return }
    hasCustomizedSelection = true
    selectedTaskIDs.removeAll()
  }

  /// 启动并托管一次批量维护任务，确保取消按钮可同步中止外层任务与底层子进程。
  public func startRunSelectedTasks() {
    guard !isRunning else { return }
    runningTask?.cancel()
    runningTask = Task { @MainActor [weak self] in
      guard let self else { return }
      await self.runSelectedTasks()
      if !self.isRunning {
        self.runningTask = nil
      }
    }
  }

  /// 异步执行当前勾选的系统维护任务，通过 FIFO 流式通道汇聚日志并更新前后对比回执。
  public func runSelectedTasks() async {
    guard !isRunning, !Task.isCancelled else { return }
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
    clearMaintenanceSudoSession()

    defer {
      clearMaintenanceSudoSession()
      cancelSudoPrompt(forOperationID: opID)
      if activeOperationID == opID {
        isRunning = false
        activeOperationID = nil
        runningTask = nil
      }
      cancelledOperationIDs.remove(opID)
    }

    let request = MaintenanceRunRequest(
      taskIDs: taskIDs,
      targetVolume: taskIDs.contains(.reindexSpotlight) ? selectedVolumePath : nil,
      operationID: opID
    )
    let (logStream, logContinuation) = AsyncStream.makeStream(of: MaintenanceLogEvent.self)
    let logConsumer = Task { @MainActor [weak self] in
      for await event in logStream {
        self?.ingestLogEvent(event, expectedOperationID: opID)
      }
    }

    let outcome = await executeMaintenanceWithElevation(
      request: request,
      operationID: opID,
      logContinuation: logContinuation
    )
    logContinuation.finish()
    await logConsumer.value

    switch outcome {
    case .success(let report):
      lastReport = report
      for item in report.results {
        taskResultsByID[item.taskID] = item
      }
      await refreshOverview()
      let executedAnyTask = report.results.contains { $0.status != .cancelled }
      if executedAnyTask {
        mutationBus.publish(.maintenanceCompleted(source: .performance))
        mutationBus.publish(.activityRecorded(source: .performance))
      }
    case .failure(let error):
      if Task.isCancelled || cancelledOperationIDs.contains(opID) || error is CancellationError {
        return
      }
      lastError = error.localizedDescription
    }
  }

  /// 主动取消当前正在执行中的维护任务批次、挂起提权弹窗、托管任务句柄并通知底层终止关联子进程。
  public func cancelRunningTasks() {
    if let opID = activeOperationID {
      cancelledOperationIDs.insert(opID)
      cancelSudoPrompt(forOperationID: opID)
      _ = engine.cancelOperation(operationID: opID)
    }
    runningTask?.cancel()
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

  /// 等待当前托管的后台维护任务结束，供测试确定性等待启动与取消流程完成。
  internal func awaitActiveTask() async {
    await runningTask?.value
  }

  /// 调用底层引擎执行批量维护任务并将所有日志有序投递至 FIFO 异步流。
  internal func executeMaintenanceWithStream(
    request: MaintenanceRunRequest,
    operationID: String,
    logContinuation: AsyncStream<MaintenanceLogEvent>.Continuation,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)? = nil
  ) async -> Result<MaintenanceRunReport, Error> {
    let coreEngine = engine
    do {
      let report = try await withTaskCancellationHandler {
        try await coreEngine.runMaintenanceTasks(
          request,
          onLog: { event in
            logContinuation.yield(event)
          },
          onSudoPrompt: onSudoPrompt
        )
      } onCancel: {
        _ = coreEngine.cancelOperation(operationID: operationID)
      }
      return .success(report)
    } catch {
      return .failure(error)
    }
  }

  /// 接收单条实时流式日志并在活跃操作编号与事件编号双重匹配时按有界窗口追加。
  private func ingestLogEvent(_ event: MaintenanceLogEvent, expectedOperationID: String) {
    guard activeOperationID == expectedOperationID && event.operationID == expectedOperationID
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
