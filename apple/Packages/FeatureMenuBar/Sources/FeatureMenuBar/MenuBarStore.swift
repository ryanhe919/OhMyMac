// 管理菜单栏伴侣下拉面板的卡片路由、自适应采样生命周期、保护摘要、Top 进程懒加载与并发操作锁。

import Darwin
import Foundation
import Observation
import OhMyMacCore

/// 驱动常驻菜单栏伴侣八大监控卡片及全部快捷操作的可观测主线程状态容器。
@Observable
@MainActor
public final class MenuBarStore {
  private static let lowDiskAvailableRatioThreshold = 0.10  // 触发菜单栏低空间提醒的启动盘剩余比例阈值
  private static let lowBatteryWarningPercent: UInt8 = 15  // 触发菜单栏低电量提醒的未插电电量阈值
  private static let topProcessLimit = 5  // 内存与 CPU 详情页展示的 Top 进程上限
  public static let postEmptyTrashOverrideTTLSecs: TimeInterval = 16.0  // 覆盖底层 15 秒废纸篓缓存的短暂即时归零窗口秒数

  public let engine: any OhMyMacEngineProtocol
  let mutationBus: WorkspaceMutationBus
  public let metricsCoordinator: SystemMetricsCoordinator
  public let screenCleaningCoordinator: ScreenCleaningCoordinator?
  public let daemonCoordinator: BackgroundDaemonCoordinator?
  public let externalVolumeService: ExternalVolumeUtilityService
  internal let privilegedHelperManager: PrivilegedHelperManager?
  internal let privilegedRouterOverride: PrivilegedExecutionRouter?

  public var selectedCard: MenuBarCardKind?
  public private(set) var isPopoverOpen = false
  public private(set) var feedbackBanner: MenuBarFeedbackBanner?
  public internal(set) var pendingLeftoverOfferForSheet: TrashAppLeftoverOffer?
  public internal(set) var leftoverSheetError: String?

  public private(set) var protectionSummary: MenuBarProtectionSummary
  public private(set) var isLoadingProtection = false

  public private(set) var topMemoryProcesses: [TopConsumerEntry] = []
  public private(set) var topCpuProcesses: [TopConsumerEntry] = []
  public private(set) var isLoadingProcesses = false
  public private(set) var processLoadError: String?

  public private(set) var isFreeingRam = false
  public private(set) var pendingTrashConfirmation: MenuBarTrashConfirmation?
  public private(set) var isEmptyingTrash = false
  public internal(set) var externalVolumePreviews: [String: ExternalVolumeCleanupPreview] = [:]
  public private(set) var busyVolumePaths: Set<String> = []
  public internal(set) var browserCareOverview = BrowserCareOverview()
  public internal(set) var hasLoadedBrowserCare = false
  public internal(set) var isLoadingBrowserCare = false
  public internal(set) var isRunningBrowserCareAction = false
  internal var browserCareTask: Task<Void, Never>?
  internal var browserCareGeneration: UInt64 = 0
  internal var browserCareNeedsRefresh = false
  internal var postEmptyTrashClearedAt: Date?
  internal var lastKnownMountedVolumePaths: Set<String> = []

  let trashTargetsResolver: @Sendable (SystemMetricsSnapshot?) -> [MenuBarTrashTarget]
  let nowProvider: @Sendable () -> Date
  private var detailFetchTask: Task<Void, Never>?
  private var detailFetchGeneration: UInt64 = 0
  private var protectionTask: Task<Void, Never>?
  private var protectionGeneration: UInt64 = 0
  var protectionSummaryNeedsRefresh = false

  /// 使用核心引擎、指标协调器、后台守护协调器、外置卷服务与可选测试依赖初始化菜单栏状态容器。
  public init(
    engine: any OhMyMacEngineProtocol,
    metricsCoordinator: SystemMetricsCoordinator,
    screenCleaningCoordinator: ScreenCleaningCoordinator? = nil,
    daemonCoordinator: BackgroundDaemonCoordinator? = nil,
    externalVolumeService: ExternalVolumeUtilityService? = nil,
    initialProtectionSummary: MenuBarProtectionSummary = MenuBarProtectionSummary(),
    initialSelectedCard: MenuBarCardKind? = nil,
    mutationBus: WorkspaceMutationBus = .shared,
    trashTargetsResolver: (@Sendable (SystemMetricsSnapshot?) -> [MenuBarTrashTarget])? = nil,
    nowProvider: @escaping @Sendable () -> Date = Date.init,
    privilegedHelperManager: PrivilegedHelperManager? = nil,
    privilegedRouter: PrivilegedExecutionRouter? = nil
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
    self.metricsCoordinator = metricsCoordinator
    self.screenCleaningCoordinator = screenCleaningCoordinator
    self.daemonCoordinator = daemonCoordinator
    self.externalVolumeService =
      externalVolumeService ?? ExternalVolumeUtilityService(engine: engine)
    self.privilegedHelperManager = privilegedHelperManager
    self.privilegedRouterOverride = privilegedRouter
    self.protectionSummary = initialProtectionSummary
    self.selectedCard = initialSelectedCard
    self.trashTargetsResolver =
      trashTargetsResolver ?? { snapshot in
        Self.discoverDefaultTrashTargets(from: snapshot)
      }
    self.nowProvider = nowProvider
    self.lastKnownMountedVolumePaths = WorkspacePathMatcher.normalizeSet(
      (metricsCoordinator.latestSnapshot?.externalDevices ?? [])
        .filter { $0.kind == ExternalDeviceMetric.externalDiskKind }
        .compactMap(\.mountPath)
    )
    subscribeToWorkspaceMutations()
    observeMetricsSnapshotForVolumePruning()
    observeDaemonOffersForSheetSync()
  }

  /// 当前最新采集的全机硬件与系统指标总快照。
  public var snapshot: SystemMetricsSnapshot? {
    metricsCoordinator.latestSnapshot
  }

  /// 面向界面展示的实时废纸篓字节数（清倒全成功后在底层 15 秒缓存过期前即时展示 0 B）。
  public var displayedTrashTotalBytes: UInt64 {
    let rawBytes = snapshot?.trashTotalBytes ?? 0
    if let clearedAt = postEmptyTrashClearedAt {
      let elapsed = nowProvider().timeIntervalSince(clearedAt)
      if elapsed >= 0 && elapsed < Self.postEmptyTrashOverrideTTLSecs {
        return 0
      }
    }
    return rawBytes
  }

  /// 解析当前宿主机涉及的真实非符号链接废纸篓目标卷列表（用于清倒前与确认框展示）。
  public var resolvedTrashTargets: [MenuBarTrashTarget] {
    trashTargetsResolver(snapshot)
  }

  /// 当前可见的监控卡片列表（台式 Mac 无内置电池时自动隐藏电池卡片）。
  public var visibleCards: [MenuBarCardKind] {
    let showBattery = snapshot?.battery.isAvailable == true
    return MenuBarCardKind.allCases.filter { card in
      card != .battery || showBattery
    }
  }

  /// 当前已挂载的全部外置物理存储卷条目列表。
  public var externalDisks: [ExternalDeviceMetric] {
    (snapshot?.externalDevices ?? []).filter {
      $0.kind == ExternalDeviceMetric.externalDiskKind
    }
  }

  /// 当前已连接的全部带电量信息蓝牙外设条目列表。
  public var bluetoothDevices: [ExternalDeviceMetric] {
    (snapshot?.externalDevices ?? []).filter {
      $0.kind == ExternalDeviceMetric.bluetoothKind
    }
  }

  /// 指示当前是否存在任何在途变异操作（防止重入并发冲突并同步给全局活动操作状态）。
  public var hasActiveMutation: Bool {
    isFreeingRam || isEmptyingTrash || !busyVolumePaths.isEmpty
      || metricsCoordinator.isRunningSpeedTest || isRunningBrowserCareAction
      || daemonCoordinator?.cleaningOfferID != nil
      || daemonCoordinator?.runningTaskKind != nil
  }

  /// 结合磁盘、内存、电池与后台守护告警健康度计算系统顶栏图标及三态告警圆点指示。
  public var statusBarIndicator: MenuBarStatusBarIndicator {
    let daemonCritical =
      daemonCoordinator?.displayedHealthAlerts.contains { $0.severity == .critical } == true
    let daemonWarning =
      daemonCoordinator?.hasElevatedWarning == true
      || (daemonCoordinator?.trashLeftoverOffers.isEmpty == false)
    let severity: MenuBarStatusSeverity
    if let snapshot {
      let ramCritical = snapshot.memory.pressure == .critical
      let ramWarning = snapshot.memory.pressure == .warning
      let diskLow =
        snapshot.disk.totalBytes > 0
        && (Double(snapshot.disk.availableBytes) / Double(snapshot.disk.totalBytes))
          < Self.lowDiskAvailableRatioThreshold
      let smartFailing = snapshot.disk.smartStatus == .failing
      let lowBattery =
        snapshot.battery.isAvailable
        && !snapshot.battery.isPluggedIn
        && (snapshot.battery.chargePercent ?? 100) <= Self.lowBatteryWarningPercent
      if ramCritical || smartFailing || daemonCritical {
        severity = .critical
      } else if ramWarning || diskLow || lowBattery || daemonWarning {
        severity = .warning
      } else {
        severity = .healthy
      }
    } else if daemonCritical {
      severity = .critical
    } else if daemonWarning {
      severity = .warning
    } else {
      severity = .healthy
    }
    let accessibilityLabel: String
    switch severity {
    case .critical:
      accessibilityLabel = L10n.tr("menubar.statusIcon.critical")
    case .warning:
      accessibilityLabel = L10n.tr("menubar.statusIcon.attention")
    case .healthy:
      accessibilityLabel = L10n.tr("menubar.statusIcon.healthy")
    }
    return MenuBarStatusBarIndicator(
      hasWarning: severity != .healthy,
      severity: severity,
      symbolName: "ohmymac.brand",
      accessibilityLabel: accessibilityLabel
    )
  }

  /// 供 Memory 详情页展示的 Top 5 进程列表（优先使用实时 1.5s 指标快照，空时回退至详情页按需采样）。
  public var displayedMemoryProcesses: [TopConsumerEntry] {
    if let live = snapshot?.memory.topProcesses, !live.isEmpty {
      return Array(live.prefix(Self.topProcessLimit))
    }
    return topMemoryProcesses
  }

  /// 供 CPU 详情页展示的 Top 5 进程列表（优先使用实时 1.5s 指标快照，空时回退至详情页按需采样）。
  public var displayedCpuProcesses: [TopConsumerEntry] {
    if let live = snapshot?.cpu.topProcesses, !live.isEmpty {
      return Array(live.prefix(Self.topProcessLimit))
    }
    return topCpuProcesses
  }

  /// 响应菜单栏面板展开事件，切换至 1.5 秒高频采样并立即刷新后台守护告警、废纸篓提议与保护摘要。
  public func handlePopoverOpen() {
    isPopoverOpen = true
    metricsCoordinator.setSamplingMode(.activePopover)
    metricsCoordinator.start()
    pruneStaleExternalVolumePreviews()
    if !protectionSummary.isLoaded || protectionSummaryNeedsRefresh {
      protectionSummaryNeedsRefresh = false
      startProtectionRefresh()
    }
    if browserCareNeedsRefresh {
      browserCareNeedsRefresh = false
      startBrowserCareRefresh()
    }
    if let daemonCoordinator {
      let currentSnapshot = snapshot
      Task { await daemonCoordinator.reconcileAlertsNow(metricsSnapshot: currentSnapshot) }
    }
  }

  /// 响应菜单栏面板收起事件，立即取消在途详情拉取任务、清空旧详情快照并切回 15 秒省电模式。
  public func handlePopoverClose() {
    isPopoverOpen = false
    cancelTransientDetailTasks()
    topMemoryProcesses = []
    topCpuProcesses = []
    pendingTrashConfirmation = nil
    selectedCard = nil
    metricsCoordinator.setSamplingMode(.background)
  }

  /// 钻取进入指定监控卡片的二级详情页并按卡片类型懒加载所需数据。
  public func openDetail(_ card: MenuBarCardKind) {
    if card == .battery && snapshot?.battery.isAvailable != true {
      return
    }
    pendingTrashConfirmation = nil
    selectedCard = card
    cancelDetailFetch()
    cancelBrowserCareFetch()
    switch card {
    case .memory:
      startProcessRefresh()
      startBrowserCareRefresh()
    case .cpu:
      startProcessRefresh()
    case .protection:
      startProtectionRefresh()
    case .connectedDevices:
      pruneStaleExternalVolumePreviews()
      startExternalVolumePreviews()
    case .macintoshHD, .wifi, .battery, .trash:
      break
    }
  }

  /// 从二级详情页返回八大监控卡片总览并取消在途的瞬态详情拉取任务。
  public func closeDetail() {
    cancelDetailFetch()
    cancelBrowserCareFetch()
    pendingTrashConfirmation = nil
    selectedCard = nil
  }

  /// 手动立即刷新实时系统指标快照、对账并自动清除已恢复的后台守护告警提议与当前详情页依赖数据。
  public func refreshAll() async {
    let latestSnapshot = await metricsCoordinator.refreshNow()
    pruneStaleExternalVolumePreviews()
    await daemonCoordinator?.reconcileAlertsNow(metricsSnapshot: latestSnapshot)
    syncPendingLeftoverOfferWithDaemon()
    if snapshot?.trashTotalBytes == 0 {
      postEmptyTrashClearedAt = nil
    }
    if selectedCard == .memory {
      await loadTopProcessesNow()
      await loadBrowserCareNow()
    } else if selectedCard == .cpu {
      await loadTopProcessesNow()
    } else if selectedCard == .protection {
      await loadProtectionSummaryNow()
    } else if selectedCard == .connectedDevices {
      startExternalVolumePreviews()
    }
  }

  /// 当外置存储卷列表更新时先剔除已消失卷预检缓存，并在 Connected Devices 详情页补齐新卷预检。
  public func refreshExternalVolumePreviewsIfNeeded() {
    pruneStaleExternalVolumePreviews()
    guard selectedCard == .connectedDevices else { return }
    let mountedPaths = Set(externalDisks.compactMap(\.mountPath))
    let needsFetch = mountedPaths.contains { externalVolumePreviews[$0] == nil }
    if needsFetch {
      startExternalVolumePreviews()
    }
  }

  /// 立即从底层引擎采样实时进程列表并按内存与 CPU 排序截取前五项（含容错回退）。
  public func loadTopProcessesNow() async {
    cancelDetailFetch()
    let generation = detailFetchGeneration
    await executeProcessLoad(generation: generation)
  }

  /// 异步汇总 TCC 权限审计与隐私痕迹扫描结果以更新 Protection 卡片与详情页状态。
  public func loadProtectionSummaryNow() async {
    protectionGeneration &+= 1
    protectionTask?.cancel()
    protectionTask = nil
    let generation = protectionGeneration
    await executeProtectionLoad(generation: generation)
  }

  /// 清除当前展示的顶部执行反馈横幅。
  public func dismissFeedback() {
    feedbackBanner = nil
  }

  /// 打开指定废纸篓 `.app` 卸载残留提议的二次确认清理弹窗。
  public func openLeftoverConfirmSheet(for offer: TrashAppLeftoverOffer) {
    leftoverSheetError = nil
    pendingLeftoverOfferForSheet = offer
  }

  /// 关闭当前展示的废纸篓 `.app` 卸载残留确认清理弹窗。
  public func closeLeftoverConfirmSheet() {
    leftoverSheetError = nil
    pendingLeftoverOfferForSheet = nil
  }

  /// 确认并将选定的废纸篓应用关联残留安全移入废纸篓；全部失败时保留弹窗并展示内联错误。
  @discardableResult
  public func confirmCleanLeftovers(
    offer: TrashAppLeftoverOffer,
    selectedArtifactIDs: Set<String>
  ) async -> TrashLeftoverCleanupResult? {
    guard let daemonCoordinator else { return nil }
    leftoverSheetError = nil
    let outcome = await daemonCoordinator.cleanTrashAppLeftovers(
      offer: offer,
      selectedArtifactIDs: selectedArtifactIDs
    )
    if outcome.removedCount == 0 && outcome.skippedOrFailedCount > 0 {
      leftoverSheetError =
        outcome.failureMessages.first
        ?? daemonCoordinator.lastFeedbackMessage
        ?? L10n.tr(
          "daemon.trashCleanup.allFailed",
          offer.appName,
          Int64(outcome.skippedOrFailedCount)
        )
      return outcome
    }
    pendingLeftoverOfferForSheet = nil
    leftoverSheetError = nil
    if let feedback = daemonCoordinator.lastFeedbackMessage {
      let tone: MenuBarFeedbackTone =
        outcome.skippedOrFailedCount == 0
        ? .success
        : (outcome.removedCount > 0 ? .warning : .error)
      publishFeedback(tone: tone, message: feedback)
    }
    return outcome
  }

  /// 忽略指定的废纸篓应用卸载残留提议并在弹窗指向该提议时立即同步关闭。
  public func dismissLeftoverOffer(_ offer: TrashAppLeftoverOffer) async {
    await daemonCoordinator?.dismissTrashAppLeftoverOffer(id: offer.id)
    syncPendingLeftoverOfferWithDaemon()
  }

  /// 对无响应应用健康告警执行快捷强制退出并同步发布菜单栏反馈横幅。
  public func forceQuitHungAlert(_ alert: HealthAlertEvent) async {
    guard let daemonCoordinator else { return }
    let ok = await daemonCoordinator.forceQuitHungApp(alert: alert)
    if let feedback = daemonCoordinator.lastFeedbackMessage {
      publishFeedback(tone: ok ? .success : .error, message: feedback)
    }
  }

  /// 确认并忽略指定的后台健康告警。
  public func dismissHealthAlert(_ alert: HealthAlertEvent) async {
    await daemonCoordinator?.acknowledgeHealthAlert(id: alert.id)
  }

  /// 取消当前详情页懒加载任务并推进代际号，确保句柄及时释放且旧结果不回写。
  func cancelDetailFetch() {
    detailFetchGeneration &+= 1
    detailFetchTask?.cancel()
    detailFetchTask = nil
    isLoadingProcesses = false
  }

  /// 设置或替换顶部结果反馈横幅的内部便捷入口。
  func publishFeedback(tone: MenuBarFeedbackTone, message: String) {
    feedbackBanner = MenuBarFeedbackBanner(tone: tone, message: message)
  }

  /// 更新释放内存互斥锁状态。
  func setRamFreeing(_ freeing: Bool) {
    isFreeingRam = freeing
  }

  /// 更新废纸篓确认快照与清倒中互斥锁状态。
  func setTrashState(confirmation: MenuBarTrashConfirmation?, emptying: Bool) {
    pendingTrashConfirmation = confirmation
    isEmptyingTrash = emptying
  }

  /// 记录全成功清倒废纸篓后的即时归零时间戳以遮蔽底层 15 秒旧缓存。
  func markTrashEmptiedNow() {
    postEmptyTrashClearedAt = nowProvider()
  }

  /// 标记指定外置卷进入或退出忙碌互斥锁，防止同时执行清理与弹出。
  func setVolumeBusy(_ volumePath: String, busy: Bool) {
    if busy {
      busyVolumePaths.insert(volumePath)
    } else {
      busyVolumePaths.remove(volumePath)
    }
  }

  /// 写入或移除指定外置卷的隐藏服务文件只读预检缓存。
  func setExternalVolumePreview(_ preview: ExternalVolumeCleanupPreview?, for volumePath: String) {
    externalVolumePreviews[volumePath] = preview
  }

  /// 在指定代际号保护下执行进程采样并写回前五高负载进程列表，防止乱序完成覆盖最新视图。
  private func executeProcessLoad(generation: UInt64) async {
    guard detailFetchGeneration == generation, !Task.isCancelled else { return }
    isLoadingProcesses = true
    processLoadError = nil
    defer {
      if detailFetchGeneration == generation {
        isLoadingProcesses = false
      }
    }
    let engine = self.engine

    do {
      let procSnapshot = try await engine.sampleRunningProcesses()
      guard detailFetchGeneration == generation, !Task.isCancelled else { return }
      let mapped = procSnapshot.processes.map { sample in
        TopConsumerEntry(
          pid: sample.pid,
          name: sample.name,
          cpuPercent: Float(sample.cpuPercentTenths) / 10.0,
          memoryBytes: sample.memoryBytes
        )
      }
      topMemoryProcesses = Array(
        mapped.sorted {
          if $0.memoryBytes != $1.memoryBytes { return $0.memoryBytes > $1.memoryBytes }
          return $0.pid < $1.pid
        }.prefix(Self.topProcessLimit)
      )
      topCpuProcesses = Array(
        mapped.sorted {
          if $0.cpuPercent != $1.cpuPercent { return $0.cpuPercent > $1.cpuPercent }
          return $0.pid < $1.pid
        }.prefix(Self.topProcessLimit)
      )
    } catch {
      guard detailFetchGeneration == generation, !Task.isCancelled else { return }
      processLoadError = error.localizedDescription
    }
  }

  /// 在指定代际号保护下执行 TCC 权限审计与隐私扫描汇总，防止旧请求覆写最新摘要。
  private func executeProtectionLoad(generation: UInt64) async {
    guard protectionGeneration == generation, !Task.isCancelled else { return }
    isLoadingProtection = true
    defer {
      if protectionGeneration == generation {
        isLoadingProtection = false
      }
    }
    let engine = self.engine

    async let tccReport = engine.auditGlobalTccPermissions()
    async let privacyReport: PrivacyScanReport? = try? engine.scanPrivacyTraces(operationID: nil)
    async let malwareStatusResult: MalwareStatusOverview? = Task.detached(priority: .utility) {
      try? engine.malwareStatus()
    }.value
    let resolvedTcc = await tccReport
    let resolvedPrivacy = await privacyReport
    let resolvedMalware = await malwareStatusResult

    guard protectionGeneration == generation, !Task.isCancelled else { return }
    protectionSummaryNeedsRefresh = false
    let threatDbConfigured =
      resolvedMalware.map { $0.ruleDb.ruleCount > 0 || $0.ruleDb.hashCount > 0 } ?? false
    protectionSummary = MenuBarProtectionSummary(
      totalAllowedGrants: resolvedTcc.totalAllowedCount,
      highRiskAppCount: resolvedTcc.highRiskAppCount,
      orphanGrantCount: resolvedTcc.orphanGrantCount,
      isPartiallyRestricted: resolvedTcc.isPartiallyRestricted,
      privacyTraceCount: resolvedPrivacy?.totalItemCount ?? 0,
      privacyTraceBytes: resolvedPrivacy?.totalSizeBytes ?? 0,
      isThreatDatabaseConfigured: threatDbConfigured,
      malwareThreatCount: Int(resolvedMalware?.lastThreatCount ?? 0),
      malwareRuleDbVersion: resolvedMalware?.ruleDb.version ?? 0,
      isLoaded: true
    )
  }

  /// 启动带代际隔离的异步进程采样任务。
  private func startProcessRefresh() {
    cancelDetailFetch()
    let generation = detailFetchGeneration
    detailFetchTask = Task { [weak self] in
      await self?.executeProcessLoad(generation: generation)
    }
  }

  /// 启动带代际隔离的异步安全与隐私摘要加载任务。
  func startProtectionRefresh() {
    protectionGeneration &+= 1
    protectionTask?.cancel()
    let generation = protectionGeneration
    protectionTask = Task { [weak self] in
      await self?.executeProtectionLoad(generation: generation)
    }
  }

  /// 为当前已挂载外置物理卷预检 .DS_Store 与 ._* 数量与空间占用（响应取消以防阻塞弹出）。
  private func startExternalVolumePreviews() {
    cancelDetailFetch()
    let paths = externalDisks.compactMap(\.mountPath)
    guard !paths.isEmpty else { return }
    let generation = detailFetchGeneration
    detailFetchTask = Task { [weak self] in
      guard let self else { return }
      for path in paths {
        guard !Task.isCancelled, self.detailFetchGeneration == generation else { return }
        if let preview = try? await self.externalVolumeService.previewHiddenServiceFiles(at: path) {
          guard !Task.isCancelled, self.detailFetchGeneration == generation else { return }
          self.externalVolumePreviews[path] = preview
        }
      }
    }
  }

  /// 取消面板关闭时仍在运行的所有瞬态查询任务。
  private func cancelTransientDetailTasks() {
    cancelDetailFetch()
    cancelBrowserCareFetch()
    protectionGeneration &+= 1
    protectionTask?.cancel()
    protectionTask = nil
    isLoadingProtection = false
  }
}
