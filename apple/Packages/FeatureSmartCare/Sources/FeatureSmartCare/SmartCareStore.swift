// 管理智能养护五维扫描、安全门禁校验、活动历史统计与主线程可观测状态。

import Foundation
import Observation
import OhMyMacCore

/// 定义移入系统废纸篓的可注入执行器闭包类型以便安全隔离与单元测试。
public typealias SmartCareTrashExecutor =
  @Sendable (
    String, any OhMyMacEngineProtocol
  ) throws -> URL

/// 统筹智能养护总览、我的活动、智能助手建议与通知中心的可观测主线程状态容器。
@MainActor
@Observable
public final class SmartCareStore {
  static let defaultActivityLimit: UInt32 = 200  // 单次拉取持久化活动记录的默认上限
  static let maxNotificationCount = 50  // 应用内通知列表保留的最大条目数

  public let engine: any OhMyMacEngineProtocol
  let mutationBus: WorkspaceMutationBus
  let trashExecutor: SmartCareTrashExecutor
  private var cancelledScanOperationIDs: Set<String> = []
  var liveDimensionSyncTask: Task<Void, Never>?
  var liveDimensionSyncGeneration: UInt64 = 0
  var pendingInvalidateOutdated = false
  var pendingResolvedUpdates: UInt32 = 0
  var inFlightInvalidateOutdated = false
  var inFlightResolvedUpdates: UInt32 = 0
  var hasPendingLiveDimensionSync = false
  var pendingExternalRemovedIDs: Set<String> = []
  var pendingExternalRemovedPaths: Set<String> = []
  var pendingExternalIgnoredTargets: Set<String> = []
  var pendingExternalIgnoredDeclutterTargets: Set<String> = []
  var pendingExternalTrashEmptyVolumes: Set<String> = []
  var pendingExternalTrashEmptyAll = false
  var hasPendingExternalReload = false
  var hasSyncedAuthoritativeSoftwareUpdates = false

  public var report: SmartCareReport? {
    didSet {
      recomputeCachedSafeExecutableState(from: report)
    }
  }
  public private(set) var cachedSafeExecutableItems: [CleanupItem] = []
  public private(set) var cachedSafeExecutableBytes: UInt64 = 0
  public var healthScore: MacHealthScore
  public var isScanning: Bool
  public var activeScanOperationID: String?
  public var scanProgress: ScanProgressEvent?
  public var isExecutingSafeCleanup = false
  public var executionStatusText: String?
  public var lastExecutionSummary: SmartCareExecutionSummary?
  public var lastError: String?

  public var activitySummary: ActivitySummary
  public var activities: [ActivityEvent]
  public var selectedActivityFilter: ActivityModuleFilter = .all

  public var notifications: [SmartCareNotification]
  public var isAssistantPresented = false

  /// 初始化智能养护与我的活动状态容器并按需加载持久化快照和历史记录。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialReport: SmartCareReport? = nil,
    initialHealthScore: MacHealthScore? = nil,
    initialActivities: [ActivityEvent]? = nil,
    initialSummary: ActivitySummary? = nil,
    initialNotifications: [SmartCareNotification]? = nil,
    initialIsScanning: Bool = false,
    autoLoadPersisted: Bool = true,
    mutationBus: WorkspaceMutationBus = .shared,
    trashExecutor: @escaping SmartCareTrashExecutor = { path, core in
      try MacOSHostServices.moveToTrash(path: path, validatedBy: core)
    }
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
    self.trashExecutor = trashExecutor
    self.isScanning = initialIsScanning

    let resolvedReport =
      initialReport ?? (autoLoadPersisted ? (try? engine.lastSmartCareReport()) : nil)
    self.report = resolvedReport
    self.healthScore =
      initialHealthScore
      ?? resolvedReport?.healthScore
      ?? (autoLoadPersisted ? (try? engine.macHealthScore()) : nil)
      ?? MacHealthScore(score: 100, grade: .excellent)

    self.activities =
      initialActivities
      ?? (autoLoadPersisted
        ? ((try? engine.listActivities(limit: Self.defaultActivityLimit, module: nil)) ?? [])
        : [])
    self.activitySummary =
      initialSummary
      ?? (autoLoadPersisted
        ? ((try? engine.activitySummary()) ?? ActivitySummary()) : ActivitySummary())
    self.notifications =
      initialNotifications ?? Self.buildInitialNotifications(from: resolvedReport)
    recomputeCachedSafeExecutableState(from: resolvedReport)
    subscribeToWorkspaceMutations()
  }

  /// 严格校验单条清理项的动作、风险与路径形态是否符合安全一键移入废纸篓门槛。
  public static func isSafeForOneClickExecution(_ item: CleanupItem) -> Bool {
    guard
      item.risk == .safe,
      item.action == .moveToTrash,
      !item.isGroupPrimary,
      item.recommendedSelected
    else {
      return false
    }
    return hasSafeAbsolutePath(item)
  }

  /// 校验条目目标路径是否为无穿越片段且无前后空白的非空绝对文件系统路径。
  private static func hasSafeAbsolutePath(_ item: CleanupItem) -> Bool {
    let trimmed = item.targetPath.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed == item.targetPath, item.isFilesystemPath else {
      return false
    }
    let segments = trimmed.split(separator: "/", omittingEmptySubsequences: false)
    return !segments.contains { $0 == "." || $0 == ".." }
  }

  /// 结合引擎级受保护路径安全防护校验单条清理项是否允许一键安全清理。
  func isEligibleForOneClickCleanup(_ item: CleanupItem) -> Bool {
    guard Self.isSafeForOneClickExecution(item) else { return false }
    return (try? engine.validateRemovablePath(item.targetPath)) == true
  }

  /// 返回已物化缓存的允许一键移入废纸篓的清理条目列表，视图渲染期零同步 FFI 调用。
  public var safeExecutableItems: [CleanupItem] {
    cachedSafeExecutableItems
  }

  /// 返回已物化缓存的允许一键安全释放的预计总字节数。
  public var safeExecutableBytes: UInt64 {
    cachedSafeExecutableBytes
  }

  /// 在报告赋值或裁剪后一次性物化通过路径与策略双门禁的一键安全清理条目及体积缓存。
  private func recomputeCachedSafeExecutableState(from nextReport: SmartCareReport?) {
    guard let nextReport, let cleanup = nextReport.cleanupReport else {
      cachedSafeExecutableItems = []
      cachedSafeExecutableBytes = 0
      return
    }
    let allowedIDs = Set(nextReport.safeActionableItemIDs)
    guard !allowedIDs.isEmpty else {
      cachedSafeExecutableItems = []
      cachedSafeExecutableBytes = 0
      return
    }
    let eligible = cleanup.items.filter { item in
      allowedIDs.contains(item.id) && isEligibleForOneClickCleanup(item)
    }
    cachedSafeExecutableItems = eligible
    cachedSafeExecutableBytes = eligible.reduce(0) { $0 &+ $1.sizeBytes }
  }

  /// 返回面向界面展示的五维状态卡片集合（未扫描时提供默认占位态）。
  public var displayCards: [SmartCareCard] {
    if let report, !report.cards.isEmpty {
      return report.cards
    }
    return SmartCareDimension.allCases.map { dimension in
      SmartCareCard(
        dimension: dimension,
        status: .clean,
        headline: SmartCareDimensionStatus.clean.displayName,
        detail: L10n.tr("smartCare.prescan.hint"),
        targetSection: dimension.targetSection
      )
    }
  }

  /// 返回当前智能助手建议清单。
  public var recommendations: [SmartCareRecommendation] {
    report?.recommendations ?? []
  }

  /// 返回按当前模块筛选条件过滤后的操作历史记录列表。
  public var filteredActivities: [ActivityEvent] {
    guard let required = selectedActivityFilter.activityModule else {
      return activities
    }
    return activities.filter { $0.module == required }
  }

  /// 将历史操作记录按本地日历日期聚合为时间升序的释放空间趋势数据点。
  public var activityTrendPoints: [ActivityTrendPoint] {
    let calendar = Calendar.current
    var grouped: [Date: (bytes: UInt64, count: Int)] = [:]
    for event in activities where event.reclaimedBytes > 0 {
      let date = Date(timeIntervalSince1970: TimeInterval(event.createdAtEpochSecs))
      let dayStart = calendar.startOfDay(for: date)
      let current = grouped[dayStart] ?? (0, 0)
      grouped[dayStart] = (current.bytes &+ event.reclaimedBytes, current.count + 1)
    }
    return grouped.keys.sorted().map { day in
      let bucket = grouped[day] ?? (0, 0)
      return ActivityTrendPoint(
        id: "\(Int64(day.timeIntervalSince1970))",
        dayDate: day,
        label: SmartCareFormatting.formatShortDay(day),
        reclaimedBytes: bucket.bytes,
        eventCount: bucket.count
      )
    }
  }

  /// 启动智能养护五维编排扫描并受控同步有序进度、取消语义、报告与健康评分。
  public func runScan(preferencesOverride: SmartCarePreferences? = nil) async {
    guard !isScanning, !isExecutingSafeCleanup else { return }
    let opID = "smart-care-\(UUID().uuidString.prefix(8))"
    activeScanOperationID = opID
    isScanning = true
    hasSyncedAuthoritativeSoftwareUpdates = false
    lastError = nil
    lastExecutionSummary = nil
    cancelledScanOperationIDs.remove(opID)
    scanProgress = ScanProgressEvent(
      stage: "starting",
      message: L10n.tr("smartCare.status.scanning"),
      completedSteps: 0,
      totalSteps: 5,
      discoveredCount: 0
    )

    defer {
      if activeScanOperationID == opID {
        isScanning = false
        activeScanOperationID = nil
        scanProgress = nil
      }
      cancelledScanOperationIDs.remove(opID)
      flushPendingExternalMutations()
    }

    do {
      let coreEngine = engine
      let scanned = try await withTaskCancellationHandler {
        try await coreEngine.runSmartCareScan(
          operationID: opID,
          preferences: preferencesOverride
        ) { [weak self] event in
          Task { @MainActor [weak self] in
            self?.applyScanProgress(event, for: opID)
          }
        }
      } onCancel: {
        _ = coreEngine.cancelOperation(operationID: opID)
      }
      guard !Task.isCancelled, !cancelledScanOperationIDs.contains(opID) else {
        return
      }
      report = scanned
      healthScore = scanned.healthScore
      hasPendingExternalReload = false
      appendScanNotifications(for: scanned)
    } catch {
      if Task.isCancelled || cancelledScanOperationIDs.contains(opID) || error is CancellationError
      {
        return
      }
      lastError = error.localizedDescription
    }
  }

  /// 主动取消当前正在运行的智能养护扫描并标记为预期取消，不展示失败错误横幅。
  public func cancelScan() {
    guard let opID = activeScanOperationID else { return }
    cancelledScanOperationIDs.insert(opID)
    _ = engine.cancelOperation(operationID: opID)
  }

  /// 仅在操作编号匹配且进度步数单调递增时刷新当前扫描进度事件。
  private func applyScanProgress(_ event: ScanProgressEvent, for opID: String) {
    guard isScanning, activeScanOperationID == opID else { return }
    let currentSteps = scanProgress?.completedSteps ?? 0
    guard event.completedSteps >= currentSteps else { return }
    scanProgress = event
  }

  /// 从持久化存储重新加载历史活动记录、累计汇总并按需刷新健康评分。
  public func refreshActivities(refreshHealthScore: Bool = true) {
    if let latestSummary = try? engine.activitySummary() {
      activitySummary = latestSummary
    }
    if let latestEvents = try? engine.listActivities(limit: Self.defaultActivityLimit, module: nil)
    {
      activities = latestEvents
    }
    if refreshHealthScore, let latestScore = try? engine.macHealthScore() {
      healthScore = latestScore
    }
  }

  /// 清空全部持久化活动历史记录并同步刷新统计视图。
  public func clearActivityHistory() {
    do {
      _ = try engine.clearActivities()
      refreshActivities()
      lastError = nil
    } catch {
      lastError = error.localizedDescription
    }
  }

  /// 关闭当前展示的安全清理结果提示横幅。
  public func dismissExecutionSummary() {
    lastExecutionSummary = nil
  }
}
