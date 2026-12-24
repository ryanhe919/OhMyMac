// 管理智能养护五维扫描、安全一键清理执行、历史活动统计、智能建议与应用内通知状态。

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
  private static let defaultActivityLimit: UInt32 = 200  // 单次拉取持久化活动记录的默认上限
  private static let maxNotificationCount = 50  // 应用内通知列表保留的最大条目数

  public let engine: any OhMyMacEngineProtocol
  private let trashExecutor: SmartCareTrashExecutor

  public var report: SmartCareReport?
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
    trashExecutor: @escaping SmartCareTrashExecutor = { path, core in
      try MacOSHostServices.moveToTrash(path: path, validatedBy: core)
    }
  ) {
    self.engine = engine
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
  }

  /// 严格校验单条清理项是否符合智能养护一键安全移入废纸篓执行门槛。
  public static func isSafeForOneClickExecution(_ item: CleanupItem) -> Bool {
    item.risk == .safe
      && item.action == .moveToTrash
      && !item.action.isIrreversibleCLI
      && !item.action.isDestructiveSystemAction
      && item.isSelectable
      && !item.isGroupPrimary
      && item.recommendedSelected
  }

  /// 返回当前报告中严格通过安全门禁且允许一键移入废纸篓的清理条目列表。
  public var safeExecutableItems: [CleanupItem] {
    guard let report, let cleanup = report.cleanupReport else { return [] }
    let allowedIDs = Set(report.safeActionableItemIDs)
    guard !allowedIDs.isEmpty else { return [] }
    return cleanup.items.filter { item in
      allowedIDs.contains(item.id) && Self.isSafeForOneClickExecution(item)
    }
  }

  /// 返回当前允许一键安全释放的预计总字节数。
  public var safeExecutableBytes: UInt64 {
    safeExecutableItems.reduce(0) { $0 &+ $1.sizeBytes }
  }

  /// 返回面向界面展示的五维状态卡片集合（未扫描时提供默认占位态）。
  public var displayCards: [SmartCareCard] {
    if let report, !report.cards.isEmpty {
      return report.cards
    }
    return SmartCareDimension.allCases.map { dimension in
      let status: SmartCareDimensionStatus =
        (dimension == .protect || dimension == .speedUp) ? .plannedSlot : .clean
      return SmartCareCard(
        dimension: dimension,
        status: status,
        headline: status.displayName,
        detail: L10n.tr("smartCare.prescan.hint"),
        targetSection: dimension == .update
          ? "software"
          : (dimension == .clean || dimension == .declutter ? "deep_cleanup" : "smart_care")
      )
    }
  }

  /// 返回当前智能助手建议清单。
  public var recommendations: [SmartCareRecommendation] {
    report?.recommendations ?? []
  }

  /// 返回未读应用内通知条数。
  public var unreadNotificationCount: Int {
    notifications.filter { !$0.isRead }.count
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
    let formatter = DateFormatter()
    formatter.dateFormat = "MM/dd"
    return grouped.keys.sorted().map { day in
      let bucket = grouped[day] ?? (0, 0)
      let label = formatter.string(from: day)
      return ActivityTrendPoint(
        id: "\(Int64(day.timeIntervalSince1970))",
        dayDate: day,
        label: label,
        reclaimedBytes: bucket.bytes,
        eventCount: bucket.count
      )
    }
  }

  /// 启动智能养护五维编排扫描并流式更新扫描进度、报告、健康评分与通知。
  public func runScan(preferencesOverride: SmartCarePreferences? = nil) async {
    guard !isScanning, !isExecutingSafeCleanup else { return }
    let opID = "smart-care-\(UUID().uuidString.prefix(8))"
    activeScanOperationID = opID
    isScanning = true
    lastError = nil
    lastExecutionSummary = nil
    scanProgress = ScanProgressEvent(
      stage: "starting",
      message: L10n.tr("smartCare.status.scanning"),
      completedSteps: 0,
      totalSteps: 5,
      discoveredCount: 0
    )

    do {
      let scanned = try await engine.runSmartCareScan(
        operationID: opID,
        preferences: preferencesOverride
      ) { [weak self] event in
        Task { @MainActor [weak self] in
          self?.scanProgress = event
        }
      }
      report = scanned
      healthScore = scanned.healthScore
      appendScanNotifications(for: scanned)
    } catch {
      lastError = error.localizedDescription
    }

    isScanning = false
    activeScanOperationID = nil
    scanProgress = nil
  }

  /// 取消当前正在运行中的智能养护扫描任务。
  public func cancelScan() {
    guard let opID = activeScanOperationID else { return }
    _ = engine.cancelOperation(operationID: opID)
  }

  /// 仅针对严格通过安全可逆门禁的条目执行一键移入废纸篓清理并持久化写入活动记录。
  public func executeSafeCleanup() async -> SmartCareExecutionSummary {
    guard !isExecutingSafeCleanup, !isScanning, let currentReport = report else {
      return SmartCareExecutionSummary(
        succeededCount: 0, failedCount: 0, freedBytes: 0, outcomes: [])
    }

    let partitioned = partitionSafeCleanupCandidates(from: currentReport)
    guard !partitioned.safeTargets.isEmpty else {
      let blocked = SmartCareExecutionSummary(
        succeededCount: 0,
        failedCount: 0,
        skippedUnsafeCount: partitioned.skippedUnsafeCount,
        freedBytes: 0,
        outcomes: partitioned.skippedOutcomes
      )
      lastExecutionSummary = blocked
      return blocked
    }

    isExecutingSafeCleanup = true
    executionStatusText = L10n.tr("smartCare.exec.preparing", partitioned.safeTargets.count)

    let batch = executeTrashBatch(partitioned.safeTargets)
    let summary = SmartCareExecutionSummary(
      succeededCount: batch.succeededIDs.count,
      failedCount: batch.failedCount,
      skippedUnsafeCount: partitioned.skippedUnsafeCount,
      freedBytes: batch.freedBytes,
      outcomes: partitioned.skippedOutcomes + batch.outcomes
    )

    if !batch.succeededIDs.isEmpty {
      updateLocalReportAfterCleanup(succeededIDs: batch.succeededIDs)
    }
    recordSafeCleanupActivity(summary: summary)
    refreshActivities()
    if let updatedScore = try? engine.macHealthScore() {
      healthScore = updatedScore
    }
    appendNotification(
      SmartCareNotification(
        title: L10n.tr("notifications.cleanDone.title"),
        detail: L10n.tr(
          "notifications.cleanDone.detail",
          summary.succeededCount,
          SmartCareFormatting.formatBytes(summary.freedBytes)
        ),
        category: .cleanupCompleted,
        targetSection: "my_activity"
      )
    )

    lastExecutionSummary = summary
    executionStatusText = nil
    isExecutingSafeCleanup = false
    return summary
  }

  /// 将扫描报告中的待执行条目按安全可逆门禁拆分为可执行列表与跳过记录。
  private func partitionSafeCleanupCandidates(
    from currentReport: SmartCareReport
  ) -> (
    safeTargets: [CleanupItem], skippedUnsafeCount: Int, skippedOutcomes: [CleanupActionOutcome]
  ) {
    let allowedIDs = Set(currentReport.safeActionableItemIDs)
    let candidates = (currentReport.cleanupReport?.items ?? []).filter {
      allowedIDs.contains($0.id)
    }
    var safeTargets: [CleanupItem] = []
    var skippedUnsafeCount = 0
    var skippedOutcomes: [CleanupActionOutcome] = []

    for item in candidates {
      if Self.isSafeForOneClickExecution(item) {
        safeTargets.append(item)
      } else {
        skippedUnsafeCount += 1
        skippedOutcomes.append(
          CleanupActionOutcome(
            itemID: item.id,
            succeeded: false,
            reclaimedBytes: 0,
            message: L10n.tr("smartCare.exec.skippedUnsafe")
          )
        )
      }
    }
    return (safeTargets, skippedUnsafeCount, skippedOutcomes)
  }

  /// 逐项调用废纸篓执行器移除安全目标并汇总成功编号、失败数与释放字节数。
  private func executeTrashBatch(
    _ targets: [CleanupItem]
  ) -> (
    succeededIDs: Set<String>, failedCount: Int, freedBytes: UInt64,
    outcomes: [CleanupActionOutcome]
  ) {
    var succeededIDs: Set<String> = []
    var freedBytes: UInt64 = 0
    var failedCount = 0
    var outcomes: [CleanupActionOutcome] = []

    for item in targets {
      do {
        _ = try trashExecutor(item.targetPath, engine)
        succeededIDs.insert(item.id)
        freedBytes = freedBytes &+ item.sizeBytes
        outcomes.append(
          CleanupActionOutcome(
            itemID: item.id,
            succeeded: true,
            reclaimedBytes: item.sizeBytes,
            message: L10n.tr("cleanup.exec.trashed", item.title)
          )
        )
      } catch {
        failedCount += 1
        outcomes.append(
          CleanupActionOutcome(
            itemID: item.id,
            succeeded: false,
            reclaimedBytes: 0,
            message: L10n.tr("cleanup.exec.trashFailed", item.title, error.localizedDescription)
          )
        )
      }
    }
    return (succeededIDs, failedCount, freedBytes, outcomes)
  }

  /// 从持久化存储重新加载历史活动记录、累计汇总与最新健康评分。
  public func refreshActivities() {
    if let latestSummary = try? engine.activitySummary() {
      activitySummary = latestSummary
    }
    if let latestEvents = try? engine.listActivities(limit: Self.defaultActivityLimit, module: nil)
    {
      activities = latestEvents
    }
    if let latestScore = try? engine.macHealthScore() {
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

  /// 将指定唯一标识的应用内通知标记为已读。
  public func markNotificationRead(id: String) {
    guard let idx = notifications.firstIndex(where: { $0.id == id }) else { return }
    notifications[idx].isRead = true
  }

  /// 将通知中心内全部通知标记为已读状态。
  public func markAllNotificationsRead() {
    for idx in notifications.indices {
      notifications[idx].isRead = true
    }
  }

  /// 清空当前通知中心内的全部通知记录。
  public func clearNotifications() {
    notifications.removeAll()
  }

  /// 追加一条新通知至通知中心顶部并限制最大保留条数。
  public func appendNotification(_ notification: SmartCareNotification) {
    notifications.insert(notification, at: 0)
    if notifications.count > Self.maxNotificationCount {
      notifications.removeLast(notifications.count - Self.maxNotificationCount)
    }
  }

  /// 在安全清理完成后向持久化存储写入智能养护活动历史事件。
  private func recordSafeCleanupActivity(summary: SmartCareExecutionSummary) {
    let status: ActivityStatus
    if summary.failedCount == 0 {
      status = .succeeded
    } else if summary.succeededCount > 0 {
      status = .partial
    } else {
      status = .failed
    }
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .smartCare,
        action: "smart_care_safe_clean",
        title: L10n.tr("smartCare.exec.activityTitle"),
        detail: L10n.tr(
          "smartCare.exec.activityDetail",
          summary.succeededCount,
          summary.failedCount
        ),
        reclaimedBytes: summary.freedBytes,
        itemCount: UInt32(summary.succeededCount),
        status: status
      )
    )
  }

  /// 清理成功后同步裁剪本地缓存报告中已移除的安全条目并重算维度卡片指标。
  private func updateLocalReportAfterCleanup(succeededIDs: Set<String>) {
    guard let current = report else { return }
    let remainingCleanup: CleanupScanReport? = current.cleanupReport.map { cleanup in
      let keptItems = cleanup.items.filter { !succeededIDs.contains($0.id) }
      let totalBytes =
        keptItems
        .filter { $0.isSelectable && !$0.isGroupPrimary }
        .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      let safeBytes =
        keptItems
        .filter { Self.isSafeForOneClickExecution($0) }
        .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      return CleanupScanReport(
        items: keptItems,
        categorySummaries: cleanup.categorySummaries,
        totalReclaimableBytes: totalBytes,
        safeReclaimableBytes: safeBytes,
        scannedProjectRoots: cleanup.scannedProjectRoots,
        scannedDirectories: cleanup.scannedDirectories,
        dockerRuntime: cleanup.dockerRuntime,
        dockerAvailable: cleanup.dockerAvailable,
        warnings: cleanup.warnings,
        durationMs: cleanup.durationMs
      )
    }

    let remainingSafeIDs = current.safeActionableItemIDs.filter { !succeededIDs.contains($0) }
    let removedItems = (current.cleanupReport?.items ?? []).filter { succeededIDs.contains($0.id) }
    let removedClean = removedItems.filter { !Self.isDeclutterCategory($0.category) }
    let removedDeclutter = removedItems.filter { Self.isDeclutterCategory($0.category) }

    let updatedCards = current.cards.map { card -> SmartCareCard in
      if card.dimension == .clean {
        return Self.subtractRemovedItems(removedClean, from: card)
      }
      if card.dimension == .declutter {
        return Self.subtractRemovedItems(removedDeclutter, from: card)
      }
      return card
    }

    let totalReclaimable = updatedCards.reduce(UInt64(0)) { $0 &+ $1.reclaimableBytes }
    let safeReclaimable = updatedCards.reduce(UInt64(0)) { $0 &+ $1.safeReclaimableBytes }
    let totalIssues = updatedCards.reduce(UInt32(0)) { $0 &+ $1.issueCount }

    report = SmartCareReport(
      cards: updatedCards,
      healthScore: current.healthScore,
      totalReclaimableBytes: totalReclaimable,
      safeReclaimableBytes: safeReclaimable,
      totalIssueCount: totalIssues,
      safeActionableItemIDs: remainingSafeIDs,
      cleanupReport: remainingCleanup,
      recommendations: current.recommendations,
      scannedAtEpochSecs: current.scannedAtEpochSecs,
      durationMs: current.durationMs
    )
  }

  /// 将单次扫描结果转化为对应的应用内通知条目。
  private func appendScanNotifications(for report: SmartCareReport) {
    appendNotification(
      SmartCareNotification(
        title: L10n.tr("notifications.scanDone.title"),
        detail: L10n.tr(
          "notifications.scanDone.detail",
          Int(report.healthScore.score),
          Int(report.totalIssueCount),
          SmartCareFormatting.formatBytes(report.totalReclaimableBytes)
        ),
        category: report.healthScore.grade == .needsAttention ? .healthAlert : .scanCompleted,
        targetSection: "smart_care"
      )
    )
    if let updateCard = report.cards.first(where: { $0.dimension == .update }),
      updateCard.issueCount > 0
    {
      appendNotification(
        SmartCareNotification(
          title: L10n.tr("notifications.updatesFound.title", Int(updateCard.issueCount)),
          detail: L10n.tr("notifications.updatesFound.detail"),
          category: .updatesFound,
          targetSection: "software"
        )
      )
    }
  }

  /// 从已有扫描报告派生初始通知条目列表。
  private static func buildInitialNotifications(
    from report: SmartCareReport?
  ) -> [SmartCareNotification] {
    guard let report else { return [] }
    var items: [SmartCareNotification] = [
      SmartCareNotification(
        id: "init:scan:\(report.scannedAtEpochSecs)",
        title: L10n.tr("notifications.scanDone.title"),
        detail: L10n.tr(
          "notifications.scanDone.detail",
          Int(report.healthScore.score),
          Int(report.totalIssueCount),
          SmartCareFormatting.formatBytes(report.totalReclaimableBytes)
        ),
        category: report.healthScore.grade == .needsAttention ? .healthAlert : .scanCompleted,
        createdAt: report.scannedAtEpochSecs > 0
          ? Date(timeIntervalSince1970: TimeInterval(report.scannedAtEpochSecs))
          : Date(),
        isRead: false,
        targetSection: "smart_care"
      )
    ]
    if let updateCard = report.cards.first(where: { $0.dimension == .update }),
      updateCard.issueCount > 0
    {
      items.append(
        SmartCareNotification(
          id: "init:updates:\(report.scannedAtEpochSecs)",
          title: L10n.tr("notifications.updatesFound.title", Int(updateCard.issueCount)),
          detail: L10n.tr("notifications.updatesFound.detail"),
          category: .updatesFound,
          createdAt: Date(timeIntervalSince1970: TimeInterval(max(report.scannedAtEpochSecs, 1))),
          isRead: false,
          targetSection: "software"
        )
      )
    }
    return items
  }

  /// 判断清理分类是否归属杂乱整理维度。
  private static func isDeclutterCategory(_ category: CleanupCategory) -> Bool {
    category == .duplicateFiles
      || category == .largeOldFiles
      || category == .oldInstallers
      || category == .staleProjectArtifacts
  }

  /// 从指定维度卡片中扣除已清理成功的条目计数与字节数。
  private static func subtractRemovedItems(
    _ removed: [CleanupItem],
    from card: SmartCareCard
  ) -> SmartCareCard {
    guard !removed.isEmpty else { return card }
    let removedBytes = removed.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let removedCount = UInt32(removed.count)
    let nextBytes = card.reclaimableBytes >= removedBytes ? card.reclaimableBytes - removedBytes : 0
    let nextSafeBytes =
      card.safeReclaimableBytes >= removedBytes ? card.safeReclaimableBytes - removedBytes : 0
    let nextIssues = card.issueCount >= removedCount ? card.issueCount - removedCount : 0
    let nextSafeCount = card.safeItemCount >= removedCount ? card.safeItemCount - removedCount : 0
    let nextStatus: SmartCareDimensionStatus =
      nextIssues == 0 && card.status == .actionable ? .clean : card.status
    let nextHeadline =
      nextIssues == 0
      ? L10n.tr("smartCare.card.noIssues")
      : SmartCareFormatting.formatBytes(nextBytes)
    return SmartCareCard(
      dimension: card.dimension,
      status: nextStatus,
      headline: nextHeadline,
      detail: card.detail,
      reclaimableBytes: nextBytes,
      safeReclaimableBytes: nextSafeBytes,
      issueCount: nextIssues,
      safeItemCount: nextSafeCount,
      targetSection: card.targetSection
    )
  }
}
