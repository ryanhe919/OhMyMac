// 管理深度清理模块的扫描状态、筛选排序、勾选保护、配置持久化与清理执行流程。

import Foundation
import Observation
import OhMyMacCore

/// 协调深度清理页面的全部状态数据、用户选择与引擎交互。
@MainActor
@Observable
public final class CleanupStore {
  public private(set) var config: CleanupConfig
  public private(set) var report: CleanupScanReport?
  public private(set) var selectedIDs: Set<String> = []
  public private(set) var isScanning = false
  public private(set) var progress: ScanProgressEvent?
  public private(set) var lastError: String?
  public private(set) var isExecutingCleanup = false
  public private(set) var executionStatusText: String?
  public private(set) var lastExecutionSummary: CleanupExecutionSummary?
  public private(set) var selectionGuardNotice: String?
  public private(set) var warningsDismissed = false

  public var selectedFilter: CleanupFilter = .all
  public var sortOrder: CleanupSortOrder = .sizeDescending
  public var searchText = ""
  public var showProtectedAndAdvisory = true
  public var selectedItemID: CleanupItem.ID?

  private let engine: any OhMyMacEngineProtocol

  /// 使用引擎实例与可选初始状态构建深度清理状态管理器。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialConfig: CleanupConfig? = nil,
    initialReport: CleanupScanReport? = nil,
    initialIsScanning: Bool = false,
    initialProgress: ScanProgressEvent? = nil,
    initialError: String? = nil,
    initialFilter: CleanupFilter = .all,
    initialSelection: CleanupItem.ID? = nil
  ) {
    self.engine = engine
    self.config = initialConfig ?? engine.cleanupConfig()
    let resolvedReport = initialReport ?? engine.cachedCleanupReport()
    self.report = resolvedReport
    self.isScanning = initialIsScanning
    self.progress = initialProgress
    self.lastError = initialError
    self.selectedFilter = initialFilter
    self.selectedItemID = initialSelection

    if let resolvedReport {
      self.selectedIDs = Self.defaultSelection(for: resolvedReport.items)
    }
  }

  public var allItems: [CleanupItem] {
    report?.items ?? []
  }

  public var filteredItems: [CleanupItem] {
    let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)

    let filtered = allItems.filter { item in
      if !showProtectedAndAdvisory && !item.isSelectable {
        return false
      }

      switch selectedFilter {
      case .all:
        break
      case .category(let cat):
        guard item.category == cat else { return false }
      }

      guard !query.isEmpty else { return true }
      return item.title.localizedCaseInsensitiveContains(query)
        || item.targetPath.localizedCaseInsensitiveContains(query)
        || item.subcategory.localizedCaseInsensitiveContains(query)
        || item.reason.localizedCaseInsensitiveContains(query)
        || (item.groupTitle?.localizedCaseInsensitiveContains(query) ?? false)
    }

    switch sortOrder {
    case .sizeDescending:
      return filtered.sorted { lhs, rhs in
        if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
        if lhs.groupID != rhs.groupID { return (lhs.groupID ?? "") < (rhs.groupID ?? "") }
        if lhs.isGroupPrimary != rhs.isGroupPrimary {
          return lhs.isGroupPrimary && !rhs.isGroupPrimary
        }
        return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
      }
    case .inactiveDaysDescending:
      return filtered.sorted { lhs, rhs in
        let ld = lhs.inactiveDays ?? 0
        let rd = rhs.inactiveDays ?? 0
        if ld != rd { return ld > rd }
        return lhs.sizeBytes > rhs.sizeBytes
      }
    case .riskThenSize:
      return filtered.sorted { lhs, rhs in
        let lr = riskRank(lhs.risk)
        let rr = riskRank(rhs.risk)
        if lr != rr { return lr < rr }
        return lhs.sizeBytes > rhs.sizeBytes
      }
    case .nameAscending:
      return filtered.sorted {
        $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending
      }
    }
  }

  public var selectedItem: CleanupItem? {
    guard let selectedItemID else { return nil }
    return allItems.first(where: { $0.id == selectedItemID })
  }

  public var selectedItems: [CleanupItem] {
    allItems.filter { selectedIDs.contains($0.id) && $0.isSelectable }
  }

  public var selectedTrashItems: [CleanupItem] {
    selectedItems.filter { $0.action == .moveToTrash }
  }

  public var selectedIrreversibleCLIItems: [CleanupItem] {
    selectedItems.filter { $0.action.requiresIrreversibleConfirmation }
  }

  public var requiresIrreversibleConfirmation: Bool {
    !selectedIrreversibleCLIItems.isEmpty
  }

  public var hasSelectedDestructiveSystemActions: Bool {
    selectedItems.contains { $0.action.isDestructiveSystemAction }
  }

  public var selectedCount: Int {
    selectedItems.count
  }

  public var selectedBytes: UInt64 {
    selectedItems.reduce(0) { $0 + $1.sizeBytes }
  }

  public var totalReclaimableBytes: UInt64 {
    report?.totalReclaimableBytes ?? 0
  }

  public var visibleWarnings: [String] {
    warningsDismissed ? [] : (report?.warnings ?? [])
  }

  /// 查询指定清理分类对应的汇总统计信息。
  public func summary(for category: CleanupCategory) -> CategorySummary? {
    report?.categorySummaries.first(where: { $0.category == category })
  }

  /// 累计多个清理分类下的可释放空间总字节数。
  public func bytes(for categories: [CleanupCategory]) -> UInt64 {
    categories.reduce(0) { acc, cat in
      acc + (summary(for: cat)?.reclaimableBytes ?? 0)
    }
  }

  /// 累计多个清理分类下的候选条目总数。
  public func itemCount(for categories: [CleanupCategory]) -> Int {
    categories.reduce(0) { acc, cat in
      acc + Int(summary(for: cat)?.itemCount ?? 0)
    }
  }

  /// 返回与指定条目同属一个重复或版本分组的全部条目。
  public func siblings(for item: CleanupItem) -> [CleanupItem] {
    guard let groupID = item.groupID else { return [] }
    return allItems.filter { $0.groupID == groupID }
  }

  /// 校验条目是否允许勾选并保障重复文件组至少保留一份未选副本。
  public func canSelect(_ item: CleanupItem) -> Bool {
    guard item.isSelectable else { return false }
    if selectedIDs.contains(item.id) { return true }

    if item.category == .duplicateFiles, let groupID = item.groupID {
      let groupMembers = allItems.filter { $0.groupID == groupID }
      if groupMembers.count >= 2 {
        let remainingUnselectedAfterSelect = groupMembers.filter {
          $0.id != item.id && !selectedIDs.contains($0.id)
        }
        if remainingUnselectedAfterSelect.isEmpty {
          return false
        }
      }
    }
    return true
  }

  /// 切换指定清理条目的勾选状态并在触发保留规则时更新提示信息。
  public func toggleSelection(for item: CleanupItem) {
    selectionGuardNotice = nil
    guard item.isSelectable else { return }

    if selectedIDs.contains(item.id) {
      selectedIDs.remove(item.id)
    } else if canSelect(item) {
      selectedIDs.insert(item.id)
    } else {
      selectionGuardNotice = L10n.tr("cleanup.guard.keepOne")
    }
  }

  /// 勾选当前筛选结果中所有可安全清理且非主保留项的条目。
  public func selectAllSafeInCurrentFilter() {
    selectionGuardNotice = nil
    for item in filteredItems where item.risk == .safe && !item.isGroupPrimary && item.isSelectable
    {
      if canSelect(item) {
        selectedIDs.insert(item.id)
      }
    }
  }

  /// 取消当前筛选结果中全部条目的勾选状态。
  public func clearSelectionInCurrentFilter() {
    selectionGuardNotice = nil
    let visibleIDs = Set(filteredItems.map(\.id))
    selectedIDs.subtract(visibleIDs)
  }

  /// 重置搜索关键字、分类筛选与受保护条目显示开关。
  public func clearFilters() {
    searchText = ""
    selectedFilter = .all
    showProtectedAndAdvisory = true
  }

  /// 关闭最近一次批量清理执行的完成横幅。
  public func dismissExecutionSummary() {
    lastExecutionSummary = nil
  }

  /// 关闭重复文件保留保护提示横幅。
  public func dismissGuardNotice() {
    selectionGuardNotice = nil
  }

  /// 关闭当前扫描报告中的权限或环境提示横幅。
  public func dismissWarnings() {
    warningsDismissed = true
  }

  /// 触发深度清理异步扫描并实时更新进度与结果报告。
  public func scan() async {
    guard !isScanning && !isExecutingCleanup else { return }
    isScanning = true
    lastError = nil
    selectionGuardNotice = nil
    progress = ScanProgressEvent(
      stage: "init",
      message: L10n.tr("cleanup.progress.init"),
      completedSteps: 0,
      totalSteps: UInt32(max(config.enabledCategories.count + 1, 1)),
      discoveredCount: UInt32(allItems.count)
    )

    do {
      let nextReport = try await engine.scanDeepCleanup(config: config) { [weak self] event in
        Task { @MainActor in
          self?.progress = event
        }
      }
      self.report = nextReport
      self.warningsDismissed = false
      self.selectedIDs = Self.defaultSelection(for: nextReport.items)
      if let currentID = selectedItemID,
        !nextReport.items.contains(where: { $0.id == currentID })
      {
        self.selectedItemID = nil
      }
    } catch {
      self.lastError = error.localizedDescription
    }

    isScanning = false
  }

  /// 持久化更新后的清理规则配置。
  public func saveConfig(_ next: CleanupConfig) {
    do {
      let saved = try engine.saveCleanupConfig(next)
      self.config = saved
      self.lastError = nil
    } catch {
      self.lastError = L10n.tr("cleanup.error.saveConfig", error.localizedDescription)
    }
  }

  /// 将清理配置恢复为默认规则并持久化保存。
  public func resetDefaultConfig() {
    saveConfig(CleanupConfig())
  }

  /// 将指定条目加入永久忽略名单并从当前报告中移除。
  public func ignoreItem(_ item: CleanupItem) {
    let key =
      (item.action == .advisoryOnly || !item.isFilesystemPath)
      ? item.resourceID
      : item.targetPath
    do {
      let updated = try engine.addCleanupIgnoredPath(key)
      self.config = updated
      removeItemsFromLocalReport(ids: [item.id])
      if selectedItemID == item.id {
        selectedItemID = nil
      }
    } catch {
      self.lastError = L10n.tr("cleanup.error.ignore", error.localizedDescription)
    }
  }

  /// 校验给定待清理条目在当前二次确认状态下是否允许进入执行流程。
  public func canExecute(items: [CleanupItem], confirmedIrreversible: Bool) -> Bool {
    guard !items.isEmpty else { return false }
    let needsConfirm = items.contains { $0.action.requiresIrreversibleConfirmation }
    return !needsConfirm || confirmedIrreversible
  }

  /// 依次执行全部已勾选条目的清理操作并返回执行汇总结果。
  public func executeSelectedCleanup(
    confirmedIrreversible: Bool = false
  ) async -> CleanupExecutionSummary {
    let targets = selectedItems
    guard !targets.isEmpty, !isExecutingCleanup else {
      return CleanupExecutionSummary(succeededCount: 0, failedCount: 0, freedBytes: 0, outcomes: [])
    }

    guard canExecute(items: targets, confirmedIrreversible: confirmedIrreversible) else {
      return buildUnconfirmedBlockSummary(for: targets)
    }

    isExecutingCleanup = true
    executionStatusText = L10n.tr("cleanup.exec.preparing", targets.count)
    var outcomes: [CleanupActionOutcome] = []
    var succeededIDs: Set<String> = []
    var freedBytes: UInt64 = 0

    for (idx, item) in targets.enumerated() {
      executionStatusText = L10n.tr("cleanup.exec.item", idx + 1, targets.count, item.title)

      if item.action == .moveToTrash {
        let outcome = executeTrashItem(item)
        if outcome.succeeded {
          succeededIDs.insert(item.id)
          freedBytes += item.sizeBytes
        }
        outcomes.append(outcome)
      } else if item.action.isIrreversibleCLI {
        let outcome = await executeCLIItem(item)
        if outcome.succeeded {
          succeededIDs.insert(item.id)
          freedBytes += outcome.reclaimedBytes
        } else if outcome.reclaimedBytes > 0 {
          freedBytes += outcome.reclaimedBytes
        }
        outcomes.append(outcome)
      }
    }

    if !succeededIDs.isEmpty {
      removeItemsFromLocalReport(ids: succeededIDs)
    }

    let summary = CleanupExecutionSummary(
      succeededCount: succeededIDs.count,
      failedCount: outcomes.count - succeededIDs.count,
      freedBytes: freedBytes,
      outcomes: outcomes
    )
    recordCleanupActivity(targets: targets, summary: summary)
    self.lastExecutionSummary = summary
    self.executionStatusText = nil
    self.isExecutingCleanup = false
    return summary
  }

  /// 为未完成二次确认的不可逆清理请求构造拦截结果并更新界面提示。
  private func buildUnconfirmedBlockSummary(
    for targets: [CleanupItem]
  ) -> CleanupExecutionSummary {
    let message = L10n.tr("cleanup.guard.confirmationRequired")
    let blockedOutcomes =
      targets
      .filter { $0.action.requiresIrreversibleConfirmation }
      .map { item in
        CleanupActionOutcome(
          itemID: item.id,
          succeeded: false,
          reclaimedBytes: 0,
          message: message
        )
      }
    self.selectionGuardNotice = message
    return CleanupExecutionSummary(
      succeededCount: 0,
      failedCount: blockedOutcomes.count,
      freedBytes: 0,
      outcomes: blockedOutcomes
    )
  }

  /// 将本次深度清理执行结果写入持久化活动历史。
  private func recordCleanupActivity(
    targets: [CleanupItem],
    summary: CleanupExecutionSummary
  ) {
    let status: ActivityStatus
    if summary.failedCount == 0 {
      status = .succeeded
    } else if summary.succeededCount > 0 {
      status = .partial
    } else {
      status = .failed
    }
    let metadata = resolveActivityMetadata(for: targets)
    let detail = L10n.tr(
      "cleanup.confirm.resultCounts",
      summary.succeededCount,
      summary.failedCount
    )
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .cleanup,
        action: metadata.action,
        title: metadata.title,
        detail: detail,
        reclaimedBytes: summary.freedBytes,
        itemCount: UInt32(summary.succeededCount),
        status: status
      )
    )
  }

  /// 根据本次清理目标类型推导语义化的活动记录动作标识与标题。
  private func resolveActivityMetadata(for targets: [CleanupItem]) -> (
    action: String, title: String
  ) {
    if targets.allSatisfy({ $0.action == .emptyTrashVolume }) {
      return ("empty_trash_volume", L10n.tr("cleanup.activity.emptyTrash"))
    }
    if targets.allSatisfy({ $0.action == .timeMachineThinSnapshots }) {
      return ("timemachine_thin", L10n.tr("cleanup.activity.timemachine"))
    }
    if targets.allSatisfy({ $0.id.hasPrefix("mail:") }) {
      return ("mail_attachments_cleanup", L10n.tr("cleanup.activity.mailAttachments"))
    }
    return ("deep_cleanup", L10n.tr("cleanup.title"))
  }

  /// 将单个文件系统清理条目移入废纸篓并返回执行结果。
  private func executeTrashItem(_ item: CleanupItem) -> CleanupActionOutcome {
    do {
      _ = try MacOSHostServices.moveToTrash(path: item.targetPath, validatedBy: engine)
      return CleanupActionOutcome(
        itemID: item.id,
        succeeded: true,
        reclaimedBytes: item.sizeBytes,
        message: L10n.tr("cleanup.exec.trashed", item.title)
      )
    } catch {
      return CleanupActionOutcome(
        itemID: item.id,
        succeeded: false,
        reclaimedBytes: 0,
        message: L10n.tr("cleanup.exec.trashFailed", item.title, error.localizedDescription)
      )
    }
  }

  /// 通过引擎执行单个命令行清理动作并返回归一化结果。
  private func executeCLIItem(_ item: CleanupItem) async -> CleanupActionOutcome {
    let req = CleanupActionRequest(
      itemID: item.id,
      action: item.action,
      resourceID: item.resourceID,
      targetPath: item.targetPath
    )
    let outcome = await engine.executeCleanupAction(req)
    guard outcome.succeeded else { return outcome }
    let reclaimed = max(outcome.reclaimedBytes, item.sizeBytes)
    return CleanupActionOutcome(
      itemID: item.id,
      succeeded: true,
      reclaimedBytes: reclaimed,
      message: outcome.message
    )
  }

  /// 从本地报告中剔除已处理条目并重新聚合分类统计。
  private func removeItemsFromLocalReport(ids: Set<String>) {
    selectedIDs.subtract(ids)
    if let currentID = selectedItemID, ids.contains(currentID) {
      selectedItemID = nil
    }
    guard let current = report else { return }

    let filtered = current.items.filter { !ids.contains($0.id) }
    let remaining = pruneSingletonGroupPrimaries(from: filtered)
    let aggregated = rebuildCategorySummaries(
      from: remaining,
      previousSummaries: current.categorySummaries
    )

    self.report = CleanupScanReport(
      items: remaining,
      categorySummaries: aggregated.summaries,
      totalReclaimableBytes: aggregated.totalReclaimable,
      safeReclaimableBytes: aggregated.safeReclaimable,
      scannedProjectRoots: current.scannedProjectRoots,
      scannedDirectories: current.scannedDirectories,
      dockerRuntime: current.dockerRuntime,
      dockerAvailable: current.dockerAvailable,
      warnings: current.warnings,
      durationMs: current.durationMs
    )
  }

  /// 移除仅剩单份主副本的重复文件或旧安装包分组条目。
  private func pruneSingletonGroupPrimaries(from items: [CleanupItem]) -> [CleanupItem] {
    var groupCounts: [String: Int] = [:]
    for item in items where (item.category == .duplicateFiles || item.category == .oldInstallers) {
      if let gid = item.groupID {
        groupCounts[gid, default: 0] += 1
      }
    }
    return items.filter { item in
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID
      else {
        return true
      }
      return !((groupCounts[gid] ?? 0) <= 1 && item.isGroupPrimary)
    }
  }

  /// 根据剩余条目重新汇总各分类统计及全局可释放空间。
  private func rebuildCategorySummaries(
    from remaining: [CleanupItem],
    previousSummaries: [CategorySummary]
  ) -> (summaries: [CategorySummary], totalReclaimable: UInt64, safeReclaimable: UInt64) {
    var totalReclaimable: UInt64 = 0
    var safeReclaimable: UInt64 = 0
    var summaries: [CategorySummary] = []

    for cat in CleanupCategory.allCases {
      let oldNote = previousSummaries.first(where: { $0.category == cat })?.statusNote
      var count: UInt32 = 0
      var bytes: UInt64 = 0
      var protectedCount: UInt32 = 0

      for item in remaining where item.category == cat {
        count += 1
        if !item.isSelectable {
          protectedCount += 1
          continue
        }
        if item.isGroupPrimary { continue }
        bytes += item.sizeBytes
        if item.recommendedSelected {
          safeReclaimable += item.sizeBytes
        }
      }
      totalReclaimable += bytes
      summaries.append(
        CategorySummary(
          category: cat,
          itemCount: count,
          reclaimableBytes: bytes,
          protectedCount: protectedCount,
          statusNote: oldNote
        )
      )
    }

    return (summaries, totalReclaimable, safeReclaimable)
  }

  /// 提取扫描结果中推荐默认勾选的安全清理条目集合。
  private static func defaultSelection(for items: [CleanupItem]) -> Set<String> {
    Set(
      items
        .filter { $0.recommendedSelected && $0.isSelectable && !$0.isGroupPrimary }
        .map(\.id)
    )
  }

  /// 将清理风险等级映射为排序优先级数值。
  private func riskRank(_ risk: CleanupRiskLevel) -> Int {
    switch risk {
    case .safe: 0
    case .reviewRequired: 1
    case .protected: 2
    }
  }
}
