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
  public internal(set) var isExecutingCleanup = false
  public internal(set) var executionStatusText: String?
  public internal(set) var lastExecutionSummary: CleanupExecutionSummary?
  public internal(set) var selectionGuardNotice: String?
  public private(set) var warningsDismissed = false
  public private(set) var hasPendingBackgroundScan = false

  public var selectedFilter: CleanupFilter = .all
  public var sortOrder: CleanupSortOrder = .sizeDescending
  public var searchText = ""
  public var showProtectedAndAdvisory = true
  public var selectedItemID: CleanupItem.ID?

  let engine: any OhMyMacEngineProtocol
  let mutationBus: WorkspaceMutationBus
  private var hasCustomSelection = false

  /// 使用引擎实例与可选初始状态构建深度清理状态管理器。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialConfig: CleanupConfig? = nil,
    initialReport: CleanupScanReport? = nil,
    initialIsScanning: Bool = false,
    initialProgress: ScanProgressEvent? = nil,
    initialError: String? = nil,
    initialFilter: CleanupFilter = .all,
    initialSelection: CleanupItem.ID? = nil,
    mutationBus: WorkspaceMutationBus = .shared
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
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
    subscribeToWorkspaceMutations()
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

  public var hasSelectedBinarySlimmingActions: Bool {
    selectedItems.contains { $0.action.isBinarySlimmingAction }
  }

  public var hasSelectedTrashOrSnapshotActions: Bool {
    selectedItems.contains {
      $0.action == .emptyTrashVolume || $0.action == .timeMachineThinSnapshots
    }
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
      hasCustomSelection = true
    } else if canSelect(item) {
      selectedIDs.insert(item.id)
      hasCustomSelection = true
    } else {
      selectionGuardNotice = L10n.tr("cleanup.guard.keepOne")
    }
  }

  /// 勾选当前筛选结果中所有可安全清理且非主保留项的条目。
  public func selectAllSafeInCurrentFilter() {
    selectionGuardNotice = nil
    for item in filteredItems
    where item.risk == .safe
      && !item.isGroupPrimary
      && item.isSelectable
      && !item.action.isDestructiveSystemAction
    {
      if canSelect(item) {
        selectedIDs.insert(item.id)
      }
    }
  }

  /// 依据 AI 判定为安全的条目集合在遵循本地保护、主副本锁定与不可逆 CLI 守卫的前提下补充勾选。
  @discardableResult
  public func applyAISafeSelection(safeIDs: Set<String>) -> Int {
    selectionGuardNotice = nil
    var addedCount = 0
    for item in filteredItems
    where safeIDs.contains(item.id)
      && item.risk != .protected
      && !item.isGroupPrimary
      && item.isSelectable
      && !item.action.isIrreversibleCLI
    {
      if !selectedIDs.contains(item.id) && canSelect(item) {
        selectedIDs.insert(item.id)
        addedCount += 1
      }
    }
    return addedCount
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

  /// 从引擎缓存或传入的智能养护清理报告同步本地深度清理展示数据。
  public func reloadCachedReport(fallbackReport: CleanupScanReport? = nil) {
    guard !isScanning, !isExecutingCleanup else { return }
    guard let latest = engine.cachedCleanupReport() ?? fallbackReport else { return }
    hasPendingBackgroundScan = false
    guard latest != report else { return }
    report = latest
    warningsDismissed = false
    hasCustomSelection = false
    selectedIDs = Self.defaultSelection(for: latest.items)
    if let currentID = selectedItemID,
      !latest.items.contains(where: { $0.id == currentID })
    {
      selectedItemID = nil
    }
  }

  /// 应用挂起的后台定时体检最新扫描结果并清除提示横幅。
  public func applyPendingBackgroundScan() {
    reloadCachedReport()
  }

  /// 忽略当前挂起的后台定时体检刷新提示横幅。
  public func dismissPendingBackgroundScan() {
    hasPendingBackgroundScan = false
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
    let key: String =
      if item.id.hasPrefix("slimming:") || item.action.isBinarySlimmingAction {
        item.id
      } else if item.action == .advisoryOnly || !item.isFilesystemPath {
        item.resourceID
      } else {
        item.targetPath
      }
    do {
      let updated = try engine.addCleanupIgnoredPath(key)
      self.config = updated
      removeItemsFromLocalReport(ids: [item.id])
      mutationBus.publish(.ignoreRulesChanged(addedTargets: [key]))
      if selectedItemID == item.id {
        selectedItemID = nil
      }
    } catch {
      self.lastError = L10n.tr("cleanup.error.ignore", error.localizedDescription)
    }
  }

  /// 从本地报告中剔除已处理条目或已移除规范路径并重新聚合分类统计。
  func removeItemsFromLocalReport(ids: Set<String>, paths: Set<String> = []) {
    guard let current = report else { return }
    let normalizedPaths = WorkspacePathMatcher.normalizeSet(paths)
    var removedIDs = ids
    if !normalizedPaths.isEmpty {
      for item in current.items
      where WorkspacePathMatcher.matches(item.targetPath, against: normalizedPaths) {
        removedIDs.insert(item.id)
      }
    }
    guard !removedIDs.isEmpty else { return }
    selectedIDs.subtract(removedIDs)
    if let currentID = selectedItemID, removedIDs.contains(currentID) {
      selectedItemID = nil
    }

    let filtered = current.items.filter { !removedIDs.contains($0.id) }
    let remaining = reconcileDuplicateGroupPrimaries(from: filtered)
    let validIDs = Set(remaining.map(\.id))
    selectedIDs.formIntersection(validIDs)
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

  /// 订阅跨模块变更总线以原地同步外部删除、废纸篓清倒、忽略规则与后台静默扫描结果。
  private func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self, !self.isScanning, !self.isExecutingCleanup else { return }
      switch event {
      case .filesRemoved(let source, let itemIDs, let paths, _):
        guard source != .deepCleanup else { return }
        self.removeItemsFromLocalReport(ids: itemIDs, paths: paths)
      case .trashEmptied(let source, _):
        guard source != .deepCleanup else { return }
        let trashIDs = Set(
          self.allItems.filter { $0.action == .emptyTrashVolume }.map(\.id)
        )
        self.removeItemsFromLocalReport(ids: trashIDs)
      case .ignoreRulesChanged(let addedTargets):
        self.config = self.engine.cleanupConfig()
        let matched = Set(
          self.allItems.filter {
            WorkspacePathMatcher.matchesIgnored(
              path: $0.targetPath,
              itemID: $0.id,
              resourceID: $0.resourceID,
              targets: addedTargets
            )
          }.map(\.id)
        )
        self.removeItemsFromLocalReport(ids: matched)
      case .backgroundSmartCareScanCompleted:
        if !self.hasCustomSelection {
          self.reloadCachedReport()
        } else {
          self.hasPendingBackgroundScan = true
        }
      default:
        break
      }
    }
  }

  /// 裁剪仅剩单份的重复文件或旧安装包分组，并在主副本被删时自动提升首个剩余项为主副本。
  private func reconcileDuplicateGroupPrimaries(from items: [CleanupItem]) -> [CleanupItem] {
    var groupCounts: [String: Int] = [:]
    var hasPrimary = Set<String>()
    for item in items {
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID, !gid.isEmpty
      else {
        continue
      }
      let key = "\(item.category.rawValue)::\(gid)"
      groupCounts[key, default: 0] += 1
      if item.isGroupPrimary {
        hasPrimary.insert(key)
      }
    }
    var promoted = Set<String>()
    var result: [CleanupItem] = []
    for item in items {
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID, !gid.isEmpty
      else {
        result.append(item)
        continue
      }
      let key = "\(item.category.rawValue)::\(gid)"
      guard (groupCounts[key] ?? 0) >= 2 else { continue }
      if !hasPrimary.contains(key), promoted.insert(key).inserted {
        selectedIDs.remove(item.id)
        result.append(
          CleanupItem(
            id: item.id,
            category: item.category,
            subcategory: item.subcategory,
            title: item.title,
            targetPath: item.targetPath,
            resourceID: item.resourceID,
            sizeBytes: item.sizeBytes,
            lastModifiedEpochSecs: item.lastModifiedEpochSecs,
            inactiveDays: item.inactiveDays,
            risk: item.risk,
            action: item.action,
            recommendedSelected: false,
            reason: item.reason,
            rebuildHint: item.rebuildHint,
            groupID: item.groupID,
            groupTitle: item.groupTitle,
            isGroupPrimary: true,
            projectRoot: item.projectRoot,
            protectionReason: item.protectionReason,
            metadataNotes: item.metadataNotes
          )
        )
      } else {
        result.append(item)
      }
    }
    return result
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
        .filter {
          $0.recommendedSelected
            && $0.isSelectable
            && !$0.isGroupPrimary
            && !$0.action.isDestructiveSystemAction
        }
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
