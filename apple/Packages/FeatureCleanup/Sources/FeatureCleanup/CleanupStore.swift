// 管理深度清理模块的扫描状态、筛选排序、勾选保护、配置持久化与清理执行流程。

import Foundation
import Observation
import OhMyMacCore

/// 协调深度清理页面的全部状态数据、用户选择与引擎交互。
@MainActor
@Observable
public final class CleanupStore {
  public internal(set) var config: CleanupConfig
  public internal(set) var report: CleanupScanReport? {
    didSet {
      rebuildGroupMemberIndex()
    }
  }
  public internal(set) var selectedIDs: Set<String> = []
  public private(set) var isScanning = false
  public private(set) var progress: ScanProgressEvent?
  public private(set) var lastError: String?
  public internal(set) var isExecutingCleanup = false
  public internal(set) var executionStatusText: String?
  public internal(set) var lastExecutionSummary: CleanupExecutionSummary?
  public internal(set) var selectionGuardNotice: String?
  public private(set) var warningsDismissed = false
  public internal(set) var hasPendingBackgroundScan = false

  public var selectedFilter: CleanupFilter = .all
  public var sortOrder: CleanupSortOrder = .sizeDescending
  public var searchText = ""
  public var showProtectedAndAdvisory = true
  public var selectedItemID: CleanupItem.ID?

  let engine: any OhMyMacEngineProtocol
  let mutationBus: WorkspaceMutationBus
  var hasCustomSelection = false
  var pendingRemovedItemIDs: Set<String> = []
  var pendingRemovedPaths: Set<String> = []
  var pendingIgnoredTargets: Set<String> = []
  var pendingEmptiedTrashVolumes: Set<String> = []
  var pendingTrashEmptiedAllVolumes = false
  var pendingBackgroundScanReload = false
  @ObservationIgnored private var groupMemberIDsByKey: [String: [CleanupItem.ID]] = [:]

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
    rebuildGroupMemberIndex()
    subscribeToWorkspaceMutations()
  }

  /// 在深度清理报告更新时一次性按分类与分组标识预建成员索引，消除 `canSelect` 线性扫描。
  private func rebuildGroupMemberIndex() {
    guard let items = report?.items else {
      groupMemberIDsByKey = [:]
      return
    }
    var index: [String: [CleanupItem.ID]] = [:]
    for item in items
    where (item.category == .duplicateFiles || item.category == .oldInstallers)
      && !(item.groupID ?? "").isEmpty
    {
      if let groupID = item.groupID {
        let key = "\(item.category.rawValue)::\(groupID)"
        index[key, default: []].append(item.id)
      }
    }
    groupMemberIDsByKey = index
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

  /// 校验条目是否允许勾选并保障重复文件与旧安装包分组至少保留一份未选副本（O(组内成员数) 索引查询）。
  public func canSelect(_ item: CleanupItem) -> Bool {
    guard item.isSelectable else { return false }
    if selectedIDs.contains(item.id) { return true }

    if item.category == .duplicateFiles || item.category == .oldInstallers,
      let groupID = item.groupID, !groupID.isEmpty
    {
      let key = "\(item.category.rawValue)::\(groupID)"
      let memberIDs = groupMemberIDsByKey[key] ?? []
      if memberIDs.count >= 2 {
        let hasUnselectedSibling = memberIDs.contains { id in
          id != item.id && !selectedIDs.contains(id)
        }
        if !hasUnselectedSibling {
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
    hasCustomSelection = true
    for item in filteredItems
    where item.risk == .safe
      && !item.isGroupPrimary
      && !item.action.isDestructiveSystemAction
      && canSelect(item)
    {
      selectedIDs.insert(item.id)
    }
  }

  /// 依据 AI 判定为安全的条目集合在遵循本地保护、主副本锁定与不可逆 CLI 守卫的前提下补充勾选。
  @discardableResult
  public func applyAISafeSelection(safeIDs: Set<String>) -> Int {
    selectionGuardNotice = nil
    hasCustomSelection = true
    var addedCount = 0
    for item in filteredItems
    where safeIDs.contains(item.id)
      && !item.isGroupPrimary
      && !item.action.isIrreversibleCLI
      && !selectedIDs.contains(item.id)
      && canSelect(item)
    {
      selectedIDs.insert(item.id)
      addedCount += 1
    }
    return addedCount
  }

  /// 取消当前筛选结果中全部条目的勾选状态。
  public func clearSelectionInCurrentFilter() {
    selectionGuardNotice = nil
    hasCustomSelection = true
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
  public func reloadCachedReport(
    fallbackReport: CleanupScanReport? = nil,
    respectCustomSelection: Bool = false
  ) {
    guard !isScanning, !isExecutingCleanup else { return }
    guard let latest = engine.cachedCleanupReport() ?? fallbackReport else { return }
    hasPendingBackgroundScan = false
    guard latest != report else { return }
    report = latest
    warningsDismissed = false
    if respectCustomSelection && hasCustomSelection {
      let selectableIDs = Set(latest.items.filter(\.isSelectable).map(\.id))
      selectedIDs.formIntersection(selectableIDs)
      enforceGroupKeepOneInvariant(for: latest.items)
    } else {
      hasCustomSelection = false
      selectedIDs = Self.defaultSelection(for: latest.items)
    }
    if let currentID = selectedItemID,
      !latest.items.contains(where: { $0.id == currentID })
    {
      selectedItemID = nil
    }
  }

  /// 同步最新缓存扫描报告并在存在用户自定义勾选时保留有效勾选集合。
  public func reloadCachedReportRespectingSelection(fallbackReport: CleanupScanReport? = nil) {
    reloadCachedReport(fallbackReport: fallbackReport, respectCustomSelection: true)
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
    hasCustomSelection = false
    hasPendingBackgroundScan = false
    pendingBackgroundScanReload = false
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
      self.hasCustomSelection = false
      self.hasPendingBackgroundScan = false
      self.pendingBackgroundScanReload = false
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
    flushPendingExternalMutations()
  }

  /// 持久化更新后的清理规则配置，并在忽略路径发生增删时裁剪本地报告与广播总线事件。
  public func saveConfig(_ next: CleanupConfig) {
    let previousIgnored = config.ignoredPaths
    do {
      let saved = try engine.saveCleanupConfig(next)
      self.config = saved
      self.lastError = nil
      let diff = Self.diffIgnoredTargets(previous: previousIgnored, updated: saved.ignoredPaths)
      if !diff.added.isEmpty {
        pruneItemsMatchingIgnoredTargets(diff.added)
      }
      if !diff.added.isEmpty || !diff.removed.isEmpty {
        mutationBus.publish(
          .ignoreRulesUpdated(
            source: .deepCleanup,
            scope: .cleanup,
            addedTargets: diff.added,
            removedTargets: diff.removed
          )
        )
      }
    } catch {
      self.lastError = L10n.tr("cleanup.error.saveConfig", error.localizedDescription)
    }
  }

  /// 将清理配置恢复为默认规则并持久化保存。
  public func resetDefaultConfig() {
    saveConfig(CleanupConfig())
  }

  /// 将指定条目加入永久忽略名单、从当前报告中移除并广播带来源与作用域的忽略规则事件。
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
      var matchedIDs = matchingItemIDs(forIgnoredTargets: [key])
      matchedIDs.insert(item.id)
      removeItemsFromLocalReport(ids: matchedIDs)
      mutationBus.publish(
        .ignoreRulesUpdated(
          source: .deepCleanup,
          scope: .cleanup,
          addedTargets: [key],
          removedTargets: []
        )
      )
      if selectedItemID == item.id {
        selectedItemID = nil
      }
    } catch {
      self.lastError = L10n.tr("cleanup.error.ignore", error.localizedDescription)
    }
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
