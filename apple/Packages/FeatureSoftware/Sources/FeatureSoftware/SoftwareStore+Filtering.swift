// 软件清单筛选、排序、统计指标与列表选中导航逻辑。

import Foundation
import OhMyMacCore

extension SoftwareStore {
  public var visibleUniverse: [SoftwareItem] {
    if showFormulaDependencies {
      return items
    }
    return items.filter { !$0.isTransitiveFormulaDependency }
  }

  public var transitiveDependencyCount: Int {
    items.filter(\.isTransitiveFormulaDependency).count
  }

  public var filteredItems: [SoftwareItem] {
    let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    let pool = visibleUniverse

    let filtered = pool.filter { item in
      let matchesFilter: Bool =
        switch selectedFilter {
        case .all:
          true
        case .appStore:
          item.source == .appStore
        case .independent:
          item.source == .appBundle
        case .brewCask:
          item.source == .homebrewCask
        case .brewFormula:
          item.source == .homebrewFormula
        case .system:
          item.source == .system
        }
      guard matchesFilter else { return false }

      switch quickInsight {
      case .none:
        break
      case .updatable:
        guard updateStatus(for: item).isUpdateAvailable else { return false }
      case .largeOrUnused:
        guard item.isLargeOrUnused else { return false }
      case .unused:
        guard item.isUnused(forAtLeastDays: unusedDaysThreshold.rawValue) else { return false }
      case .legacy:
        guard item.isLegacyArchitecture else { return false }
      case .signatureRisk:
        guard item.hasObjectiveSignatureRisk else { return false }
      }

      if query.isEmpty { return true }
      return item.name.localizedCaseInsensitiveContains(query)
        || item.installPath.localizedCaseInsensitiveContains(query)
        || (item.bundleID?.localizedCaseInsensitiveContains(query) ?? false)
        || (item.brewToken?.localizedCaseInsensitiveContains(query) ?? false)
        || (item.version?.localizedCaseInsensitiveContains(query) ?? false)
    }

    switch sortOrder {
    case .nameAscending:
      return filtered.sorted {
        $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
      }
    case .sourceThenName:
      return filtered.sorted {
        if $0.source.rawValue != $1.source.rawValue {
          return $0.source.rawValue < $1.source.rawValue
        }
        return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
      }
    case .sizeDescending:
      return filtered.sorted {
        switch (totalBytes(for: $0), totalBytes(for: $1)) {
        case (let lhs?, let rhs?) where lhs != rhs: return lhs > rhs
        case (_?, nil): return true
        case (nil, _?): return false
        default: break
        }
        return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
      }
    case .updateFirst:
      return filtered.sorted {
        let lu = updateStatus(for: $0).isUpdateAvailable
        let ru = updateStatus(for: $1).isUpdateAvailable
        if lu != ru { return lu }
        return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
      }
    }
  }

  public var selectedItem: SoftwareItem? {
    guard let selectedItemID else { return nil }
    return items.first(where: { $0.id == selectedItemID })
  }

  public var inspectingFilesItem: SoftwareItem? {
    guard let id = inspectingFilesForAppID else { return nil }
    return items.first(where: { $0.id == id })
  }

  /// 计算指定软件包含本体与关联文件的总占用字节数。
  public func totalBytes(for item: SoftwareItem) -> UInt64? {
    if let breakdown = breakdowns[item.id] {
      return breakdown.totalBytes
    }
    if let cache = cacheBytesForApp(item.id), let base = item.diskBytes {
      return base &+ cache
    }
    return item.diskBytes
  }

  /// 查询指定应用已扫描到的可清理缓存字节数。
  public func cacheBytesForApp(_ appID: SoftwareItem.ID) -> UInt64? {
    if let breakdown = breakdowns[appID] {
      return breakdown.cacheBytes
    }
    return spaceReport?.appCacheSummaries.first(where: { $0.appID == appID })?.cacheBytes
  }

  /// 查询指定软件当前的更新检测状态。
  public func updateStatus(for item: SoftwareItem) -> SoftwareUpdateStatus {
    if let status = updateStatuses[item.id] {
      return status
    }
    if item.source == .system {
      return .systemManaged
    }
    return isCheckingUpdates ? .checking : .unchecked
  }

  /// 判断指定软件当前是否处于运行状态。
  public func isRunning(_ item: SoftwareItem) -> Bool {
    if let bid = item.bundleID?.lowercased(), runningBundleIDs.contains(bid) {
      return true
    }
    return runningPaths.contains(URL(fileURLWithPath: item.installPath).standardizedFileURL.path)
  }

  /// 统计指定来源筛选分类下的软件数量。
  public func count(for filter: SoftwareFilter) -> Int {
    let pool = visibleUniverse
    switch filter {
    case .all: return pool.count
    case .appStore: return appStoreCount
    case .independent: return independentCount
    case .brewCask: return caskCount
    case .brewFormula: return formulaCount
    case .system: return systemCount
    }
  }

  public var appStoreCount: Int {
    items.filter { $0.source == .appStore }.count
  }

  public var independentCount: Int {
    items.filter { $0.source == .appBundle }.count
  }

  public var formulaCount: Int {
    visibleUniverse.filter { $0.source == .homebrewFormula }.count
  }

  public var caskCount: Int {
    items.filter { $0.source == .homebrewCask }.count
  }

  public var systemCount: Int {
    items.filter { $0.source == .system }.count
  }

  public var outdatedItems: [SoftwareItem] {
    visibleUniverse.filter { updateStatus(for: $0).isUpdateAvailable }
  }

  public var outdatedCount: Int {
    outdatedItems.count
  }

  public var adoptableUpToDateItems: [(item: SoftwareItem, token: String)] {
    visibleUniverse.compactMap { item in
      guard item.source == .appBundle,
        let token = updateStatus(for: item).adoptableCaskToken
      else { return nil }
      return (item, token)
    }
  }

  public var largeOrUnusedCount: Int {
    visibleUniverse.filter(\.isLargeOrUnused).count
  }

  public var unusedCount: Int {
    let days = unusedDaysThreshold.rawValue
    return visibleUniverse.filter { $0.isUnused(forAtLeastDays: days) }.count
  }

  public var legacyCount: Int {
    visibleUniverse.filter(\.isLegacyArchitecture).count
  }

  public var signatureRiskCount: Int {
    visibleUniverse.filter(\.hasObjectiveSignatureRisk).count
  }

  public var totalInventoryBytes: UInt64 {
    visibleUniverse.reduce(0) { $0 &+ ($1.diskBytes ?? 0) }
  }

  public var totalCleanableCacheBytes: UInt64 {
    guard let report = spaceReport else { return 0 }
    return report.totalCacheBytes &+ report.totalQuickCleanBytes
  }

  public var totalOrphanBytes: UInt64 {
    spaceReport?.totalOrphanBytes ?? 0
  }

  /// 按更新渠道筛选条件返回软件更新中心展示列表。
  public func updaterItems(for filter: UpdateChannelFilter) -> [SoftwareItem] {
    let pool = visibleUniverse
    switch filter {
    case .allOutdated:
      return pool.filter { updateStatus(for: $0).isUpdateAvailable }
    case .brewCask:
      return pool.filter { $0.source == .homebrewCask && updateStatus(for: $0).isUpdateAvailable }
    case .brewFormula:
      return pool.filter {
        $0.source == .homebrewFormula && updateStatus(for: $0).isUpdateAvailable
      }
    case .appStore:
      return pool.filter { $0.source == .appStore && updateStatus(for: $0).isUpdateAvailable }
    case .independent:
      return pool.filter { $0.source == .appBundle && updateStatus(for: $0).isUpdateAvailable }
    case .upToDate:
      return pool.filter {
        if case .upToDate = updateStatus(for: $0) { return true }
        return false
      }
    case .pinnedOrIgnored:
      return pool.filter { updateStatus(for: $0).isMutedOrPinned }
    case .unsupported:
      return pool.filter {
        if case .unsupported = updateStatus(for: $0) { return true }
        return false
      }
    }
  }

  /// 依据当前软件清单与可见列表同步清理已卸载或不可见的选中、批量勾选与更新状态缓存。
  public func reconcileSelection() {
    let allItemIDs = Set(items.map(\.id))
    let visibleIDs = Set(filteredItems.map(\.id))
    if let id = selectedItemID, !visibleIDs.contains(id) {
      selectedItemID = nil
    }
    batchSelectedAppIDs = batchSelectedAppIDs.intersection(visibleIDs)
    selectedUpdateAppIDs = selectedUpdateAppIDs.intersection(allItemIDs)
    updateStatuses = updateStatuses.filter { allItemIDs.contains($0.key) }
    if let focusedUpdateID = focusedUpdateAppID, !allItemIDs.contains(focusedUpdateID) {
      focusedUpdateAppID = outdatedItems.first?.id
    }
    if let inspectingID = inspectingFilesForAppID, !allItemIDs.contains(inspectingID) {
      inspectingFilesForAppID = nil
    }
  }

  /// 按指定偏移量在当前可见软件列表中移动选中焦点。
  @discardableResult
  public func moveSelection(by delta: Int) -> SoftwareItem.ID? {
    let visible = filteredItems
    guard !visible.isEmpty else { return nil }
    let index =
      visible.firstIndex { $0.id == (selectedItemID ?? focusedItemID) }
      ?? (delta > 0 ? -1 : visible.count)
    let next = min(max(index + delta, 0), visible.count - 1)
    selectedItemID = visible[next].id
    return selectedItemID
  }

  /// 重置搜索关键字、来源筛选和快捷洞察条件。
  public func clearFilters() {
    searchText = ""
    selectedFilter = .all
    quickInsight = .none
    reconcileSelection()
  }

  /// 关闭当前展示的扫描或操作错误提示。
  public func dismissError() {
    lastError = nil
  }

  /// 打开指定软件的深层关联文件清理视图并加载明细。
  public func openDeepFileCleaner(
    for item: SoftwareItem, preset: CleanerInitialPreset = .cachesOnly
  ) {
    selectedItemID = item.id
    pendingInitialCleanerPreset = preset
    inspectingFilesForAppID = item.id
    mode = .allApps
    Task { await loadBreakdown(for: item) }
  }

  /// 退出深层关联文件清理视图并恢复默认预设。
  public func closeDeepFileCleaner() {
    inspectingFilesForAppID = nil
    pendingInitialCleanerPreset = .cachesOnly
  }

  /// 刷新当前系统运行中应用的标识与路径快照。
  public func refreshRunningApplications() {
    let snapshot = MacOSHostServices.runningApplicationSnapshot()
    runningBundleIDs = snapshot.bundleIDs
    runningPaths = snapshot.paths
  }
}
