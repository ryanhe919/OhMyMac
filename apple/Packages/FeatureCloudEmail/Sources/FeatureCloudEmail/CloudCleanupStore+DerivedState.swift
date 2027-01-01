// 物化缓存云盘清理工作台的过滤列表、可驱逐统计与选区派生状态，避免视图重绘期重复遍历。

import Foundation
import OhMyMacCore

/// 保存单条云盘文件用于快速关键词匹配的小写搜索索引字段。
struct CloudSearchableEntry {
  let lowercasedName: String
  let lowercasedRelativePath: String
}

extension CloudCleanupStore {
  /// 将搜索输入去除首尾空白并转为小写以便稳定比较与匹配。
  static func normalizeSearchQuery(_ raw: String) -> String {
    raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  }

  /// 在单次状态提交内成批更新基础字段后再一次性重建派生缓存。
  func performBatchedDerivedUpdate(_ updates: () -> Void) {
    isBatchUpdatingDerivedState = true
    updates()
    isBatchUpdatingDerivedState = false
  }

  /// 在报告或全局状态变更时失效搜索索引并一次性物化报告指标、过滤列表与选区派生集合。
  func rebuildAllDerivedState() {
    cachedSearchIndex = nil
    cachedNormalizedQuery = Self.normalizeSearchQuery(searchText)
    rebuildReportDerivedState()
    rebuildFilteredItemsOnly()
    rebuildSelectionDerivedState()
  }

  /// 在筛选条件变更时重新物化过滤列表、活跃筛选标志与全选状态。
  func rebuildFilteredDerivedState() {
    rebuildFilteredItemsOnly()
    updateAreAllFilteredSelected()
  }

  /// 在勾选集合变更时单趟物化已选条目、已选可安全驱逐条目与全选状态。
  func rebuildSelectionDerivedState() {
    if selectedItemIDs.isEmpty {
      if !selectedItems.isEmpty {
        selectedItems = []
      }
      if !selectedEvictableItems.isEmpty {
        selectedEvictableItems = []
      }
      if areAllFilteredSelected {
        areAllFilteredSelected = false
      }
      return
    }
    let items = report?.items ?? []
    var nextSelected: [CloudStorageItem] = []
    nextSelected.reserveCapacity(min(selectedItemIDs.count, items.count))
    var nextEvictable: [CloudStorageItem] = []
    for item in items where selectedItemIDs.contains(item.id) {
      nextSelected.append(item)
      if item.canSafelyEvict {
        nextEvictable.append(item)
      }
    }
    selectedItems = nextSelected
    selectedEvictableItems = nextEvictable
    updateAreAllFilteredSelected()
  }

  /// 在报告变更时物化第三方提供方标志以及 iCloud 可安全驱逐条目、计数与体积汇总。
  private func rebuildReportDerivedState() {
    guard let report else {
      if hasThirdPartyProviders { hasThirdPartyProviders = false }
      if !evictableICloudItems.isEmpty { evictableICloudItems = [] }
      if evictableICloudCount != 0 { evictableICloudCount = 0 }
      if evictableICloudBytes != 0 { evictableICloudBytes = 0 }
      return
    }
    let nextHasThirdParty = report.providers.contains { $0.provider != .iCloudDrive }
    if hasThirdPartyProviders != nextHasThirdParty {
      hasThirdPartyProviders = nextHasThirdParty
    }

    let nextEvictable = report.items.filter(\.canSafelyEvict)
    evictableICloudItems = nextEvictable

    let iCloudSummaries = report.providers.filter { $0.provider == .iCloudDrive }
    let nextCount: UInt64
    let nextBytes: UInt64
    if !iCloudSummaries.isEmpty {
      nextCount = iCloudSummaries.reduce(UInt64(0)) { $0 &+ $1.downloadedFileCount }
      nextBytes = iCloudSummaries.reduce(UInt64(0)) { $0 &+ $1.localPhysicalBytes }
    } else {
      nextCount = UInt64(nextEvictable.count)
      nextBytes = nextEvictable.reduce(UInt64(0)) { $0 &+ $1.physicalBytes }
    }
    if evictableICloudCount != nextCount {
      evictableICloudCount = nextCount
    }
    if evictableICloudBytes != nextBytes {
      evictableICloudBytes = nextBytes
    }
  }

  /// 按当前提供方、下载态、体积阈值与搜索条件物化过滤结果并按需复用小写搜索索引。
  private func rebuildFilteredItemsOnly() {
    let query = cachedNormalizedQuery
    let nextHasActiveFilter =
      providerFilter != .all
      || availabilityFilter != .allIncludingCloudOnly
      || sizeThreshold != .all
      || !query.isEmpty
    if hasActiveFilter != nextHasActiveFilter {
      hasActiveFilter = nextHasActiveFilter
    }

    guard let items = report?.items, !items.isEmpty else {
      if !filteredItems.isEmpty {
        filteredItems = []
      }
      return
    }

    let targetProvider = providerFilter.providerKind
    let downloadedOnly = availabilityFilter == .downloadedOnly
    let minBytes = sizeThreshold.minBytes
    if targetProvider == nil && !downloadedOnly && minBytes == 0 && query.isEmpty {
      filteredItems = items
      return
    }

    let searchIndex = query.isEmpty ? nil : ensureSearchIndex(for: items)
    let matchedProviders = query.isEmpty ? nil : matchingProviderKinds(for: query)
    var nextFiltered: [CloudStorageItem] = []
    nextFiltered.reserveCapacity(min(items.count, 256))
    for (index, item) in items.enumerated() {
      if let targetProvider, item.provider != targetProvider {
        continue
      }
      if downloadedOnly && item.isDataless {
        continue
      }
      let effectiveSize = item.isDataless ? item.logicalBytes : item.physicalBytes
      if effectiveSize < minBytes {
        continue
      }
      if let searchIndex, let matchedProviders {
        let entry = searchIndex[index]
        let isMatch =
          matchedProviders.contains(item.provider)
          || entry.lowercasedName.contains(query)
          || entry.lowercasedRelativePath.contains(query)
        if !isMatch {
          continue
        }
      }
      nextFiltered.append(item)
    }
    filteredItems = nextFiltered
  }

  /// 延迟构建并复用当前扫描报告对应的小写名称与相对路径搜索索引。
  private func ensureSearchIndex(for items: [CloudStorageItem]) -> [CloudSearchableEntry] {
    if let existing = cachedSearchIndex, existing.count == items.count {
      return existing
    }
    var entries: [CloudSearchableEntry] = []
    entries.reserveCapacity(items.count)
    for item in items {
      entries.append(
        CloudSearchableEntry(
          lowercasedName: item.displayName.lowercased(),
          lowercasedRelativePath: item.relativePath.lowercased()
        )
      )
    }
    cachedSearchIndex = entries
    return entries
  }

  /// 按当前界面语言预先计算名称命中搜索关键词的云盘提供方枚举集合。
  private func matchingProviderKinds(for query: String) -> Set<CloudProviderKind> {
    var matched: Set<CloudProviderKind> = []
    for kind in CloudProviderKind.allCases where kind.displayName.lowercased().contains(query) {
      matched.insert(kind)
    }
    return matched
  }

  /// 根据当前过滤结果与已选 ID 集合刷新是否已全选当前筛选条目的布尔状态。
  private func updateAreAllFilteredSelected() {
    let nextAllSelected =
      !filteredItems.isEmpty
      && !selectedItemIDs.isEmpty
      && filteredItems.allSatisfy { selectedItemIDs.contains($0.id) }
    if areAllFilteredSelected != nextAllSelected {
      areAllFilteredSelected = nextAllSelected
    }
  }
}
