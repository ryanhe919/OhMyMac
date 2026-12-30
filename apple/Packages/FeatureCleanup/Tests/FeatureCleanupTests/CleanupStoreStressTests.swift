// 验证深度清理状态管理器在 1,500 条高容量数据下的加载、过滤、搜索、勾选与重算性能。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCleanup

/// 覆盖高容量合成清理数据集吞吐性能与统计精确性的压力测试套件。
@MainActor
@Suite("Stress: FeatureCleanup High-Volume")
struct CleanupStoreStressTests {
  private static let totalItemCount = 1_500  // 压力测试合成清理条目总数
  private static let timeBudgetSeconds: Double = 2.0  // 压力测试允许的最大总耗时上限（秒）
  private static let baseItemSizeBytes: UInt64 = 1_048_576  // 合成条目基础体积步长（1 MiB）

  /// 汇总合成测试数据集的精确预期统计指标以便断言核对。
  private struct SyntheticDataset {
    let report: CleanupScanReport
    let expectedSelectableSafeNonPrimaryCount: Int
    let expectedSelectableSafeNonPrimaryBytes: UInt64
    let expectedProtectedCount: Int
    let expectedPrimaryCount: Int
    let expectedCategoryCounts: [CleanupCategory: Int]
    let expectedNeedleMatches: Int
  }

  /// 验证 1,500 条跨多分类与多分组数据的加载、过滤、搜索、排序、批量勾选与重算在 2 秒内精确完成。
  @Test("1,500 synthetic items load, filter, search, batch select, and recalculate within 2s")
  func highVolumePipelineWithinBudgetAndExactStats() {
    let clock = ContinuousClock()
    let start = clock.now

    let dataset = makeSyntheticDataset(count: Self.totalItemCount)
    let engine = MockOhMyMacEngine(
      cleanupReport: dataset.report,
      simulatedDelayMs: 0
    )
    let store = CleanupStore(
      engine: engine, initialReport: dataset.report, mutationBus: WorkspaceMutationBus())

    #expect(store.allItems.count == Self.totalItemCount)
    #expect(store.selectedCount == dataset.expectedSelectableSafeNonPrimaryCount)
    #expect(store.selectedBytes == dataset.expectedSelectableSafeNonPrimaryBytes)
    let initialSelectionSafe = store.selectedItems.allSatisfy {
      $0.risk != .protected && !$0.isGroupPrimary
    }
    #expect(initialSelectionSafe)

    var filteredTotal = 0
    for category in CleanupCategory.allCases {
      store.selectedFilter = .category(category)
      let count = store.filteredItems.count
      filteredTotal += count
      #expect(count == dataset.expectedCategoryCounts[category])
      #expect(Int(store.summary(for: category)?.itemCount ?? 0) == count)
    }
    #expect(filteredTotal == Self.totalItemCount)

    store.selectedFilter = .all
    store.searchText = "stress-needle-alpha"
    #expect(store.filteredItems.count == dataset.expectedNeedleMatches)

    store.searchText = ""
    for order in CleanupSortOrder.allCases {
      store.sortOrder = order
      #expect(store.filteredItems.count == Self.totalItemCount)
    }

    store.showProtectedAndAdvisory = false
    #expect(store.filteredItems.count == Self.totalItemCount - dataset.expectedProtectedCount)
    store.showProtectedAndAdvisory = true

    store.clearSelectionInCurrentFilter()
    #expect(store.selectedCount == 0)
    #expect(store.selectedBytes == 0)

    store.selectAllSafeInCurrentFilter()
    #expect(store.selectedCount == dataset.expectedSelectableSafeNonPrimaryCount)
    #expect(store.selectedBytes == dataset.expectedSelectableSafeNonPrimaryBytes)
    let reselectedSafe = store.selectedItems.allSatisfy {
      $0.risk != .protected && !$0.isGroupPrimary
    }
    #expect(reselectedSafe)

    let elapsed = start.duration(to: clock.now)
    let elapsedSeconds = durationToSeconds(elapsed)
    #expect(elapsedSeconds < Self.timeBudgetSeconds)
  }

  /// 验证高容量重复文件分组下批量勾选仍严格保持每组至少保留一份未选副本并在时间预算内完成。
  @Test(
    "1,500 grouped duplicate and cache items enforce keep-one guard and accurate recomputation within 2s"
  )
  func highVolumeDuplicateGroupsGuardAndRecomputation() async {
    let clock = ContinuousClock()
    let start = clock.now

    let dataset = makeSyntheticDataset(count: Self.totalItemCount)
    let engine = MockOhMyMacEngine(
      cleanupReport: dataset.report,
      simulatedDelayMs: 0
    )
    let store = CleanupStore(
      engine: engine, initialReport: dataset.report, mutationBus: WorkspaceMutationBus())

    store.selectedFilter = .category(.duplicateFiles)
    let dupItems = store.filteredItems
    var groups: [String: [CleanupItem]] = [:]
    for item in dupItems {
      if let gid = item.groupID {
        groups[gid, default: []].append(item)
      }
    }
    #expect(!groups.isEmpty)

    for (_, members) in groups {
      let unselected = members.filter { !store.selectedIDs.contains($0.id) }
      #expect(!unselected.isEmpty)
      if unselected.count == 1, let lastKeeper = unselected.first {
        #expect(!store.canSelect(lastKeeper))
      }
    }

    store.selectedFilter = .category(.dockerSlimming)
    let expectedDockerBytes = store.selectedItems
      .filter { $0.category == .dockerSlimming }
      .reduce(UInt64(0)) { $0 + $1.sizeBytes }
    let dockerSelectionCount = store.selectedItems.filter { $0.category == .dockerSlimming }.count
    store.selectedFilter = .all
    for item in store.allItems where item.category != .dockerSlimming {
      if store.selectedIDs.contains(item.id) {
        store.toggleSelection(for: item)
      }
    }
    #expect(store.selectedCount == dockerSelectionCount)
    #expect(store.selectedBytes == expectedDockerBytes)

    let preTotalBytes = store.totalReclaimableBytes
    let summary = await store.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(summary.succeededCount == dockerSelectionCount)
    #expect(summary.failedCount == 0)
    #expect(summary.freedBytes == expectedDockerBytes)
    #expect(store.totalReclaimableBytes == preTotalBytes - expectedDockerBytes)
    #expect(store.selectedCount == 0)
    #expect(store.selectedBytes == 0)

    let elapsed = start.duration(to: clock.now)
    let elapsedSeconds = durationToSeconds(elapsed)
    #expect(elapsedSeconds < Self.timeBudgetSeconds)
  }

  /// 构造覆盖全部分类、分组主副本、受保护项与特定检索标记的高容量合成数据集。
  private func makeSyntheticDataset(count: Int) -> SyntheticDataset {
    let categories = CleanupCategory.allCases
    var items: [CleanupItem] = []
    items.reserveCapacity(count)

    var expectedSafeCount = 0
    var expectedSafeBytes: UInt64 = 0
    var expectedProtectedCount = 0
    var expectedPrimaryCount = 0
    var expectedCategoryCounts: [CleanupCategory: Int] = [:]
    var expectedNeedleMatches = 0

    for idx in 0..<count {
      let category = categories[idx % categories.count]
      let perCategoryIndex = idx / categories.count
      let sizeBytes = Self.baseItemSizeBytes * UInt64((idx % 37) + 1)
      let isNeedle = idx % 25 == 0
      let suffix = isNeedle ? "stress-needle-alpha-\(idx)" : "artifact-\(idx)"
      let built = buildSyntheticItem(
        index: idx,
        category: category,
        perCategoryIndex: perCategoryIndex,
        sizeBytes: sizeBytes,
        suffix: suffix
      )

      items.append(built)
      expectedCategoryCounts[category, default: 0] += 1
      if isNeedle {
        expectedNeedleMatches += 1
      }
      if !built.isSelectable {
        expectedProtectedCount += 1
      }
      if built.isGroupPrimary {
        expectedPrimaryCount += 1
      }
      if built.risk == .safe && built.isSelectable && !built.isGroupPrimary {
        expectedSafeCount += 1
        expectedSafeBytes += built.sizeBytes
      }
    }

    let report = MockOhMyMacEngine.makeReport(
      items: items,
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )
    return SyntheticDataset(
      report: report,
      expectedSelectableSafeNonPrimaryCount: expectedSafeCount,
      expectedSelectableSafeNonPrimaryBytes: expectedSafeBytes,
      expectedProtectedCount: expectedProtectedCount,
      expectedPrimaryCount: expectedPrimaryCount,
      expectedCategoryCounts: expectedCategoryCounts,
      expectedNeedleMatches: expectedNeedleMatches
    )
  }

  /// 按索引与分类规则生成单条具备真实风险、动作与分组结构的合成清理项。
  private func buildSyntheticItem(
    index: Int,
    category: CleanupCategory,
    perCategoryIndex: Int,
    sizeBytes: UInt64,
    suffix: String
  ) -> CleanupItem {
    let isGroupedCategory = category == .duplicateFiles || category == .oldInstallers
    let groupSlot = perCategoryIndex % 3
    let groupNumber = perCategoryIndex / 3
    let groupID = isGroupedCategory ? "\(category.rawValue):group-\(groupNumber)" : nil
    let groupTitle = isGroupedCategory ? "Group \(category.rawValue) #\(groupNumber)" : nil
    let isGroupPrimary = isGroupedCategory && groupSlot == 0

    let risk: CleanupRiskLevel
    let action: CleanupActionKind
    if !isGroupedCategory && perCategoryIndex % 15 == 0 {
      risk = .protected
      action = .advisoryOnly
    } else if !isGroupedCategory && perCategoryIndex % 5 == 0 {
      risk = .reviewRequired
      action = category == .dockerSlimming ? .dockerVolumeRemove : .moveToTrash
    } else {
      risk = .safe
      action = category == .dockerSlimming ? .dockerImageRemove : .moveToTrash
    }

    let recommendedSelected = risk == .safe && action != .advisoryOnly && !isGroupPrimary
    let isCLI = action.isIrreversibleCLI
    let targetPath =
      isCLI ? "docker://item/\(index)" : "/Users/stress/\(category.rawValue)/\(suffix)"
    let resourceID = isCLI ? "sha256:stress-\(index)" : targetPath

    return CleanupItem(
      id: "stress:\(category.rawValue):\(index)",
      category: category,
      subcategory: category.rawValue,
      title: "Item \(suffix)",
      targetPath: targetPath,
      resourceID: resourceID,
      sizeBytes: sizeBytes,
      inactiveDays: UInt32((index % 180) + 1),
      risk: risk,
      action: action,
      recommendedSelected: recommendedSelected,
      reason: "Synthetic cleanup item \(index)",
      groupID: groupID,
      groupTitle: groupTitle,
      isGroupPrimary: isGroupPrimary
    )
  }

  /// 将高精度持续时间转换为双精度秒数用于时间预算断言。
  private func durationToSeconds(_ duration: Duration) -> Double {
    let components = duration.components
    return Double(components.seconds) + Double(components.attoseconds) / 1e18
  }
}
