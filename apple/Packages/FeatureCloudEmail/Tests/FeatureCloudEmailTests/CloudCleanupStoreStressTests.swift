// 验证 CloudCleanupStore 在三千条云盘文件规模下的筛选排序吞吐与高频扫描代际压力稳定性。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 覆盖三千级条目多维过滤全选与高频刷新风暴的压力测试套件。
@MainActor
@Suite("Stress: FeatureCloudEmail CloudCleanupStore")
struct CloudCleanupStoreStressTests {
  private static let stressItemCount = 3_200  // 压力测试生成的合成云盘文件条目总数
  private static let maxFilterDurationSecs = 3.0  // 三千级条目反复筛选与全选的最大允许耗时（秒）

  /// 构造包含 3,200 条跨多云盘本地及占位文件的合成报告。
  private func makeLargeReport(count: Int) -> CloudScanReport {
    let providers = CloudProviderKind.allCases
    var items: [CloudStorageItem] = []
    items.reserveCapacity(count)

    for idx in 0..<count {
      let provider = providers[idx % providers.count]
      let isDataless = idx.isMultiple(of: 3)
      let logicalBytes = UInt64((count - idx) * 250_000)
      let physicalBytes: UInt64 = isDataless ? 0 : logicalBytes
      items.append(
        CloudStorageItem(
          id: "cloud:stress:\(idx)",
          provider: provider,
          displayName: "Asset_\(idx)_\(provider.rawValue).bin",
          path: "/Users/demo/Library/CloudStorage/\(provider.rawValue)/Asset_\(idx).bin",
          relativePath: "Folder\(idx % 16)/Asset_\(idx).bin",
          logicalBytes: logicalBytes,
          physicalBytes: physicalBytes,
          isDataless: isDataless,
          ageDays: UInt32(idx % 365),
          supportsSafeEviction: provider == .iCloudDrive && !isDataless
        )
      )
    }

    let localTotal = items.reduce(UInt64(0)) { $0 &+ $1.physicalBytes }
    let cloudOnlyTotal = items.filter(\.isDataless).reduce(UInt64(0)) { $0 &+ $1.logicalBytes }
    return CloudScanReport(
      providers: providers.map { kind in
        CloudProviderSummary(
          provider: kind,
          displayName: kind.displayName,
          mountPath: "/Users/demo/Cloud/\(kind.rawValue)",
          downloadedFileCount: UInt64(count / providers.count),
          datalessFileCount: UInt64(count / (providers.count * 3)),
          localPhysicalBytes: localTotal / UInt64(providers.count),
          cloudOnlyLogicalBytes: cloudOnlyTotal / UInt64(providers.count),
          totalLogicalBytes: (localTotal &+ cloudOnlyTotal) / UInt64(providers.count),
          supportsSafeEviction: kind == .iCloudDrive
        )
      },
      items: items,
      totalLocalPhysicalBytes: localTotal,
      totalCloudOnlyLogicalBytes: cloudOnlyTotal,
      totalDownloadedFiles: UInt64(items.filter { !$0.isDataless }.count),
      totalDatalessFiles: UInt64(items.filter(\.isDataless).count)
    )
  }

  /// 验证 3,200 条云盘数据在连续多维筛选、搜索与全选操作下维持有界耗时与精确计数。
  @Test("Filters, searches, and selects across 3,200 cloud items within bounded latency")
  func filterAndSelectThreeThousandItemsWithinBudget() {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let report = makeLargeReport(count: Self.stressItemCount)
    let store = CloudCleanupStore(
      engine: engine,
      initialReport: report,
      initialAvailabilityFilter: .allIncludingCloudOnly,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    let started = Date()
    #expect(store.filteredItems.count == Self.stressItemCount)

    store.availabilityFilter = .downloadedOnly
    let localCount = store.filteredItems.count
    #expect(localCount == report.items.filter { !$0.isDataless }.count)

    store.providerFilter = .iCloudDrive
    let icloudLocal = store.filteredItems
    #expect(icloudLocal.allSatisfy { $0.provider == .iCloudDrive && !$0.isDataless })

    store.sizeThreshold = .over100MB
    store.selectAllFiltered()
    #expect(store.selectedEvictableItems.count == store.filteredItems.count)

    store.searchText = "Asset_12"
    #expect(store.filteredItems.allSatisfy { $0.displayName.contains("Asset_12") })

    store.resetFilters()
    store.clearSelection()
    let elapsed = Date().timeIntervalSince(started)
    #expect(elapsed < Self.maxFilterDurationSecs)
    #expect(store.selectedItemIDs.isEmpty)
  }

  /// 验证连续高频发起与取消扫描请求时状态机保持收敛且零孤立挂起状态。
  @Test("Rapid scan restart storm settles cleanly without leaked busy state")
  func rapidScanStormConvergesCleanly() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = CloudCleanupStore(
      engine: engine, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus())

    for _ in 0..<25 {
      store.startScan()
    }
    await store.refresh()

    #expect(!store.isScanning)
    #expect(!store.hasActiveOperations)
    #expect(store.report?.providers.count == 4)
  }
}
