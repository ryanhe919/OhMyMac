// 验证 Quick Look 占位防回拉、同提供方多账号增量隔离、变更中断在途扫描与用户取消无误报错误。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

extension CloudCleanupStoreUnitTests {
  /// 验证 Quick Look 严格拒绝 cloud-only dataless 占位文件而仅放行本地已下载文件。
  @Test("Quick Look strictly refuses isDataless cloud-only placeholders to prevent hydration")
  func quickLookRefusesDatalessItems() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let report = MockOhMyMacEngine.makeSampleCloudReport()
    var previewedPaths: [String] = []
    let store = CloudCleanupStore(
      engine: engine,
      initialReport: report,
      initialAvailabilityFilter: .allIncludingCloudOnly,
      autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus(),
      quickLookPreviewer: { path in
        previewedPaths.append(path)
        return true
      }
    )

    guard let datalessItem = report.items.first(where: { $0.isDataless }),
      let localItem = report.items.first(where: { !$0.isDataless })
    else {
      Issue.record("Sample report missing local or dataless items")
      return
    }

    #expect(store.quickLook(path: datalessItem.path) == false)
    store.focusedItemID = datalessItem.id
    #expect(store.quickLookFocusedItem() == false)
    #expect(previewedPaths.isEmpty)

    #expect(store.quickLook(path: localItem.path) == true)
    store.focusedItemID = localItem.id
    #expect(store.quickLookFocusedItem() == true)
    #expect(previewedPaths == [localItem.path, localItem.path])
  }

  /// 验证同类型双 Google Drive 账号在删除其一账号文件时仅扣减对应挂载卷统计而不误伤另一账号。
  @Test("Multi-account provider delta updates only the matching mountPath summary")
  func multiAccountGoogleDriveMountDeltaIsolation() {
    let workMount = "/Users/demo/Library/CloudStorage/GoogleDrive-work@example.com"
    let personalMount = "/Users/demo/Library/CloudStorage/GoogleDrive-personal@example.com"
    let workItem = CloudStorageItem(
      id: "cloud:gd:work:1",
      provider: .googleDrive,
      displayName: "WorkDeck.zip",
      path: "\(workMount)/My Drive/WorkDeck.zip",
      relativePath: "My Drive/WorkDeck.zip",
      logicalBytes: 500_000_000,
      physicalBytes: 500_000_000,
      isDataless: false
    )
    let personalItem = CloudStorageItem(
      id: "cloud:gd:personal:1",
      provider: .googleDrive,
      displayName: "FamilyVideo.mov",
      path: "\(personalMount)/My Drive/FamilyVideo.mov",
      relativePath: "My Drive/FamilyVideo.mov",
      logicalBytes: 800_000_000,
      physicalBytes: 800_000_000,
      isDataless: false
    )
    let initialReport = CloudScanReport(
      providers: [
        CloudProviderSummary(
          provider: .googleDrive,
          displayName: "Google Drive (work@example.com)",
          mountPath: workMount,
          downloadedFileCount: 1,
          localPhysicalBytes: 500_000_000,
          totalLogicalBytes: 500_000_000
        ),
        CloudProviderSummary(
          provider: .googleDrive,
          displayName: "Google Drive (personal@example.com)",
          mountPath: personalMount,
          downloadedFileCount: 1,
          localPhysicalBytes: 800_000_000,
          totalLogicalBytes: 800_000_000
        ),
      ],
      items: [workItem, personalItem],
      totalLocalPhysicalBytes: 1_300_000_000,
      totalDownloadedFiles: 2
    )

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let store = CloudCleanupStore(
      engine: engine,
      initialReport: initialReport,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    store.focusedItemID = workItem.id
    store.applyRemovedPathsLocally([workItem.path])

    #expect(store.focusedItemID == nil)
    #expect(store.providers.count == 2)
    #expect(store.providers[0].localPhysicalBytes == 0)
    #expect(store.providers[0].downloadedFileCount == 0)
    #expect(store.providers[1].localPhysicalBytes == 800_000_000)
    #expect(store.providers[1].downloadedFileCount == 1)
    #expect(store.totalLocalPhysicalBytes == 800_000_000)
  }

  /// 验证主动取消扫描不会闪现错误横幅，且执行变更操作会取消并屏蔽在途竞态扫描回写。
  @Test("User cancelScan never flashes lastError and mutations cancel in-flight racing scans")
  func userCancelProducesNoErrorAndMutationCancelsRacingScan() async throws {
    let sandbox = try makeCloudSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox.root) }

    let targetFile = sandbox.cloudDocs.appendingPathComponent("Archive.zip")
    try createFile(at: targetFile, bytes: 16_384)
    let item = CloudStorageItem(
      id: "cloud:icloud:archive",
      provider: .iCloudDrive,
      displayName: "Archive.zip",
      path: targetFile.path,
      relativePath: "Archive.zip",
      logicalBytes: 16_384,
      physicalBytes: 16_384,
      isDataless: false,
      supportsSafeEviction: true
    )
    let report = CloudScanReport(
      providers: [
        CloudProviderSummary(
          provider: .iCloudDrive,
          displayName: "iCloud Drive",
          mountPath: sandbox.cloudDocs.path,
          downloadedFileCount: 1,
          localPhysicalBytes: 16_384,
          totalLogicalBytes: 16_384,
          supportsSafeEviction: true
        )
      ],
      items: [item],
      totalLocalPhysicalBytes: 16_384,
      totalDownloadedFiles: 1
    )

    let scanEngine = ControlledCloudScanEngine()
    let controller = StoreTestUbiquitousController()
    let evictionService = ICloudEvictionService(
      engine: scanEngine,
      controller: controller,
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorage
    )
    let store = CloudCleanupStore(
      engine: scanEngine,
      evictionService: evictionService,
      initialReport: report,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    store.startScan()
    await scanEngine.waitForStartedScans(1)
    store.cancelScan()
    scanEngine.resumeScan(
      at: 0,
      with: .failure(OhMyMacEngineError.operationFailed("Cloud storage scan cancelled"))
    )
    for _ in 0..<20 {
      await Task.yield()
    }
    #expect(!store.isScanning)
    #expect(store.lastError == nil)

    store.startScan()
    await scanEngine.waitForStartedScans(2)
    store.requestDeleteConfirmation(for: [item])
    await store.executeConfirmedDelete(acknowledgedCloudLoss: true)

    #expect(store.report?.items.isEmpty == true)
    #expect(scanEngine.recordedCancelledOperationIDs().count == 2)

    scanEngine.resumeScan(at: 1, with: .success(report))
    for _ in 0..<20 {
      await Task.yield()
    }
    #expect(store.report?.items.isEmpty == true)
  }

  /// 构造包含 iCloud 本地、iCloud 云端占位与 Google Drive 本地文件的缓存一致性测试报告。
  private func makeCacheConsistencyFixture() -> (
    report: CloudScanReport,
    iCloudLocal: CloudStorageItem,
    iCloudDataless: CloudStorageItem,
    googleDriveLocal: CloudStorageItem
  ) {
    let iCloudMount = "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs"
    let gdMount = "/Users/demo/Library/CloudStorage/GoogleDrive-demo"
    let iCloudLocal = CloudStorageItem(
      id: "cache:1",
      provider: .iCloudDrive,
      displayName: "QuarterlyDeck.key",
      path: "\(iCloudMount)/Work/QuarterlyDeck.key",
      relativePath: "Work/QuarterlyDeck.key",
      logicalBytes: 250_000_000,
      physicalBytes: 250_000_000,
      isDataless: false,
      supportsSafeEviction: true
    )
    let iCloudDataless = CloudStorageItem(
      id: "cache:2",
      provider: .iCloudDrive,
      displayName: "CloudArchive.zip",
      path: "\(iCloudMount)/Archive/CloudArchive.zip",
      relativePath: "Archive/CloudArchive.zip",
      logicalBytes: 600_000_000,
      physicalBytes: 0,
      isDataless: true,
      supportsSafeEviction: true
    )
    let googleDriveLocal = CloudStorageItem(
      id: "cache:3",
      provider: .googleDrive,
      displayName: "QuarterlyVideo.mov",
      path: "\(gdMount)/Media/QuarterlyVideo.mov",
      relativePath: "Media/QuarterlyVideo.mov",
      logicalBytes: 1_200_000_000,
      physicalBytes: 1_200_000_000,
      isDataless: false,
      supportsSafeEviction: false
    )
    let report = CloudScanReport(
      providers: [
        CloudProviderSummary(
          provider: .iCloudDrive,
          displayName: "iCloud Drive",
          mountPath: iCloudMount,
          downloadedFileCount: 1,
          datalessFileCount: 1,
          localPhysicalBytes: 250_000_000,
          cloudOnlyLogicalBytes: 600_000_000,
          totalLogicalBytes: 850_000_000,
          supportsSafeEviction: true
        ),
        CloudProviderSummary(
          provider: .googleDrive,
          displayName: "Google Drive",
          mountPath: gdMount,
          downloadedFileCount: 1,
          datalessFileCount: 0,
          localPhysicalBytes: 1_200_000_000,
          cloudOnlyLogicalBytes: 0,
          totalLogicalBytes: 1_200_000_000,
          supportsSafeEviction: false
        ),
      ],
      items: [iCloudLocal, iCloudDataless, googleDriveLocal],
      totalLocalPhysicalBytes: 1_450_000_000,
      totalCloudOnlyLogicalBytes: 600_000_000,
      totalDownloadedFiles: 2,
      totalDatalessFiles: 1
    )
    return (report, iCloudLocal, iCloudDataless, googleDriveLocal)
  }

  /// 验证物化过滤缓存、可驱逐汇总与选区派生属性在筛选、搜索及原地驱逐/删除后始终实时一致。
  @Test(
    "Materialized caches stay consistent across filters, search, and in-place report updates")
  func materializedCachesStayConsistentAcrossMutations() {
    let fixture = makeCacheConsistencyFixture()
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let store = CloudCleanupStore(
      engine: engine,
      initialReport: fixture.report,
      autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus()
    )

    #expect(store.hasThirdPartyProviders)
    #expect(store.hasActiveFilter)
    #expect(store.filteredItems.map(\.id) == ["cache:1", "cache:3"])
    #expect(store.evictableICloudItems.map(\.id) == ["cache:1"])
    #expect(store.evictableICloudCount == 1)
    #expect(store.evictableICloudBytes == 250_000_000)

    store.selectAllFiltered()
    #expect(store.areAllFilteredSelected)
    #expect(store.selectedItems.map(\.id) == ["cache:1", "cache:3"])
    #expect(store.selectedEvictableItems.map(\.id) == ["cache:1"])

    store.availabilityFilter = .allIncludingCloudOnly
    #expect(!store.hasActiveFilter)
    #expect(store.filteredItems.map(\.id) == ["cache:1", "cache:2", "cache:3"])
    #expect(!store.areAllFilteredSelected)

    store.searchText = "  QUARTERLY  "
    #expect(store.hasActiveFilter)
    #expect(store.filteredItems.map(\.id) == ["cache:1", "cache:3"])
    #expect(store.areAllFilteredSelected)

    store.searchText = "quarterly"
    #expect(store.filteredItems.map(\.id) == ["cache:1", "cache:3"])

    store.searchText = "Google Drive"
    #expect(store.filteredItems.map(\.id) == ["cache:3"])
    #expect(store.areAllFilteredSelected)

    store.resetFilters()
    #expect(!store.hasActiveFilter)
    #expect(store.filteredItems.count == 3)

    store.availabilityFilter = .downloadedOnly
    store.applyEvictedPathsLocally([fixture.iCloudLocal.path])
    #expect(store.filteredItems.map(\.id) == ["cache:3"])
    #expect(store.evictableICloudItems.isEmpty)
    #expect(store.evictableICloudCount == 0)
    #expect(store.evictableICloudBytes == 0)
    #expect(store.selectedItems.map(\.id) == ["cache:3"])
    #expect(store.selectedEvictableItems.isEmpty)
    #expect(store.areAllFilteredSelected)

    store.applyRemovedPathsLocally([fixture.googleDriveLocal.path])
    #expect(store.filteredItems.isEmpty)
    #expect(store.selectedItems.isEmpty)
    #expect(!store.areAllFilteredSelected)

    store.availabilityFilter = .allIncludingCloudOnly
    #expect(store.filteredItems.map(\.id) == ["cache:1", "cache:2"])
  }

  /// 验证跨模块总线移除事件与无提供方汇总回退路径下物化派生统计与搜索索引保持同步。
  @Test("Bus removals and summary-less reports refresh materialized search and evictable caches")
  func busRemovalsAndSummarylessReportRefreshCaches() {
    let fixture = makeCacheConsistencyFixture()
    let bus = WorkspaceMutationBus()
    let summarylessReport = CloudScanReport(
      providers: [],
      items: [fixture.iCloudLocal, fixture.googleDriveLocal]
    )
    let store = CloudCleanupStore(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      initialReport: summarylessReport,
      autoScanOnAppear: false,
      mutationBus: bus
    )

    #expect(!store.hasThirdPartyProviders)
    #expect(store.evictableICloudCount == 1)
    #expect(store.evictableICloudBytes == fixture.iCloudLocal.physicalBytes)

    store.searchText = "Quarterly"
    #expect(store.filteredItems.count == 2)
    store.toggleSelection(for: fixture.iCloudLocal)
    #expect(store.selectedItems.map(\.id) == [fixture.iCloudLocal.id])

    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: [],
        paths: [fixture.iCloudLocal.path],
        movedToTrash: true
      )
    )

    #expect(store.filteredItems.map(\.id) == [fixture.googleDriveLocal.id])
    #expect(store.evictableICloudItems.isEmpty)
    #expect(store.evictableICloudCount == 0)
    #expect(store.evictableICloudBytes == 0)
    #expect(store.selectedItems.isEmpty)
    #expect(!store.areAllFilteredSelected)
  }

  /// 验证脱敏本地云盘 AI 缓存标识输出稳定的 32 位小写十六进制前缀格式。
  @Test("Local cloud AI item ID produces stable lowercase 32-hex digest token")
  func localCloudAIItemIDFormatIsStable() {
    let fixture = makeCacheConsistencyFixture()
    let token = CloudEmailAIReviewSupport.localCloudItemID(for: fixture.iCloudLocal)
    let prefix = "localcloud:"
    #expect(token.hasPrefix(prefix))
    let hexPart = String(token.dropFirst(prefix.count))
    #expect(hexPart.count == 32)
    #expect(hexPart.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) })
    #expect(token == CloudEmailAIReviewSupport.localCloudItemID(for: fixture.iCloudLocal))
  }
}
