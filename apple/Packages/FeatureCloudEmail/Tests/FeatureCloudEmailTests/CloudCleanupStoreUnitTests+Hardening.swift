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
}
