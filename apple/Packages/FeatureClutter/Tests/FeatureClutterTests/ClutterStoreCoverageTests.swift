// 覆盖杂乱整理模型格式化、筛选排序、策略与范围切换、异步取消报错、废纸篓失败回滚及外部总线主副本重选的业务单元测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureClutter

/// 覆盖杂乱整理类型模型、格式化工具、筛选排序、策略取消报错与废纸篓失败闭环的单元测试套件。
@MainActor
@Suite("Coverage: FeatureClutter Store, Types & Actions")
struct ClutterStoreCoverageTests {
  /// 验证 ClutterTab、ClutterScanScope 与 ClutterFormatting 在正例与边界输入下的展示契约。
  @Test("ClutterTab, ClutterScanScope, and ClutterFormatting handle all cases and boundaries")
  func clutterTypesAndFormattingBoundaries() throws {
    let tabSymbols = Set(ClutterTab.allCases.map(\.systemImage))
    #expect(tabSymbols.count == ClutterTab.allCases.count)
    for tab in ClutterTab.allCases {
      #expect(tab.id == tab.rawValue)
      #expect(!tab.displayName.isEmpty)
      #expect(!tab.systemImage.isEmpty)
    }

    let removableVol = ClutterVolumeOption(
      path: "/Volumes/USBDrive",
      name: "USBDrive",
      isExternal: true,
      isRemovable: true,
      availableBytes: 100,
      totalBytes: 200
    )
    let fixedVol = ClutterVolumeOption(
      path: "/Volumes/RAID",
      name: "RAID",
      isExternal: true,
      isRemovable: false,
      availableBytes: 100,
      totalBytes: 200
    )
    #expect(ClutterScanScope.home.displayName == L10n.tr("clutter.scope.home"))
    #expect(ClutterScanScope.home.scanRoots.isEmpty)
    #expect(ClutterScanScope.home.systemImage == "house.fill")
    #expect(ClutterScanScope.externalVolume(removableVol).displayName == "USBDrive")
    #expect(ClutterScanScope.externalVolume(removableVol).scanRoots == ["/Volumes/USBDrive"])
    #expect(
      ClutterScanScope.externalVolume(removableVol).systemImage == "externaldrive.fill.badge.eject"
    )
    #expect(ClutterScanScope.externalVolume(fixedVol).systemImage == "externaldrive.fill")
    #expect(ClutterScanScope.customFolder(path: "/Users/demo/Projects").displayName == "Projects")
    #expect(ClutterScanScope.customFolder(path: "/").displayName == "/")
    #expect(
      ClutterScanScope.customFolder(path: "/Users/demo/Projects").systemImage == "folder.fill")

    #expect(!ClutterFormatting.formatBytes(1_500_000).isEmpty)
    #expect(ClutterFormatting.formatMetricBytes(0) == "0 B")
    #expect(ClutterFormatting.formatMetricBytes(999) == "999 B")
    #expect(ClutterFormatting.formatMetricBytes(1_000) == "1 KB")
    #expect(ClutterFormatting.formatMetricBytes(25_000_000) == "25 MB")
    #expect(ClutterFormatting.formatMetricBytes(1_500_000_000) == "1.5 GB")
    #expect(ClutterFormatting.formatMetricBytes(2_300_000_000_000) == "2.3 TB")

    let home = FileManager.default.homeDirectoryForCurrentUser.path
    #expect(ClutterFormatting.compactPath(home) == "~")
    #expect(ClutterFormatting.compactPath("\(home)/Downloads/a.dmg") == "~/Downloads/a.dmg")
    #expect(ClutterFormatting.compactPath("\(home)Sibling/a.dmg") == "\(home)Sibling/a.dmg")
    #expect(ClutterFormatting.compactPath("/Volumes/SSD/a.dmg") == "/Volumes/SSD/a.dmg")

    #expect(ClutterFormatting.formatEpochDate(0) == "—")
    #expect(ClutterFormatting.formatEpochDate(-42) == "—")
    let utc = try #require(TimeZone(secondsFromGMT: 0))
    let plus8 = try #require(TimeZone(secondsFromGMT: 8 * 3_600))
    #expect(ClutterFormatting.formatEpochDate(1_704_110_400, timeZone: utc) == "2024-01-01 12:00")
    #expect(ClutterFormatting.formatEpochDate(1_704_110_400, timeZone: plus8) == "2024-01-01 20:00")

    #expect(ClutterFormatting.formatSharpness(82.46) == "82.5")
    #expect(ClutterFormatting.formatSharpness(1_000.0) == "1000")
    #expect(ClutterFormatting.formatSharpness(2_456.7) == "2457")
  }

  /// 构造用于来源排行、多维搜索与父子目录祖先去重校验的综合杂乱报告夹具。
  private func makeRankingAndAncestorReport() -> (
    report: ClutterScanReport,
    parentDir: CleanupItem,
    childInParent: CleanupItem,
    siblingPrefix: CleanupItem
  ) {
    let extraChrome = DownloadClutterItem(
      id: "dl:chrome-2",
      title: "SecondChrome.dmg",
      path: "/Users/demo/Downloads/SecondChrome.dmg",
      sizeBytes: 10_000,
      sourceKind: .chrome,
      sourceLabel: "Chrome",
      itemKind: .installer
    )
    let base = MockOhMyMacEngine.sampleClutterReport
    let parentDir = CleanupItem(
      id: "large:parent",
      category: .largeOldFiles,
      subcategory: "Folder",
      title: "OldArchive",
      targetPath: "/Users/demo/OldArchive",
      resourceID: "/Users/demo/OldArchive",
      sizeBytes: 500_000,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Parent dir"
    )
    let childInParent = CleanupItem(
      id: "large:child",
      category: .largeOldFiles,
      subcategory: "Archive",
      title: "nested.zip",
      targetPath: "/Users/demo/OldArchive/sub/nested.zip",
      resourceID: "/Users/demo/OldArchive/sub/nested.zip",
      sizeBytes: 200_000,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Nested child"
    )
    let siblingPrefix = CleanupItem(
      id: "large:sibling",
      category: .largeOldFiles,
      subcategory: "Archive",
      title: "other.zip",
      targetPath: "/Users/demo/OldArchive2/other.zip",
      resourceID: "/Users/demo/OldArchive2/other.zip",
      sizeBytes: 150_000,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Sibling folder"
    )
    let report = ClutterScanReport(
      scannedRoots: base.scannedRoots,
      availableVolumes: base.availableVolumes,
      downloads: base.downloads + [extraChrome],
      duplicates: base.duplicates,
      largeOldFiles: base.largeOldFiles + [parentDir, childInParent, siblingPrefix],
      aiClutter: base.aiClutter
    )
    return (report, parentDir, childInParent, siblingPrefix)
  }

  /// 验证下载来源计数排序、四标签搜索过滤、冗余重复汇总指标及父子目录祖先去重逻辑。
  @Test("Download source ranking, search filters, duplicate KPIs, and ancestor path deduplication")
  func filteringRankingKPIsAndAncestorDedup() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let emptyStore = ClutterStore(engine: engine, mutationBus: WorkspaceMutationBus())
    #expect(!emptyStore.hasActiveOperations)
    #expect(emptyStore.availableDownloadSources.isEmpty)
    #expect(emptyStore.filteredAiClutter.isEmpty)
    #expect(emptyStore.redundantDuplicateCount == 0)
    #expect(emptyStore.redundantDuplicateBytes == 0)

    emptyStore.isScanning = true
    #expect(emptyStore.hasActiveOperations)
    emptyStore.isScanning = false
    emptyStore.similarState.isTrashing = true
    #expect(emptyStore.hasActiveOperations)
    emptyStore.similarState.isTrashing = false

    let fixture = makeRankingAndAncestorReport()
    let store = ClutterStore(
      engine: engine,
      initialReport: fixture.report,
      mutationBus: WorkspaceMutationBus()
    )

    let sources = store.availableDownloadSources
    #expect(sources.first?.kind == .chrome)
    #expect(sources.first?.count == 2)
    let singleSources = sources.filter { $0.count == 1 }.map(\.kind.rawValue)
    #expect(singleSources == singleSources.sorted())

    #expect(store.redundantDuplicateCount == 2)
    #expect(store.redundantDuplicateBytes == 372_000_000)
    #expect(store.filteredRedundantDuplicateCount == 2)

    store.searchText = "Product-Deck"
    #expect(store.filteredDuplicateGroups.count == 1)
    #expect(store.filteredRedundantDuplicateCount == 2)
    store.searchText = "no-such-match-xyz"
    #expect(store.filteredDuplicateGroups.isEmpty)
    #expect(store.filteredLargeOldFiles.isEmpty)
    #expect(store.filteredAiClutter.isEmpty)

    store.searchText = "ubuntu"
    #expect(store.filteredLargeOldFiles.count == 1)
    store.searchText = "ComfyUI"
    #expect(store.filteredAiClutter.count == 1)
    store.searchText = ""
    #expect(store.filteredAiClutter.count == 4)

    store.clearSelection()
    store.toggleCleanupItemSelection(fixture.parentDir)
    store.toggleCleanupItemSelection(fixture.childInParent)
    store.toggleCleanupItemSelection(fixture.siblingPrefix)
    #expect(store.selectedCount == 2)
    #expect(store.selectedBytes == 650_000)
  }

  /// 验证切换范围自动触发对应标签扫描、策略切换在扫描失败/取消/过期代际时正确回滚策略。
  @Test("Scope rescan dispatch and duplicate policy rollback on scan error, cancel, or stale race")
  func scopeRescanAndDuplicatePolicyFailureRollback() async {
    let engine = ControllableClutterEngine()
    let store = ClutterStore(engine: engine, mutationBus: WorkspaceMutationBus())

    store.selectDuplicatePolicy(.shortestPath)
    #expect(store.duplicatePolicy == .shortestPath)
    #expect(!store.isScanning)

    await store.scanNow()
    #expect(store.report != nil)

    engine.setNextClutterError(OhMyMacEngineError.operationFailed("Permission denied on scan root"))
    store.duplicatePolicy = .preferDocuments
    await store.scanNow(preserveOtherTabSelections: true)
    #expect(store.duplicatePolicy == .shortestPath)
    #expect(store.lastError?.contains("Permission denied") == true)
    #expect(!store.isScanning)

    engine.setNextClutterError(CancellationError())
    store.duplicatePolicy = .oldestCreated
    await store.scanNow(preserveOtherTabSelections: true)
    #expect(store.duplicatePolicy == .shortestPath)
    #expect(store.lastError == nil)
    #expect(!store.isScanning)

    engine.setHoldClutterScans(true)
    store.selectDuplicatePolicy(.preferDocuments)
    await engine.waitForClutterScans(1)
    #expect(store.isScanning)

    let secondScan = Task { @MainActor in
      await store.scanNow(preserveOtherTabSelections: true)
    }
    await engine.waitForClutterScans(2)
    #expect(!engine.recordedCancelledIDs().isEmpty)

    engine.resumeClutterScan(at: 0, with: .success(MockOhMyMacEngine.emptyClutterReport))
    engine.resumeClutterScan(at: 1, with: .success(MockOhMyMacEngine.sampleClutterReport))
    await secondScan.value
    #expect(store.report?.downloads.count == MockOhMyMacEngine.sampleClutterReport.downloads.count)
    #expect(store.duplicatePolicy == .preferDocuments)

    engine.setHoldClutterScans(false)
    store.activeTab = .downloads
    store.selectScope(.customFolder(path: "/Users/demo/Custom"), rescan: true)
    let customSettled = await waitForClutterCondition {
      !store.isScanning && store.report?.scannedRoots == ["/Users/demo/Custom"]
    }
    #expect(customSettled)
    #expect(store.scope == .customFolder(path: "/Users/demo/Custom"))

    store.activeTab = .similarImages
    store.selectScope(.home, rescan: true)
    let similarSettled = await waitForClutterCondition {
      !store.similarState.isScanning && store.similarState.report != nil
    }
    #expect(similarSettled)
    #expect(store.scope == .home)
  }

  /// 验证勾选反转、分标签页安全全选与清空、废纸篓部分/全部失败及已不存在路径的精确回滚与状态更新。
  @Test("Selection toggle/clear, partial/full trash failures, and already-gone reconciliation")
  func selectionToggleTabClearAndTrashErrorOutcomes() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let base = MockOhMyMacEngine.sampleClutterReport
    let failingPath = base.downloads[0].path
    let missingPath = base.downloads[1].path
    let okPath = base.downloads[2].path

    let store = ClutterStore(
      engine: engine,
      initialReport: base,
      initialSimilarReport: MockOhMyMacEngine.makeSampleSimilarImagesReport(sensitivity: .balanced),
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { path in
        if path == failingPath {
          throw OhMyMacEngineError.operationFailed("Disk busy")
        }
        if path == missingPath {
          throw NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
        }
      }
    )

    store.clearSelection()
    let emptySummary = await store.trashSelectedItems()
    #expect(emptySummary.movedCount == 0 && emptySummary.failedCount == 0)

    store.toggleDownloadSelection(base.downloads[0])
    #expect(store.selectedIDs.contains(base.downloads[0].id))
    store.toggleDownloadSelection(base.downloads[0])
    #expect(!store.selectedIDs.contains(base.downloads[0].id))

    let safeAi = try #require(base.aiClutter.first { $0.risk == .safe })
    store.toggleCleanupItemSelection(safeAi)
    #expect(store.selectedIDs.contains(safeAi.id))
    store.toggleCleanupItemSelection(safeAi)
    #expect(!store.selectedIDs.contains(safeAi.id))

    store.activeTab = .aiClutter
    store.selectSafeInCurrentTab()
    #expect(store.selectedIDs.contains(safeAi.id))
    #expect(!store.selectedIDs.contains("ai:ext:lmstudio_models"))

    store.activeTab = .similarImages
    store.selectSafeInCurrentTab()
    #expect(!store.similarState.selectedPhotoIDs.isEmpty)
    store.clearSelectionInCurrentTab()
    #expect(store.similarState.selectedPhotoIDs.isEmpty)
    #expect(store.selectedIDs.contains(safeAi.id))

    store.clearSelection()
    store.toggleDownloadSelection(base.downloads[0])
    let failedSummary = await store.trashSelectedItems()
    #expect(failedSummary.movedCount == 0)
    #expect(failedSummary.failedCount == 1)
    #expect(failedSummary.failures.first?.reason.contains("Disk busy") == true)
    #expect(store.report?.downloads.contains { $0.path == failingPath } == true)
    let failedActivities = try engine.listActivities(limit: 5, module: .clutter)
    #expect(failedActivities.first?.status == .failed)

    store.toggleDownloadSelection(base.downloads[1])
    store.toggleDownloadSelection(base.downloads[2])
    let partialSummary = await store.trashSelectedItems()
    #expect(partialSummary.movedCount == 1)
    #expect(partialSummary.failedCount == 1)
    #expect(partialSummary.alreadyGoneCount == 1)
    #expect(store.report?.downloads.contains { $0.path == okPath } == false)
    #expect(store.report?.downloads.contains { $0.path == missingPath } == false)
    #expect(store.report?.downloads.contains { $0.path == failingPath } == true)
    let partialActivities = try engine.listActivities(limit: 5, module: .clutter)
    #expect(partialActivities.first?.status == .partial)
  }

  /// 构造包含已缺失临时下载、三副本重复组、外置卷文件与云盘文件的跨总线裁剪夹具。
  private func makeBusPromotionFixture(missingTempPath: String) -> (
    report: ClutterScanReport,
    missingItem: DownloadClutterItem,
    dup1: CleanupItem,
    dup2: CleanupItem,
    dup3: CleanupItem,
    volItem: CleanupItem,
    cloudItem: CleanupItem
  ) {
    let missingItem = DownloadClutterItem(
      id: "dl:missing-temp",
      title: "missing.tmp",
      path: missingTempPath,
      sizeBytes: 4_096,
      sourceKind: .directOrUnknown,
      sourceLabel: "Direct",
      itemKind: .other
    )
    let dup1 = CleanupItem(
      id: "dup:p1", category: .duplicateFiles, subcategory: "Primary", title: "A.pdf",
      targetPath: "/Users/demo/Docs/A.pdf", resourceID: "/Users/demo/Docs/A.pdf",
      sizeBytes: 100_000, risk: .protected, action: .advisoryOnly, recommendedSelected: false,
      reason: "Primary", groupID: "g1", groupTitle: "A.pdf", isGroupPrimary: true
    )
    let dup2 = CleanupItem(
      id: "dup:p2", category: .duplicateFiles, subcategory: "Copy", title: "A-copy1.pdf",
      targetPath: "/Users/demo/Docs/A-copy1.pdf", resourceID: "/Users/demo/Docs/A-copy1.pdf",
      sizeBytes: 100_000, risk: .safe, action: .moveToTrash, recommendedSelected: true,
      reason: "Copy 1", groupID: "g1", groupTitle: "A.pdf", isGroupPrimary: false
    )
    let dup3 = CleanupItem(
      id: "dup:p3", category: .duplicateFiles, subcategory: "Copy", title: "A-copy2.pdf",
      targetPath: "/Users/demo/Docs/A-copy2.pdf", resourceID: "/Users/demo/Docs/A-copy2.pdf",
      sizeBytes: 100_000, risk: .safe, action: .moveToTrash, recommendedSelected: true,
      reason: "Copy 2", groupID: "g1", groupTitle: "A.pdf", isGroupPrimary: false
    )
    let volItem = CleanupItem(
      id: "large:vol", category: .largeOldFiles, subcategory: "Video", title: "clip.mov",
      targetPath: "/Volumes/StudioSSD/clip.mov", resourceID: "/Volumes/StudioSSD/clip.mov",
      sizeBytes: 800_000, risk: .reviewRequired, action: .moveToTrash, recommendedSelected: false,
      reason: "Large video"
    )
    let cloudItem = CleanupItem(
      id: "large:cloud", category: .largeOldFiles, subcategory: "Archive", title: "cloud.zip",
      targetPath: "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/cloud.zip",
      resourceID: "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/cloud.zip",
      sizeBytes: 500_000, risk: .reviewRequired, action: .moveToTrash, recommendedSelected: false,
      reason: "Cloud archive"
    )
    let report = ClutterScanReport(
      scannedRoots: ["/Users/demo"],
      availableVolumes: MockOhMyMacEngine.sampleClutterVolumes,
      downloads: [missingItem],
      duplicates: [dup1, dup2, dup3],
      largeOldFiles: [volItem, cloudItem]
    )
    return (report, missingItem, dup1, dup2, dup3, volItem, cloudItem)
  }

  /// 验证默认废纸篓路径对已不存在临时文件静默归类为 alreadyGone、非法预览路径被拦截，以及外部总线触发主副本晋升与卷裁剪。
  @Test(
    "Default trash reconciles missing file, invalid preview paths no-op, and bus promotes duplicate primary"
  )
  func defaultTrashMissingFileAndBusPrimaryPromotion() async throws {
    let missingTempPath = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-clutter-missing-\(UUID().uuidString).tmp").path
    let fixture = makeBusPromotionFixture(missingTempPath: missingTempPath)
    let bus = WorkspaceMutationBus()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(engine: engine, initialReport: fixture.report, mutationBus: bus)

    store.quickLookFile(at: "relative/not-absolute.txt")
    store.quickLookFile(at: missingTempPath)
    store.revealInFinder(path: "relative/not-absolute.txt")
    #expect(store.previewURL == nil)

    store.clearSelection()
    store.toggleDownloadSelection(fixture.missingItem)
    let summary = await store.trashSelectedItems()
    #expect(summary.movedCount == 0)
    #expect(summary.failedCount == 0)
    #expect(summary.alreadyGoneCount == 1)
    #expect(store.report?.downloads.isEmpty == true)
    #expect(try engine.listActivities(limit: 10, module: .clutter).isEmpty)

    store.selectedIDs.insert(fixture.dup2.id)
    store.selectedIDs.insert(fixture.dup3.id)
    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: [],
        paths: [fixture.dup1.targetPath],
        movedToTrash: true
      )
    )
    let remainingDups = store.report?.duplicates ?? []
    #expect(remainingDups.count == 2)
    #expect(remainingDups[0].id == fixture.dup2.id)
    #expect(remainingDups[0].isGroupPrimary)
    #expect(!remainingDups[0].recommendedSelected)
    #expect(!store.selectedIDs.contains(fixture.dup2.id))
    #expect(store.selectedIDs.contains(fixture.dup3.id))

    bus.publish(.cloudFilesEvicted(paths: [fixture.cloudItem.targetPath]))
    #expect(store.report?.largeOldFiles.contains { $0.id == fixture.cloudItem.id } == false)

    bus.publish(.ignoreRulesChanged(addedTargets: [fixture.dup3.targetPath]))
    #expect(store.report?.duplicates.isEmpty == true)

    bus.publish(.volumeEjected(source: .settings, mountPaths: ["/Volumes/StudioSSD"]))
    #expect(store.scope == .home)
    #expect(store.report?.largeOldFiles.contains { $0.id == fixture.volItem.id } == false)
  }
}
