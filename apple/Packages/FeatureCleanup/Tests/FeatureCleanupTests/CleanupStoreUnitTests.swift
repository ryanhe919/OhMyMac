// 验证深度清理状态管理器的扫描生命周期、筛选排序、勾选保护、配置持久化与执行隔离。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureCleanup

/// 覆盖深度清理状态管理器核心逻辑与安全不变量的单元测试套件。
@MainActor
@Suite("Unit: FeatureCleanup Store")
struct CleanupStoreUnitTests {
  /// 封装主副本与批量勾选测试使用的样本条目集合。
  private struct GroupFixtures {
    let primaryDup: CleanupItem
    let secondaryDup: CleanupItem
    let reviewItem: CleanupItem
    let safeCache: CleanupItem

    var report: CleanupScanReport {
      MockOhMyMacEngine.makeReport(
        items: [primaryDup, secondaryDup, reviewItem, safeCache],
        dockerRuntime: nil,
        dockerAvailable: false
      )
    }
  }

  /// 封装批量清理执行与错误隔离测试使用的混合动作条目集合。
  private struct ExecutionFixtures {
    let okTrash: CleanupItem
    let failedTrash: CleanupItem
    let okCLI: CleanupItem
    let failedCLI: CleanupItem
    let protectedItem: CleanupItem

    var report: CleanupScanReport {
      MockOhMyMacEngine.makeReport(
        items: [okTrash, failedTrash, okCLI, failedCLI, protectedItem],
        dockerRuntime: "OrbStack",
        dockerAvailable: true
      )
    }
  }

  /// 验证扫描生命周期状态流转、进度更新、异常恢复与重入保护。
  @Test("Scan lifecycle transitions, selection reconciliation, error recovery, and reentry guard")
  func scanLifecycleAndErrorRecovery() async {
    let progressEvents = [
      ScanProgressEvent(
        stage: "stale_project_artifacts",
        message: "Scanning projects",
        completedSteps: 1,
        totalSteps: 2,
        discoveredCount: 5
      ),
      ScanProgressEvent(
        stage: "completed",
        message: "Completed",
        completedSteps: 2,
        totalSteps: 2,
        discoveredCount: UInt32(MockOhMyMacEngine.sampleCleanupItems.count)
      ),
    ]
    let engine = StubCleanupEngine(
      cachedReport: nil,
      nextScanReport: MockOhMyMacEngine.sampleCleanupReport,
      scanProgressEvents: progressEvents
    )
    let store = CleanupStore(
      engine: engine, initialSelection: "obsolete-item-id", mutationBus: WorkspaceMutationBus())
    #expect(store.report == nil)
    #expect(store.allItems.isEmpty)
    #expect(store.totalReclaimableBytes == 0)
    #expect(store.selectedCount == 0)

    await store.scan()
    #expect(!store.isScanning)
    #expect(store.lastError == nil)
    #expect(store.report == MockOhMyMacEngine.sampleCleanupReport)
    #expect(store.selectedItemID == nil)
    #expect(engine.scanCallCount == 1)

    let retainedID = MockOhMyMacEngine.sampleCleanupItems[0].id
    store.selectedItemID = retainedID
    engine.setNextScan(error: "Disk probe timed out")
    await store.scan()
    #expect(!store.isScanning)
    #expect(store.lastError == "Disk probe timed out")
    #expect(store.report == MockOhMyMacEngine.sampleCleanupReport)
    #expect(store.selectedItemID == retainedID)

    let busyStore = CleanupStore(
      engine: engine, initialIsScanning: true, mutationBus: WorkspaceMutationBus())
    await busyStore.scan()
    #expect(engine.scanCallCount == 2)
  }

  /// 验证分类筛选、隐藏受保护项、风险排序、多字段关键词搜索与筛选重置。
  @Test("Category filtering, risk summaries, multi-field search, and all sort orders")
  func filteringRiskSummariesSearchAndSorting() {
    let items = MockOhMyMacEngine.sampleCleanupItems
    let report = MockOhMyMacEngine.sampleCleanupReport
    let store = CleanupStore(
      engine: StubCleanupEngine(), initialReport: report, mutationBus: WorkspaceMutationBus())

    #expect(CleanupFilter.allCases.count == CleanupCategory.allCases.count + 1)
    #expect(store.filteredItems.count == items.count)
    #expect(store.totalReclaimableBytes == report.totalReclaimableBytes)

    store.selectedFilter = .category(.staleProjectArtifacts)
    #expect(store.filteredItems.count == 3)
    let staleSummary = store.summary(for: .staleProjectArtifacts)
    #expect(staleSummary?.itemCount == 3)
    #expect(staleSummary?.protectedCount == 1)
    #expect(staleSummary?.reclaimableBytes == 4_600_000_000)

    store.showProtectedAndAdvisory = false
    #expect(store.filteredItems.count == 2)
    let onlySelectableVisible = store.filteredItems.allSatisfy(\.isSelectable)
    #expect(onlySelectableVisible)

    let dupAndInstallerBytes = store.bytes(for: [.duplicateFiles, .oldInstallers])
    #expect(dupAndInstallerBytes == 245_000_000 + 662_000_000)
    #expect(store.itemCount(for: [.duplicateFiles, .oldInstallers]) == 4)

    store.clearFilters()
    #expect(store.selectedFilter == .all)
    #expect(store.showProtectedAndAdvisory)

    store.sortOrder = .riskThenSize
    let sortedRisks = store.filteredItems.map(\.risk)
    let firstReview = sortedRisks.firstIndex(of: .reviewRequired)
    let firstProtected = sortedRisks.firstIndex(of: .protected)
    #expect(firstReview != nil && firstProtected != nil)
    if let firstReview, let firstProtected {
      #expect(firstReview < firstProtected)
    }

    store.sortOrder = .inactiveDaysDescending
    let inactiveDays = store.filteredItems.map { $0.inactiveDays ?? 0 }
    #expect(inactiveDays == inactiveDays.sorted(by: >))

    store.sortOrder = .nameAscending
    let sortedTitles = store.filteredItems.map(\.title)
    let expectedTitles = sortedTitles.sorted {
      $0.localizedCaseInsensitiveCompare($1) == .orderedAscending
    }
    #expect(sortedTitles == expectedTitles)

    store.searchText = "  LEGACY-NLP  "
    #expect(store.filteredItems.map(\.id) == [items[0].id])

    store.searchText = "/.cache/uv"
    #expect(store.filteredItems.map(\.id) == ["devcache:uv_cache"])

    store.searchText = "BuildKit"
    #expect(store.filteredItems.map(\.id) == ["docker:build_cache"])

    store.searchText = "BLAKE3"
    #expect(store.filteredItems.count == 1)

    store.searchText = "多版本安装包"
    #expect(store.filteredItems.count == 2)

    store.searchText = "nonexistent-cleanup-token"
    #expect(store.filteredItems.isEmpty)

    store.clearFilters()
    #expect(store.searchText.isEmpty)
    #expect(store.filteredItems.count == items.count)
  }

  /// 验证受保护条目与只读建议条目绝不能被默认预选、手动勾选或批量勾选进入执行队列。
  @Test("Protected and advisory items can never be selected or executed")
  func protectedAndAdvisoryItemsNeverSelectableOrExecutable() async {
    let protectedTrashItem = CleanupItem(
      id: "protected:daemon",
      category: .staleProjectArtifacts,
      subcategory: "Python (.venv)",
      title: "active-daemon / .venv",
      targetPath: "/Users/test/active-daemon/.venv",
      resourceID: "/Users/test/active-daemon/.venv",
      sizeBytes: 500_000_000,
      risk: .protected,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Active daemon detected",
      protectionReason: "Running PID"
    )
    let advisorySafeItem = CleanupItem(
      id: "advisory:snapshots",
      category: .systemAndAppCaches,
      subcategory: "Snapshots",
      title: "APFS Snapshots",
      targetPath: "/",
      resourceID: "advisory:snapshots",
      sizeBytes: 900_000_000,
      risk: .safe,
      action: .advisoryOnly,
      recommendedSelected: true,
      reason: "Advisory reminder only"
    )
    let report = MockOhMyMacEngine.makeReport(
      items: [protectedTrashItem, advisorySafeItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let engine = StubCleanupEngine()
    let store = CleanupStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())

    #expect(store.selectedIDs.isEmpty)
    #expect(store.selectedItems.isEmpty)
    #expect(!store.canSelect(protectedTrashItem))
    #expect(!store.canSelect(advisorySafeItem))

    store.toggleSelection(for: protectedTrashItem)
    store.toggleSelection(for: advisorySafeItem)
    store.selectAllSafeInCurrentFilter()

    #expect(store.selectedIDs.isEmpty)
    #expect(store.selectedItems.isEmpty)
    #expect(store.selectedCount == 0)
    #expect(store.selectedBytes == 0)

    let summary = await store.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(
      summary
        == CleanupExecutionSummary(
          succeededCount: 0,
          failedCount: 0,
          freedBytes: 0,
          outcomes: []
        )
    )
    #expect(engine.validatedPaths.isEmpty)
    #expect(engine.executedCLIRequests.isEmpty)
  }

  /// 验证主副本默认不预选安全不变量、批量筛选勾选隔离以及重复文件留一保护规则。
  @Test(
    "Group primaries are never preselected, duplicate keep-one guard holds, and batch selection scopes to filter"
  )
  func groupPrimaryInvariantKeepOneGuardAndBatchSelection() {
    let fixtures = makeGroupFixtures()
    let store = CleanupStore(
      engine: StubCleanupEngine(), initialReport: fixtures.report,
      mutationBus: WorkspaceMutationBus())

    #expect(!store.selectedIDs.contains(fixtures.primaryDup.id))
    #expect(store.selectedIDs == [fixtures.secondaryDup.id, fixtures.safeCache.id])
    #expect(store.siblings(for: fixtures.primaryDup).count == 2)
    #expect(store.siblings(for: fixtures.safeCache).isEmpty)

    #expect(!store.canSelect(fixtures.primaryDup))
    store.toggleSelection(for: fixtures.primaryDup)
    #expect(!store.selectedIDs.contains(fixtures.primaryDup.id))
    #expect(store.selectionGuardNotice != nil)
    store.dismissGuardNotice()
    #expect(store.selectionGuardNotice == nil)

    store.toggleSelection(for: fixtures.secondaryDup)
    #expect(!store.selectedIDs.contains(fixtures.secondaryDup.id))
    #expect(store.canSelect(fixtures.primaryDup))
    store.toggleSelection(for: fixtures.primaryDup)
    #expect(store.selectedIDs.contains(fixtures.primaryDup.id))
    #expect(!store.canSelect(fixtures.secondaryDup))

    store.selectedFilter = .category(.devToolCaches)
    store.clearSelectionInCurrentFilter()
    #expect(!store.selectedIDs.contains(fixtures.safeCache.id))
    #expect(store.selectedIDs.contains(fixtures.primaryDup.id))

    store.selectAllSafeInCurrentFilter()
    #expect(store.selectedIDs.contains(fixtures.safeCache.id))
    #expect(!store.selectedIDs.contains(fixtures.reviewItem.id))

    store.selectedFilter = .all
    store.clearSelectionInCurrentFilter()
    #expect(store.selectedIDs.isEmpty)
    store.selectAllSafeInCurrentFilter()
    #expect(store.selectedIDs == [fixtures.secondaryDup.id, fixtures.safeCache.id])
    #expect(!store.selectedIDs.contains(fixtures.primaryDup.id))
    #expect(!store.selectedIDs.contains(fixtures.reviewItem.id))
  }

  /// 验证配置保存、默认重置、忽略路径持久化和单副本主项自动裁剪及错误上报。
  @Test("Config persistence, default reset, ignore path handling, and singleton primary pruning")
  func configPersistenceAndIgnoreItemFlow() {
    let primaryInstaller = CleanupItem(
      id: "inst:new",
      category: .oldInstallers,
      subcategory: "Latest",
      title: "App-2.0.dmg",
      targetPath: "/Users/test/Downloads/App-2.0.dmg",
      resourceID: "/Users/test/Downloads/App-2.0.dmg",
      sizeBytes: 200_000_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Latest installer",
      groupID: "inst:app",
      isGroupPrimary: true
    )
    let oldInstaller = CleanupItem(
      id: "inst:old",
      category: .oldInstallers,
      subcategory: "Old",
      title: "App-1.0.dmg",
      targetPath: "/Users/test/Downloads/App-1.0.dmg",
      resourceID: "/Users/test/Downloads/App-1.0.dmg",
      sizeBytes: 180_000_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Superseded installer",
      groupID: "inst:app",
      isGroupPrimary: false
    )
    let dockerImage = CleanupItem(
      id: "docker:img-1",
      category: .dockerSlimming,
      subcategory: "Image",
      title: "alpine:3.18",
      targetPath: "docker://image/img-1",
      resourceID: "sha256:img-1",
      sizeBytes: 50_000_000,
      risk: .safe,
      action: .dockerImageRemove,
      recommendedSelected: true,
      reason: "Unused image"
    )
    let report = MockOhMyMacEngine.makeReport(
      items: [primaryInstaller, oldInstaller, dockerImage],
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )

    let engine = StubCleanupEngine()
    let store = CleanupStore(
      engine: engine,
      initialReport: report,
      initialSelection: oldInstaller.id, mutationBus: WorkspaceMutationBus()
    )

    var updated = store.config
    updated.staleProjectDays = 60
    updated.duplicateMinBytes = 4_194_304
    store.saveConfig(updated)
    #expect(store.config.staleProjectDays == 60)
    #expect(store.config.duplicateMinBytes == 4_194_304)
    #expect(store.lastError == nil)
    #expect(engine.savedConfigs.count == 1)

    store.resetDefaultConfig()
    #expect(store.config == CleanupConfig())
    #expect(engine.savedConfigs.count == 2)

    store.ignoreItem(oldInstaller)
    #expect(engine.ignoredKeys == [oldInstaller.targetPath])
    #expect(store.config.ignoredPaths.contains(oldInstaller.targetPath))
    #expect(store.selectedItemID == nil)
    #expect(store.allItems.map(\.id) == [dockerImage.id])
    #expect(store.totalReclaimableBytes == dockerImage.sizeBytes)

    store.ignoreItem(dockerImage)
    #expect(engine.ignoredKeys == [oldInstaller.targetPath, dockerImage.resourceID])
    #expect(store.allItems.isEmpty)
    #expect(store.totalReclaimableBytes == 0)

    let failingEngine = StubCleanupEngine(
      saveConfigError: "Read-only config file",
      ignorePathError: "Disk full"
    )
    let failingStore = CleanupStore(
      engine: failingEngine, initialReport: report, mutationBus: WorkspaceMutationBus())
    failingStore.saveConfig(updated)
    #expect(failingStore.lastError != nil)
    #expect(failingStore.config == CleanupConfig())

    failingStore.ignoreItem(dockerImage)
    #expect(failingStore.lastError != nil)
    #expect(failingStore.allItems.count == 3)
  }

  /// 验证批量清理执行后的释放字节汇总、跨动作错误隔离与本地报告同步更新。
  @Test("Cleanup execution summarizes freed bytes and isolates per-item CLI and trash failures")
  func executeSelectedCleanupAggregationAndErrorIsolation() async throws {
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cleanup-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    let trashableFile = tempDir.appendingPathComponent("temp-artifact-\(UUID().uuidString).bin")
    try Data(repeating: 0xAB, count: 1_024).write(to: trashableFile)
    let trashedCandidate = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(".Trash")
      .appendingPathComponent(trashableFile.lastPathComponent)
    defer {
      try? FileManager.default.removeItem(at: tempDir)
      try? FileManager.default.removeItem(at: trashedCandidate)
    }

    let fixtures = makeExecutionFixtures(trashPath: trashableFile.path)
    let engine = StubCleanupEngine(
      failedCLIItemIDs: [fixtures.failedCLI.id],
      blockedTrashPaths: [fixtures.failedTrash.targetPath]
    )
    let store = CleanupStore(
      engine: engine, initialReport: fixtures.report, mutationBus: WorkspaceMutationBus())
    #expect(store.selectedTrashItems.count == 2)
    #expect(store.selectedIrreversibleCLIItems.count == 2)
    #expect(store.selectedCount == 4)

    let summary = await store.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(!store.isExecutingCleanup)
    #expect(store.executionStatusText == nil)
    #expect(store.lastExecutionSummary == summary)
    #expect(summary.succeededCount == 2)
    #expect(summary.failedCount == 2)
    #expect(summary.freedBytes == fixtures.okTrash.sizeBytes + fixtures.okCLI.sizeBytes)
    #expect(summary.outcomes.count == 4)

    let remainingIDs = Set(store.allItems.map(\.id))
    #expect(
      remainingIDs == [fixtures.failedTrash.id, fixtures.failedCLI.id, fixtures.protectedItem.id]
    )
    #expect(store.selectedIDs == [fixtures.failedTrash.id, fixtures.failedCLI.id])
    #expect(
      store.totalReclaimableBytes == fixtures.failedTrash.sizeBytes + fixtures.failedCLI.sizeBytes
    )
    #expect(!engine.validatedPaths.contains(fixtures.protectedItem.targetPath))
    #expect(
      engine.executedCLIRequests.map(\.itemID).sorted()
        == [fixtures.failedCLI.id, fixtures.okCLI.id]
    )

    store.dismissExecutionSummary()
    #expect(store.lastExecutionSummary == nil)
  }

  /// 验证深度清理格式化与分类强调色辅助函数覆盖全部清理分类。
  @Test("Cleanup formatting and category tints cover all CleanupCategory cases")
  func cleanupFormattingAndCategoryTints() {
    #expect(!formatBytes(0).isEmpty)
    #expect(!formatBytes(1_073_741_824).isEmpty)
    for category in CleanupCategory.allCases {
      let tint = cleanupCategoryTint(category)
      #expect(tint == cleanupCategoryTint(category))
    }
  }

  /// 构建重复分组主副本、风险复核项与安全缓存样本集合。
  private func makeGroupFixtures() -> GroupFixtures {
    GroupFixtures(
      primaryDup: CleanupItem(
        id: "dup:primary",
        category: .duplicateFiles,
        subcategory: "Primary",
        title: "Report.pdf",
        targetPath: "/Users/test/Documents/Report.pdf",
        resourceID: "/Users/test/Documents/Report.pdf",
        sizeBytes: 120_000_000,
        risk: .safe,
        action: .moveToTrash,
        recommendedSelected: true,
        reason: "Primary copy",
        groupID: "dup:group-1",
        groupTitle: "Report.pdf",
        isGroupPrimary: true
      ),
      secondaryDup: CleanupItem(
        id: "dup:copy-1",
        category: .duplicateFiles,
        subcategory: "Duplicate",
        title: "Report (1).pdf",
        targetPath: "/Users/test/Downloads/Report (1).pdf",
        resourceID: "/Users/test/Downloads/Report (1).pdf",
        sizeBytes: 120_000_000,
        risk: .safe,
        action: .moveToTrash,
        recommendedSelected: true,
        reason: "Duplicate copy",
        groupID: "dup:group-1",
        groupTitle: "Report.pdf",
        isGroupPrimary: false
      ),
      reviewItem: CleanupItem(
        id: "ai:model-1",
        category: .aiModelsAndCaches,
        subcategory: "HF",
        title: "ModelWeights",
        targetPath: "/Users/test/.cache/hf/model",
        resourceID: "/Users/test/.cache/hf/model",
        sizeBytes: 400_000_000,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Review before delete"
      ),
      safeCache: CleanupItem(
        id: "cache:uv",
        category: .devToolCaches,
        subcategory: "uv",
        title: "uv cache",
        targetPath: "/Users/test/.cache/uv",
        resourceID: "/Users/test/.cache/uv",
        sizeBytes: 300_000_000,
        risk: .safe,
        action: .moveToTrash,
        recommendedSelected: true,
        reason: "Safe cache"
      )
    )
  }

  /// 构建包含成功和失败废纸篓、命令行清理及受保护项的执行测试样本。
  private func makeExecutionFixtures(trashPath: String) -> ExecutionFixtures {
    ExecutionFixtures(
      okTrash: CleanupItem(
        id: "trash:ok",
        category: .devToolCaches,
        subcategory: "Cache",
        title: "Temporary Cache File",
        targetPath: trashPath,
        resourceID: trashPath,
        sizeBytes: 1_048_576,
        risk: .safe,
        action: .moveToTrash,
        recommendedSelected: true,
        reason: "Safe temp cache"
      ),
      failedTrash: CleanupItem(
        id: "trash:fail",
        category: .devToolCaches,
        subcategory: "Cache",
        title: "Blocked Cache",
        targetPath: "/System/Blocked/FakePath",
        resourceID: "/System/Blocked/FakePath",
        sizeBytes: 2_097_152,
        risk: .safe,
        action: .moveToTrash,
        recommendedSelected: true,
        reason: "Blocked path test"
      ),
      okCLI: CleanupItem(
        id: "cli:ok",
        category: .dockerSlimming,
        subcategory: "Image",
        title: "old-image:1.0",
        targetPath: "docker://image/ok",
        resourceID: "sha256:ok",
        sizeBytes: 3_145_728,
        risk: .safe,
        action: .dockerImageRemove,
        recommendedSelected: true,
        reason: "Unused image"
      ),
      failedCLI: CleanupItem(
        id: "cli:fail",
        category: .dockerSlimming,
        subcategory: "Volume",
        title: "busy-volume",
        targetPath: "docker://volume/fail",
        resourceID: "vol-fail",
        sizeBytes: 4_194_304,
        risk: .safe,
        action: .dockerVolumeRemove,
        recommendedSelected: true,
        reason: "Unused volume"
      ),
      protectedItem: CleanupItem(
        id: "prot:1",
        category: .staleProjectArtifacts,
        subcategory: "Python",
        title: "running-service/.venv",
        targetPath: "/Users/test/running-service/.venv",
        resourceID: "/Users/test/running-service/.venv",
        sizeBytes: 9_000_000,
        risk: .protected,
        action: .advisoryOnly,
        recommendedSelected: true,
        reason: "Active service"
      )
    )
  }
}
