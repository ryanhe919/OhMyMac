// 验证杂乱整理状态容器的跨标签主副本保护、规范路径去重与剪枝、四策略切换、三维筛选、Ollama 处理及活动持久化。

import FeatureClutter
import Foundation
import OhMyMacCore
import Testing

/// 记录后台移入废纸篓线程校验与执行路径的并发安全测试探针。
private final class TrashThreadProbe: @unchecked Sendable {
  private let lock = NSLock()
  private var paths: [String] = []
  private var executedOffMainThread = true

  /// 记录一次废纸篓执行调用的路径及其是否脱离主线程运行。
  func record(path: String, isMainThread: Bool) {
    lock.withLock {
      paths.append(path)
      if isMainThread {
        executedOffMainThread = false
      }
    }
  }

  /// 读取累计记录的执行路径列表与全量脱离主线程断言结果。
  func snapshot() -> (paths: [String], allOffMainThread: Bool) {
    lock.withLock { (paths, executedOffMainThread) }
  }
}

/// 个人杂乱文件整理状态容器核心单元测试套件。
@MainActor
@Suite("Unit: FeatureClutter Store Behavior & Safety Guards")
struct ClutterStoreUnitTests {
  /// 验证下载目录按来源、内容类型与搜索词多维筛选以及受保护项拦截逻辑。
  @Test("Downloads source, kind, and search filters work cleanly and block protected items")
  func downloadsFiltersAndProtectionGuard() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let protectedDownload = DownloadClutterItem(
      id: "dl:protected",
      title: "Protected.pkg",
      path: "/System/Protected.pkg",
      sizeBytes: 50_000_000,
      sourceKind: .appStoreOrInstaller,
      sourceLabel: "商店与安装器",
      itemKind: .installer,
      isProtected: true
    )
    let base = MockOhMyMacEngine.sampleClutterReport
    let customReport = ClutterScanReport(
      scannedRoots: base.scannedRoots,
      availableVolumes: base.availableVolumes,
      downloads: base.downloads + [protectedDownload],
      duplicates: base.duplicates,
      largeOldFiles: base.largeOldFiles,
      aiClutter: base.aiClutter,
      totalReclaimableBytes: base.totalReclaimableBytes,
      warnings: [],
      durationMs: 20,
      scannedAtEpochSecs: 1_766_550_000
    )
    let store = ClutterStore(
      engine: engine, initialReport: customReport, mutationBus: WorkspaceMutationBus())

    #expect(store.filteredDownloads.count == 6)

    store.downloadSourceFilter = .slack
    #expect(store.filteredDownloads.count == 1)
    #expect(store.filteredDownloads[0].title == "Q4-Design-Assets.zip")

    store.downloadSourceFilter = nil
    store.downloadKindFilter = .installer
    #expect(store.filteredDownloads.count == 3)

    store.searchText = "Docker"
    #expect(store.filteredDownloads.count == 1)
    #expect(store.filteredDownloads[0].sourceKind == .chrome)

    #expect(!store.canSelectDownload(protectedDownload))
    store.toggleDownloadSelection(protectedDownload)
    #expect(!store.selectedIDs.contains(protectedDownload.id))
    #expect(store.guardNotice != nil)
  }

  /// 验证四种重复文件保留策略切换能实际改变主副本身份、保留其他标签页选择并锁定唯一主副本。
  @Test("All 4 duplicate retention policies switch primary identity and lock primary copies")
  func duplicateRetentionPoliciesAndPrimaryLock() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(
      engine: engine, initialReport: MockOhMyMacEngine.sampleClutterReport,
      mutationBus: WorkspaceMutationBus())
    let dockerID = "dl:dmg-chrome"
    let dockerItem = try #require(store.report?.downloads.first { $0.id == dockerID })
    store.toggleDownloadSelection(dockerItem)
    #expect(store.selectedIDs.contains(dockerID))

    let expectedTitles: [(DuplicateRetentionPolicy, String)] = [
      (.newestModified, "Product-Deck (1).pdf"),
      (.oldestCreated, "deck.pdf"),
      (.shortestPath, "deck.pdf"),
      (.preferDocuments, "Product-Deck.pdf"),
    ]
    for (policy, expectedPrimaryTitle) in expectedTitles {
      store.duplicatePolicy = policy
      await store.scanNow(preserveOtherTabSelections: true)

      let groups = store.filteredDuplicateGroups
      #expect(groups.count == 1)
      let members = groups[0].items
      #expect(members.count == 3)

      let primaries = members.filter(\.isGroupPrimary)
      #expect(primaries.count == 1)
      let primary = primaries[0]
      #expect(primary.title == expectedPrimaryTitle)
      #expect(!store.canSelectCleanupItem(primary))
      #expect(!store.selectedIDs.contains(primary.id))
      #expect(store.selectedIDs.contains(dockerID))

      store.toggleCleanupItemSelection(primary)
      #expect(!store.selectedIDs.contains(primary.id))
      #expect(store.guardNotice != nil)
    }

    let requests = engine.clutterMock.capturedRequests()
    #expect(requests.map(\.duplicatePolicy) == DuplicateRetentionPolicy.allCases)
    #expect(requests.allSatisfy { $0.largeFileMinDays == 0 })
  }

  /// 验证跨标签主副本保护、规范路径去重与废纸篓全标签剪枝，绝不删除主副本也不重复调用移入废纸篓。
  @Test(
    "Cross-tab primary lock, path dedup, and full cross-tab pruning prevent double trash and ghost rows"
  )
  func crossTabPrimaryProtectionAndPathDedupPruning() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let probe = TrashThreadProbe()
    let primaryPath = "/Users/demo/Downloads/SharedPrimary.dmg"
    let redundantPath = "/Users/demo/Downloads/SharedRedundant.dmg"
    let report = makeCrossTabReport(primaryPath: primaryPath, redundantPath: redundantPath)
    let dlPrimary = report.downloads[0]
    let dlRedundant = report.downloads[1]
    let dupPrimary = report.duplicates[0]
    let largePrimary = report.largeOldFiles[0]
    let largeRedundant = report.largeOldFiles[1]
    let store = ClutterStore(
      engine: engine,
      initialReport: report,
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { path in
        probe.record(path: path, isMainThread: Thread.isMainThread)
      }
    )

    #expect(store.totalReclaimableBytes == 600_000_000)
    #expect(store.totalActionableCount == 1)
    #expect(!store.canSelectDownload(dlPrimary))
    #expect(!store.canSelectCleanupItem(largePrimary))
    #expect(store.canSelectDownload(dlRedundant))
    #expect(store.canSelectCleanupItem(largeRedundant))

    store.activeTab = .downloads
    store.selectSafeInCurrentTab()
    store.activeTab = .largeOld
    store.selectSafeInCurrentTab()
    store.selectedIDs.insert(dlPrimary.id)
    store.selectedIDs.insert(dupPrimary.id)
    store.selectedIDs.insert(largePrimary.id)

    #expect(store.selectedCount == 1)
    #expect(store.selectedBytes == 600_000_000)

    let summary = await store.trashSelectedItems()
    let snapshot = probe.snapshot()
    #expect(snapshot.allOffMainThread)
    #expect(snapshot.paths == [redundantPath])
    #expect(!snapshot.paths.contains(primaryPath))
    #expect(summary.movedCount == 1)
    #expect(summary.freedBytes == 600_000_000)
    #expect(store.report?.downloads.map(\.path) == [primaryPath])
    #expect(store.report?.largeOldFiles.map(\.targetPath) == [primaryPath])
    #expect(store.report?.duplicates.isEmpty == true)
  }

  /// 构造跨 Downloads、Duplicates 与 Large & Old 三标签共享同一路径的测试报告夹具。
  private func makeCrossTabReport(primaryPath: String, redundantPath: String) -> ClutterScanReport {
    let dlPrimary = DownloadClutterItem(
      id: "dl:shared-primary",
      title: "SharedPrimary.dmg",
      path: primaryPath,
      sizeBytes: 600_000_000,
      sourceKind: .safari,
      sourceLabel: "Safari",
      itemKind: .installer,
      inactiveDays: 90,
      isProtected: false
    )
    let dlRedundant = DownloadClutterItem(
      id: "dl:shared-redundant",
      title: "SharedRedundant.dmg",
      path: redundantPath,
      sizeBytes: 600_000_000,
      sourceKind: .chrome,
      sourceLabel: "Chrome",
      itemKind: .installer,
      inactiveDays: 90,
      isProtected: false
    )
    let dupPrimary = CleanupItem(
      id: "dup:shared-primary",
      category: .duplicateFiles,
      subcategory: "受保护主副本",
      title: "SharedPrimary.dmg",
      targetPath: primaryPath,
      resourceID: primaryPath,
      sizeBytes: 600_000_000,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "主副本",
      groupID: "dup:shared",
      groupTitle: "SharedPrimary.dmg",
      isGroupPrimary: true
    )
    let dupRedundant = CleanupItem(
      id: "dup:shared-redundant",
      category: .duplicateFiles,
      subcategory: "完全重复副本",
      title: "SharedRedundant.dmg",
      targetPath: redundantPath,
      resourceID: redundantPath,
      sizeBytes: 600_000_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "重复副本",
      groupID: "dup:shared",
      groupTitle: "SharedPrimary.dmg",
      isGroupPrimary: false
    )
    let largePrimary = CleanupItem(
      id: "large:shared-primary",
      category: .largeOldFiles,
      subcategory: "磁盘镜像 (.dmg)",
      title: "SharedPrimary.dmg",
      targetPath: primaryPath,
      resourceID: primaryPath,
      sizeBytes: 600_000_000,
      inactiveDays: 90,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "大文件"
    )
    let largeRedundant = CleanupItem(
      id: "large:shared-redundant",
      category: .largeOldFiles,
      subcategory: "磁盘镜像 (.dmg)",
      title: "SharedRedundant.dmg",
      targetPath: redundantPath,
      resourceID: redundantPath,
      sizeBytes: 600_000_000,
      inactiveDays: 90,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "大文件"
    )
    return ClutterScanReport(
      scannedRoots: ["/Users/demo/Downloads"],
      downloads: [dlPrimary, dlRedundant],
      duplicates: [dupPrimary, dupRedundant],
      largeOldFiles: [largePrimary, largeRedundant],
      aiClutter: [],
      totalReclaimableBytes: 600_000_000
    )
  }

  /// 验证大旧文件按十进制体积分档、未活跃时间分档与文件类型三维组合筛选准确性。
  @Test("Large & Old multi-dimensional decimal size, age, and file kind filters compose accurately")
  func largeOldMultiDimensionalFiltering() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(
      engine: engine, initialReport: MockOhMyMacEngine.sampleClutterReport,
      mutationBus: WorkspaceMutationBus())

    #expect(store.filteredLargeOldFiles.count == 3)
    #expect(ClutterSizeBucket.over1GB.minBytes == 1_000_000_000)

    store.largeSizeFilter = .over500MB
    #expect(store.filteredLargeOldFiles.count == 2)

    store.largeSizeFilter = .over1GB
    #expect(store.filteredLargeOldFiles.count == 1)
    #expect(store.filteredLargeOldFiles[0].title == "WWDC-Raw-Footage-4K.mov")

    store.largeSizeFilter = nil
    store.largeAgeFilter = .over6Months
    #expect(store.filteredLargeOldFiles.count == 2)

    store.largeKindFilter = .diskImage
    #expect(store.filteredLargeOldFiles.count == 1)
    #expect(store.filteredLargeOldFiles[0].title == "ubuntu-24.04-arm64.iso")

    store.largeAgeFilter = .over1Year
    #expect(store.filteredLargeOldFiles.isEmpty)
  }

  /// 验证外置磁盘卷与自定义目录切换能正确传递扫描根路径并在外置范围自动跳过本机 AI 缓存。
  @Test("External volume and custom folder scope switching passes scan roots to engine")
  func externalVolumeAndCustomFolderSwitching() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(engine: engine, mutationBus: WorkspaceMutationBus())

    await store.refreshVolumes()
    #expect(store.availableVolumes.count == 2)
    let ssd = store.availableVolumes[0]

    store.selectScope(.externalVolume(ssd), rescan: false)
    await store.scanNow()
    #expect(store.report?.scannedRoots == [ssd.path])
    #expect(store.report?.aiClutter.isEmpty == true)

    let customPath = "/Users/demo/Projects/MediaArchive"
    store.selectScope(.customFolder(path: customPath), rescan: false)
    await store.scanNow()
    #expect(store.report?.scannedRoots == [customPath])

    store.selectScope(.home, rescan: false)
    await store.scanNow()
    #expect(store.report?.aiClutter.count == 4)
  }

  /// 验证 AI 杂乱仅默认勾选严格可重建缓存、正确隔离 Ollama CLI 托管项并支持分标签页清空。
  @Test(
    "AI clutter excludes CLI-managed Ollama models from Trash totals and supports tab-scoped clear")
  func aiClutterSafetyAndOllamaCliIsolation() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let ollamaItem = CleanupItem(
      id: "ai:ollama:llama3",
      category: .aiModelsAndCaches,
      subcategory: "Ollama 本地模型",
      title: "llama3:latest",
      targetPath: "ollama://llama3:latest",
      resourceID: "llama3:latest",
      sizeBytes: 4_700_000_000,
      risk: .reviewRequired,
      action: .ollamaModelRemove,
      recommendedSelected: false,
      reason: "Ollama 本地部署模型"
    )
    let base = MockOhMyMacEngine.sampleClutterReport
    let report = ClutterScanReport(
      scannedRoots: base.scannedRoots,
      availableVolumes: base.availableVolumes,
      downloads: base.downloads,
      duplicates: base.duplicates,
      largeOldFiles: base.largeOldFiles,
      aiClutter: base.aiClutter + [ollamaItem],
      totalReclaimableBytes: base.totalReclaimableBytes
    )
    let store = ClutterStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())

    #expect(!store.canSelectCleanupItem(ollamaItem))
    store.toggleCleanupItemSelection(ollamaItem)
    #expect(!store.selectedIDs.contains(ollamaItem.id))
    #expect(store.guardNotice == L10n.tr("clutter.ai.cliManagedTooltip"))
    #expect(store.totalReclaimableBytes == base.totalReclaimableBytes)

    store.activeTab = .aiClutter
    store.clearSelectionInCurrentTab()
    #expect(!store.selectedIDs.contains("ai:ext:comfyui_temp"))
    #expect(store.selectedIDs.contains("dup:clutter:1"))
  }

  /// 验证废纸篓清理脱离主线程执行、绝不删除主副本并持久化写入 clutter 活动历史。
  @Test("Detached trash execution blocks exact primary path and records clutter ActivityEvent")
  func detachedTrashExecutionRecordsClutterActivity() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let probe = TrashThreadProbe()
    let store = ClutterStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleClutterReport,
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { path in
        probe.record(path: path, isMainThread: Thread.isMainThread)
      }
    )

    let primaryCandidate = store.report?.duplicates.first { $0.isGroupPrimary }
    let primaryItem = try #require(primaryCandidate)
    let primaryPath = primaryItem.targetPath
    store.selectedIDs.insert(primaryItem.id)

    let summary = await store.trashSelectedItems()
    let probeResult = probe.snapshot()
    #expect(probeResult.allOffMainThread)
    #expect(!probeResult.paths.contains(primaryPath))
    #expect(summary.movedCount == 4)
    #expect(summary.failedCount == 0)
    #expect(summary.freedBytes > 0)
    #expect(store.report?.duplicates.isEmpty == true)
    #expect(store.selectedCount == 0)

    let activities = try engine.listActivities(limit: 10, module: .clutter)
    #expect(activities.count == 1)
    #expect(activities[0].module == .clutter)
    #expect(activities[0].action == "clutter_trash")
    #expect(activities[0].itemCount == 4)
    #expect(activities[0].reclaimedBytes == summary.freedBytes)
    #expect(activities[0].status == .succeeded)
  }
}
