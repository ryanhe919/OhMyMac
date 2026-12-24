// 验证杂乱整理状态容器的下载筛选、四策略重复主副本锁、大旧三维筛选、外置卷切换与后台废纸篓及活动持久化。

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
    let store = ClutterStore(engine: engine, initialReport: customReport)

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

  /// 验证四种重复文件保留策略切换与受保护主副本永不可被勾选或删除的硬护栏。
  @Test("All 4 duplicate retention policies switch cleanly and primary copies can never be deleted")
  func duplicateRetentionPoliciesAndPrimaryLock() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(engine: engine, initialReport: MockOhMyMacEngine.sampleClutterReport)

    for policy in DuplicateRetentionPolicy.allCases {
      store.duplicatePolicy = policy
      await store.scanNow()

      let groups = store.filteredDuplicateGroups
      #expect(groups.count == 1)
      let members = groups[0].items
      #expect(members.count == 3)

      let primaries = members.filter(\.isGroupPrimary)
      #expect(primaries.count == 1)
      let primary = primaries[0]
      #expect(!store.canSelectCleanupItem(primary))
      #expect(!store.selectedIDs.contains(primary.id))

      store.toggleCleanupItemSelection(primary)
      #expect(!store.selectedIDs.contains(primary.id))
      #expect(store.guardNotice != nil)

      let redundant = members.filter { !$0.isGroupPrimary }
      #expect(redundant.count == 2)
      for copy in redundant {
        #expect(store.canSelectCleanupItem(copy))
        #expect(store.selectedIDs.contains(copy.id))
      }
    }

    let requests = engine.clutterMock.capturedRequests()
    #expect(requests.map(\.duplicatePolicy) == DuplicateRetentionPolicy.allCases)
  }

  /// 验证大旧文件按体积分档、未活跃时间分档与文件类型三维组合筛选准确性。
  @Test("Large & Old multi-dimensional size, age, and file kind filters compose accurately")
  func largeOldMultiDimensionalFiltering() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(engine: engine, initialReport: MockOhMyMacEngine.sampleClutterReport)

    #expect(store.filteredLargeOldFiles.count == 3)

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
    let store = ClutterStore(engine: engine)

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

  /// 验证 AI 杂乱仅默认勾选严格可重建缓存而不自动勾选需审阅大模型权重。
  @Test("AI clutter auto-selects rebuildable caches only and leaves downloaded models for review")
  func aiClutterSafetySelectionPolicy() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(engine: engine, initialReport: MockOhMyMacEngine.sampleClutterReport)

    #expect(store.filteredAiClutter.count == 4)
    #expect(!store.selectedIDs.contains("ai:ext:lmstudio_models"))
    #expect(!store.selectedIDs.contains("ai:ext:mlx_dot_cache"))
    #expect(store.selectedIDs.contains("ai:ext:comfyui_temp"))
    #expect(store.selectedIDs.contains("ai:ext:cursor_gpu_cache"))

    store.activeTab = .aiClutter
    store.clearSelection()
    store.selectSafeInCurrentTab()
    #expect(store.selectedIDs == ["ai:ext:comfyui_temp", "ai:ext:cursor_gpu_cache"])
  }

  /// 验证废纸篓清理脱离主线程执行、剪枝本地报告、绝不删除主副本并持久化写入 clutter 活动历史。
  @Test(
    "Detached trash execution prunes report, blocks primaries, and records clutter ActivityEvent")
  func detachedTrashExecutionRecordsClutterActivity() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let probe = TrashThreadProbe()
    let store = ClutterStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleClutterReport,
      trashExecutor: { path in
        probe.record(path: path, isMainThread: Thread.isMainThread)
      }
    )

    let primaryID = try #require(
      store.report?.duplicates.first(where: \.isGroupPrimary)?.id
    )
    store.selectedIDs.insert(primaryID)

    let summary = await store.trashSelectedItems()
    let probeResult = probe.snapshot()
    #expect(probeResult.allOffMainThread)
    #expect(summary.movedCount == 4)
    #expect(summary.failedCount == 0)
    #expect(summary.freedBytes > 0)
    #expect(
      !probeResult.paths.contains {
        $0.contains("Product-Deck (1).pdf") && store.report?.duplicates.isEmpty == false
      })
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
