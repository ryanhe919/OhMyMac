// 验证真实 Apple Vision 特征聚类召回率、拉普拉斯清晰度主图评分与不可绕过主图废纸篓保护护栏。

import FeatureClutter
import Foundation
import OhMyMacCore
import Testing

/// 记录后台移入废纸篓线程校验与执行路径的并发安全测试探针。
private final class SimilarTrashProbe: @unchecked Sendable {
  private let lock = NSLock()
  private var paths: [String] = []
  private var allOffMainThread = true

  /// 记录一次废纸篓执行调用的路径及其是否脱离主线程运行。
  func record(path: String, isMainThread: Bool) {
    lock.withLock {
      paths.append(path)
      if isMainThread {
        allOffMainThread = false
      }
    }
  }

  /// 返回已记录的执行路径与全量脱离主线程状态快照。
  func snapshot() -> (paths: [String], allOffMainThread: Bool) {
    lock.withLock { (paths, allOffMainThread) }
  }
}

/// 相似图片混合检测、Apple Vision 特征聚类、清晰度主图评分与废纸篓护栏单元测试套件。
@MainActor
@Suite("Unit: Similar Images Vision Clustering, Sharpness & Trash Guards")
struct SimilarImagesUnitTests {
  /// 验证真实合成 PNG 图像（原图、轻微裁剪、亮度变化与模糊副本）的 Vision 召回与清晰主图优选。
  @Test(
    "Vision clusters identical, cropped, brightness-shifted, and blurred photos and prefers sharp primary"
  )
  func visionClusteringRecallAndLaplacianSharpPrimary() async throws {
    let dir = try makeTemporaryImageDirectory()
    defer { try? FileManager.default.removeItem(at: dir) }

    let sharpURL = dir.appendingPathComponent("scenic_sharp.png")
    let blurredURL = dir.appendingPathComponent("scenic_blurred.png")
    let brightURL = dir.appendingPathComponent("scenic_bright.png")
    let croppedURL = dir.appendingPathComponent("scenic_cropped.png")
    let distinctURL = dir.appendingPathComponent("distinct_stripes.png")

    let sharpImage = try makeDetailedSceneImage(
      width: 240,
      height: 180,
      brightnessOffset: 0,
      cropInset: 0,
      blurRadius: 0
    )
    let blurredImage = try makeDetailedSceneImage(
      width: 240,
      height: 180,
      brightnessOffset: 0,
      cropInset: 0,
      blurRadius: 4
    )
    let brightImage = try makeDetailedSceneImage(
      width: 240,
      height: 180,
      brightnessOffset: 24,
      cropInset: 0,
      blurRadius: 1
    )
    let croppedImage = try makeDetailedSceneImage(
      width: 224,
      height: 168,
      brightnessOffset: 0,
      cropInset: 8,
      blurRadius: 1
    )
    let distinctImage = try makeDistinctCheckerSceneImage(width: 240, height: 180)

    try writePNG(sharpImage, to: sharpURL)
    try writePNG(blurredImage, to: blurredURL)
    try writePNG(brightImage, to: brightURL)
    try writePNG(croppedImage, to: croppedURL)
    try writePNG(distinctImage, to: distinctURL)

    let sharpScore = VisionSimilarImageClusterer.computeLaplacianSharpness(atPath: sharpURL.path)
    let blurredScore = VisionSimilarImageClusterer.computeLaplacianSharpness(
      atPath: blurredURL.path)
    #expect(sharpScore > blurredScore * 2.0)

    let candidates = [
      makeCandidate(id: "c:blurred", url: blurredURL, width: 240, height: 180, exifScore: 80),
      makeCandidate(id: "c:sharp", url: sharpURL, width: 240, height: 180, exifScore: 80),
      makeCandidate(id: "c:bright", url: brightURL, width: 240, height: 180, exifScore: 70),
      makeCandidate(id: "c:cropped", url: croppedURL, width: 224, height: 168, exifScore: 60),
      makeCandidate(id: "c:distinct", url: distinctURL, width: 240, height: 180, exifScore: 80),
    ]
    let preScan = SimilarImagePreScanReport(
      scannedRoots: [dir.path],
      totalImagesScanned: UInt64(candidates.count),
      skippedUnreadableCount: 0,
      buckets: [SimilarImageBucket(id: "bucket:0", candidates: candidates)],
      warnings: [],
      durationMs: 12
    )

    let clusterer = VisionSimilarImageClusterer()
    let report = try await clusterer.cluster(preScan: preScan, sensitivity: .balanced)

    #expect(report.groups.count == 1)
    let group = try #require(report.groups.first)
    let groupedIDs = Set(group.photos.map(\.id))
    #expect(groupedIDs.contains("c:sharp"))
    #expect(groupedIDs.contains("c:blurred"))
    #expect(groupedIDs.contains("c:bright"))
    #expect(groupedIDs.contains("c:cropped"))
    #expect(!groupedIDs.contains("c:distinct"))

    let primaries = group.photos.filter(\.isGroupPrimary)
    #expect(primaries.count == 1)
    #expect(primaries[0].id == "c:sharp")
    #expect(group.primaryPhotoID == "c:sharp")
    #expect(primaries[0].risk == .protected)
    #expect(group.redundantPhotos.allSatisfy { $0.risk == .reviewRequired })
    #expect(
      group.redundantPhotos.allSatisfy {
        $0.distanceFromPrimary <= SimilarImageSensitivity.balanced.visionMaxDistance
      }
    )
  }

  /// 验证单张损坏图片不会导致 Vision 聚类崩溃，而是记录告警并优雅降级至感知哈希距离。
  @Test("Vision clusterer degrades gracefully with warning when an image is unreadable")
  func visionClustererHandlesMalformedImageWithFallback() async throws {
    let dir = try makeTemporaryImageDirectory()
    defer { try? FileManager.default.removeItem(at: dir) }

    let broken1 = dir.appendingPathComponent("broken_1.jpg")
    let broken2 = dir.appendingPathComponent("broken_2.jpg")
    try Data("corrupt-bytes-1".utf8).write(to: broken1)
    try Data("corrupt-bytes-2".utf8).write(to: broken2)

    let c1 = SimilarImageCandidate(
      id: "c:bad1",
      path: broken1.path,
      fileName: "broken_1.jpg",
      sizeBytes: 2_000,
      width: 800,
      height: 600,
      dhash: 0x1234_5678_9ABC_DEF0,
      phash: 0x1234_5678_9ABC_DEF0,
      exifScore: 50,
      format: "JPEG"
    )
    let c2 = SimilarImageCandidate(
      id: "c:bad2",
      path: broken2.path,
      fileName: "broken_2.jpg",
      sizeBytes: 1_800,
      width: 800,
      height: 600,
      dhash: 0x1234_5678_9ABC_DEF1,
      phash: 0x1234_5678_9ABC_DEF1,
      exifScore: 50,
      format: "JPEG"
    )
    let preScan = SimilarImagePreScanReport(
      scannedRoots: [dir.path],
      totalImagesScanned: 2,
      buckets: [SimilarImageBucket(id: "b:bad", candidates: [c1, c2])]
    )

    let report = try await VisionSimilarImageClusterer().cluster(
      preScan: preScan,
      sensitivity: .balanced
    )
    #expect(report.warnings.count == 2)
    #expect(report.groups.count == 1)
    #expect(report.groups[0].photos.filter(\.isGroupPrimary).count == 1)
  }

  /// 验证不可绕过主图禁止删除护栏、脱主线程废纸篓执行、单图分组自动裁剪及活动历史落盘。
  @Test(
    "Primary photo cannot be trashed even under forced selection, prunes singleton groups, and records activity"
  )
  func primaryPhotoGuardPruneAndActivityPersistence() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let probe = SimilarTrashProbe()
    let sampleReport = MockOhMyMacEngine.makeSampleSimilarImagesReport(sensitivity: .balanced)
    let store = ClutterStore(
      engine: engine,
      initialSimilarReport: sampleReport,
      initialTab: .similarImages,
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { path in
        probe.record(path: path, isMainThread: Thread.isMainThread)
      }
    )

    let firstGroup = try #require(store.filteredSimilarGroups.first)
    let primary = try #require(firstGroup.primaryPhoto)
    let redundant = try #require(firstGroup.redundantPhotos.first)

    #expect(!store.canSelectSimilarPhoto(primary, in: firstGroup))
    store.toggleSimilarPhotoSelection(primary, in: firstGroup)
    #expect(!store.similarState.selectedPhotoIDs.contains(primary.id))
    #expect(store.guardNotice != nil)

    store.openSimilarComparison(groupID: firstGroup.id, candidateID: redundant.id)
    #expect(store.activeComparisonGroup?.id == firstGroup.id)
    #expect(store.activeComparisonCandidate?.id == redundant.id)

    store.similarState.selectedPhotoIDs.insert(primary.id)
    store.toggleSimilarPhotoSelection(redundant, in: firstGroup)
    #expect(store.selectedSimilarCount == 1)

    let summary = await store.trashSelectedSimilarPhotos()
    let snapshot = probe.snapshot()
    #expect(snapshot.allOffMainThread)
    #expect(snapshot.paths == [redundant.path])
    #expect(!snapshot.paths.contains(primary.path))
    #expect(summary.movedCount == 1)
    #expect(summary.failedCount == 0)
    #expect(summary.freedBytes == redundant.sizeBytes)

    #expect(store.filteredSimilarGroups.count == 1)
    #expect(!store.filteredSimilarGroups.contains { $0.id == firstGroup.id })
    #expect(store.activeComparisonGroup == nil)

    let activities = try engine.listActivities(limit: 10, module: .clutter)
    let similarEvent = try #require(activities.first { $0.action == "clean_similar_images" })
    #expect(similarEvent.module == .clutter)
    #expect(similarEvent.itemCount == 1)
    #expect(similarEvent.reclaimedBytes == redundant.sizeBytes)
    #expect(similarEvent.status == .succeeded)
  }

  /// 验证调用 selectSimilarSensitivity 直接触发灵敏度切换重扫并更新分组与引擎调用历史。
  @Test("Switching sensitivity via selectSimilarSensitivity updates grouped results cleanly")
  func sensitivitySwitchingUpdatesGroups() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(
      engine: engine, initialTab: .similarImages, mutationBus: WorkspaceMutationBus())

    await store.scanSimilarImagesNow()
    #expect(store.filteredSimilarGroups.count == 2)

    store.selectSimilarSensitivity(.strict)
    let strictSettled = await waitUntil {
      !store.similarState.isScanning
        && store.filteredSimilarGroups.count == 1
        && engine.similarImagesMock.capturedSensitivities().count == 2
    }
    #expect(strictSettled)
    #expect(store.similarState.sensitivity == .strict)
    #expect(store.filteredSimilarGroups.count == 1)

    store.selectSimilarSensitivity(.broad)
    let broadSettled = await waitUntil {
      !store.similarState.isScanning
        && store.filteredSimilarGroups.count == 3
        && engine.similarImagesMock.capturedSensitivities().count == 3
    }
    #expect(broadSettled)
    #expect(store.similarState.sensitivity == .broad)
    #expect(store.filteredSimilarGroups.count == 3)
    #expect(engine.similarImagesMock.capturedSensitivities() == [.balanced, .strict, .broad])
  }

  /// 验证反向跨标签剪枝、相似主图跨标签锁定、范围切换清脏报告及对称 isAnyTrashing 互斥锁。
  @Test(
    "Reverse cross-tab pruning, Best Shot cross-tab lock, scope clearing, and symmetric isAnyTrashing"
  )
  func crossTabPruningBestShotLockAndSymmetricTrashMutex() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let primaryPath = "/Users/demo/Pictures/Studio/DSC09102.PNG"
    let redundantPath = "/Users/demo/Pictures/Studio/DSC09103_soft.PNG"
    let dlPrimary = DownloadClutterItem(
      id: "dl:sim-primary",
      title: "DSC09102.PNG",
      path: primaryPath,
      sizeBytes: 12_400_000,
      sourceKind: .airDrop,
      sourceLabel: "AirDrop",
      itemKind: .media,
      isProtected: false
    )
    let dlRedundant = DownloadClutterItem(
      id: "dl:sim-redundant",
      title: "DSC09103_soft.PNG",
      path: redundantPath,
      sizeBytes: 11_800_000,
      sourceKind: .airDrop,
      sourceLabel: "AirDrop",
      itemKind: .media,
      isProtected: false
    )
    let clutterReport = ClutterScanReport(
      scannedRoots: ["/Users/demo/Pictures"],
      downloads: [dlPrimary, dlRedundant],
      totalReclaimableBytes: 11_800_000
    )
    let similarReport = MockOhMyMacEngine.makeSampleSimilarImagesReport(sensitivity: .balanced)
    let store = ClutterStore(
      engine: engine,
      initialReport: clutterReport,
      initialSimilarReport: similarReport,
      initialTab: .downloads,
      mutationBus: WorkspaceMutationBus(), trashExecutor: { _ in }
    )

    #expect(!store.canSelectDownload(dlPrimary))
    #expect(store.canSelectDownload(dlRedundant))

    store.similarState.isTrashing = true
    #expect(store.isAnyTrashing)
    #expect(!store.canSelectDownload(dlRedundant))
    store.similarState.isTrashing = false

    store.toggleDownloadSelection(dlRedundant)
    let summary = await store.trashSelectedItems()
    #expect(summary.movedCount == 1)
    #expect(store.filteredSimilarGroups.count == 1)
    #expect(!store.filteredSimilarGroups.contains { $0.id == "sim:group:studio-portrait" })

    store.selectScope(.customFolder(path: "/Users/demo/Desktop"), rescan: false)
    #expect(store.similarState.report == nil)
  }

  /// 验证父目录级删除剪枝同时移除子目录照片、晋升替代主图并清空已失效焦点路径。
  @Test(
    "Directory-prefix pruning promotes a new isGroupPrimary and clears trashed focusedPhotoPath")
  func directoryPrefixPruningPromotesPrimaryAndClearsFocus() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let p1 = SimilarPhotoItem(
      id: "p1",
      path: "/Users/demo/Pictures/Batch/primary.jpg",
      fileName: "primary.jpg",
      sizeBytes: 5_000,
      width: 2000,
      height: 1500,
      isGroupPrimary: true,
      distanceFromPrimary: 0
    )
    let p2 = SimilarPhotoItem(
      id: "p2",
      path: "/Users/demo/Pictures/Keep/alt1.jpg",
      fileName: "alt1.jpg",
      sizeBytes: 4_500,
      width: 2000,
      height: 1500,
      isGroupPrimary: false,
      distanceFromPrimary: 0.25
    )
    let p3 = SimilarPhotoItem(
      id: "p3",
      path: "/Users/demo/Pictures/Keep/alt2.jpg",
      fileName: "alt2.jpg",
      sizeBytes: 4_000,
      width: 2000,
      height: 1500,
      isGroupPrimary: false,
      distanceFromPrimary: 0.35
    )
    let group = SimilarPhotoGroup(
      id: "g:dir-prune",
      photos: [p1, p2, p3],
      primaryPhotoID: p1.id,
      reclaimableBytes: 8_500,
      averageSimilarity: 0.8
    )
    let similarReport = SimilarImagesReport(
      scannedRoots: ["/Users/demo/Pictures"],
      totalImagesScanned: 3,
      groups: [group],
      totalReclaimableBytes: 8_500
    )
    let folderItem = CleanupItem(
      id: "dir:batch",
      category: .largeOldFiles,
      subcategory: "folder",
      title: "Batch",
      targetPath: "/Users/demo/Pictures/Batch",
      resourceID: "dir:batch",
      sizeBytes: 5_000,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Old batch folder"
    )
    let clutterReport = ClutterScanReport(
      scannedRoots: ["/Users/demo/Pictures"],
      largeOldFiles: [folderItem],
      totalReclaimableBytes: 5_000
    )
    let store = ClutterStore(
      engine: engine,
      initialReport: clutterReport,
      initialSimilarReport: similarReport,
      initialTab: .largeOld,
      mutationBus: WorkspaceMutationBus(), trashExecutor: { _ in }
    )
    store.similarState.focusedPhotoPath = p1.path
    store.toggleCleanupItemSelection(folderItem)
    _ = await store.trashSelectedItems()

    let updated = try #require(store.filteredSimilarGroups.first)
    #expect(updated.photos.count == 2)
    #expect(updated.photos.filter(\.isGroupPrimary).count == 1)
    #expect(updated.primaryPhotoID == p2.id)
    #expect(updated.photos[0].isGroupPrimary)
    #expect(updated.photos[0].distanceFromPrimary == 0)
    #expect(store.similarState.focusedPhotoPath == p2.path)
  }
}
