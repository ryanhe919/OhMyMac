// 验证杂乱整理模块的先写活动再对账顺序、主副本晋升选区剔除、范围切换取消、缩略图缓存失效、总线事件与 AI 作用域隔离。

import CoreGraphics
import Foundation
import ImageIO
import OhMyMacCore
import Testing
import UniformTypeIdentifiers

@testable import FeatureClutter

/// 覆盖杂乱整理跨模块同步、主图晋升选区、范围切换、缩略图缓存、卷弹出与 AI 作用域隔离的回归单元测试套件。
@MainActor
@Suite("Unit: FeatureClutter Sync, Cache & Scope Isolation Regressions")
struct ClutterSyncAndRegressionUnitTests {
  /// 构造包含三张相似照片的测试分组报告，用于主图晋升与选区剔除回归验证。
  private func makeThreePhotoSimilarReport() -> SimilarImagesReport {
    let p1 = SimilarPhotoItem(
      id: "sim:p1",
      path: "/Users/demo/Pictures/Set/p1.jpg",
      fileName: "p1.jpg",
      sizeBytes: 5_000,
      width: 2000,
      height: 1500,
      isGroupPrimary: true,
      distanceFromPrimary: 0
    )
    let p2 = SimilarPhotoItem(
      id: "sim:p2",
      path: "/Users/demo/Pictures/Set/p2.jpg",
      fileName: "p2.jpg",
      sizeBytes: 4_500,
      width: 2000,
      height: 1500,
      isGroupPrimary: false,
      distanceFromPrimary: 0.12
    )
    let p3 = SimilarPhotoItem(
      id: "sim:p3",
      path: "/Users/demo/Pictures/Set/p3.jpg",
      fileName: "p3.jpg",
      sizeBytes: 4_000,
      width: 2000,
      height: 1500,
      isGroupPrimary: false,
      distanceFromPrimary: 0.20
    )
    let group = SimilarPhotoGroup(
      id: "sim:g:three",
      photos: [p1, p2, p3],
      primaryPhotoID: p1.id,
      reclaimableBytes: 8_500,
      averageSimilarity: 0.9
    )
    return SimilarImagesReport(
      scannedRoots: ["/Users/demo/Pictures"],
      totalImagesScanned: 3,
      groups: [group],
      totalReclaimableBytes: 8_500
    )
  }

  /// 在临时路径写入可由 ImageIO 解码的小尺寸合成 PNG 图片。
  private func writeTinyPNG(to url: URL) throws {
    let width = 24
    let height = 24
    let pixels = [UInt8](repeating: 210, count: width * height * 4)
    let provider = try #require(CGDataProvider(data: Data(pixels) as CFData))
    let image = try #require(
      CGImage(
        width: width,
        height: height,
        bitsPerComponent: 8,
        bitsPerPixel: 32,
        bytesPerRow: width * 4,
        space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue),
        provider: provider,
        decode: nil,
        shouldInterpolate: false,
        intent: .defaultIntent
      )
    )
    let dest = try #require(
      CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)
    )
    CGImageDestinationAddImage(dest, image, nil)
    #expect(CGImageDestinationFinalize(dest))
  }

  /// 验证杂乱文件与相似图片清理均严格先持久化 recordActivity 再执行 reconcileRemovedPaths 并最后广播总线。
  @Test(
    "Issue #75: Both clutter and similar-image trash recordActivity BEFORE reconcileRemovedPaths")
  func clutterAndSimilarTrashRecordActivityBeforeReconcile() async throws {
    let bus = WorkspaceMutationBus()
    let spy = RecordingOrderClutterEngine(
      inner: MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    )
    let tokenOwner = NSObject()
    bus.subscribe(owner: tokenOwner) { event in
      switch event {
      case .filesRemoved(let source, _, _, _):
        spy.appendEvent("bus:filesRemoved:\(source.rawValue)")
      case .activityRecorded(let source):
        spy.appendEvent("bus:activityRecorded:\(source.rawValue)")
      default:
        break
      }
    }

    let store = ClutterStore(
      engine: spy,
      initialReport: MockOhMyMacEngine.sampleClutterReport,
      initialSimilarReport: makeThreePhotoSimilarReport(),
      mutationBus: bus,
      trashExecutor: { _ in }
    )
    store.thumbnailCache = ClutterSimilarThumbnailCache()
    let mainSummary = await store.trashSelectedItems()
    #expect(mainSummary.movedCount > 0)

    let firstBatch = spy.recordedEvents()
    let mainRecordIdx = try #require(firstBatch.firstIndex(of: "recordActivity:clutter_trash"))
    let mainReconcileIdx = try #require(
      firstBatch.firstIndex { $0.hasPrefix("reconcileRemovedPaths:") }
    )
    let mainFilesBusIdx = try #require(firstBatch.firstIndex(of: "bus:filesRemoved:clutter"))
    let mainActivityBusIdx = try #require(
      firstBatch.firstIndex(of: "bus:activityRecorded:clutter")
    )
    #expect(mainRecordIdx < mainReconcileIdx)
    #expect(mainReconcileIdx < mainFilesBusIdx)
    #expect(mainReconcileIdx < mainActivityBusIdx)

    let group = try #require(store.filteredSimilarGroups.first)
    let redundant = try #require(group.redundantPhotos.first)
    store.toggleSimilarPhotoSelection(redundant, in: group)
    let countBeforeSimilar = spy.recordedEvents().count
    let simSummary = await store.trashSelectedSimilarPhotos()
    #expect(simSummary.movedCount == 1)

    let simEvents = Array(spy.recordedEvents().dropFirst(countBeforeSimilar))
    let simRecordIdx = try #require(
      simEvents.firstIndex(of: "recordActivity:clean_similar_images")
    )
    let simReconcileIdx = try #require(
      simEvents.firstIndex { $0.hasPrefix("reconcileRemovedPaths:") }
    )
    let simFilesBusIdx = try #require(simEvents.firstIndex(of: "bus:filesRemoved:clutter"))
    let simActivityBusIdx = try #require(
      simEvents.firstIndex(of: "bus:activityRecorded:clutter")
    )
    #expect(simRecordIdx < simReconcileIdx)
    #expect(simReconcileIdx < simFilesBusIdx)
    #expect(simReconcileIdx < simActivityBusIdx)
  }

  /// 验证相似图原主图被外部删除后，新晋升主图自动从 selectedPhotoIDs 中剔除。
  @Test("Issue #86: Newly promoted primary photo is evicted from selectedPhotoIDs")
  func promotedPrimaryEvictedFromSelectedPhotoIDs() throws {
    let bus = WorkspaceMutationBus()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(
      engine: engine,
      initialSimilarReport: makeThreePhotoSimilarReport(),
      initialTab: .similarImages,
      mutationBus: bus
    )
    store.thumbnailCache = ClutterSimilarThumbnailCache()
    store.similarState.selectedPhotoIDs = ["sim:p2", "sim:p3"]

    bus.publish(
      .filesRemoved(
        source: .shredder,
        itemIDs: [],
        paths: ["/Users/demo/Pictures/Set/p1.jpg"],
        movedToTrash: false
      )
    )

    let group = try #require(store.filteredSimilarGroups.first)
    #expect(group.primaryPhotoID == "sim:p2")
    #expect(group.photos[0].isGroupPrimary)
    #expect(!store.similarState.selectedPhotoIDs.contains("sim:p2"))
    #expect(store.similarState.selectedPhotoIDs == ["sim:p3"])
  }

  /// 验证切换扫描范围会取消两侧在途扫描、清空两套陈旧报告与预览错误，并防止旧范围回调覆盖。
  @Test(
    "Issue #86: selectScope cancels both sides and clears stale reports, errors, and previewURL"
  )
  func selectScopeCancelsBothScansAndClearsStaleState() async throws {
    let spy = RecordingOrderClutterEngine(
      inner: MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 120)
    )
    let store = ClutterStore(
      engine: spy,
      initialReport: MockOhMyMacEngine.sampleClutterReport,
      initialSimilarReport: makeThreePhotoSimilarReport(),
      mutationBus: WorkspaceMutationBus()
    )
    store.thumbnailCache = ClutterSimilarThumbnailCache()
    store.lastError = "old main error"
    store.similarState.lastError = "old similar error"
    store.similarState.focusedPhotoPath = "/Users/demo/Pictures/Set/p1.jpg"
    store.previewURL = URL(fileURLWithPath: "/Users/demo/Downloads/Docker-4.38.0-arm64.dmg")

    store.startScan()
    store.startSimilarImagesScan()
    try await Task.sleep(for: .milliseconds(15))
    #expect(store.isScanning)
    #expect(store.similarState.isScanning)

    store.selectScope(.customFolder(path: "/Users/demo/Desktop"), rescan: false)
    #expect(!store.isScanning)
    #expect(!store.similarState.isScanning)
    #expect(store.report == nil)
    #expect(store.similarState.report == nil)
    #expect(store.lastError == nil)
    #expect(store.similarState.lastError == nil)
    #expect(store.similarState.focusedPhotoPath == nil)
    #expect(store.previewURL == nil)
    #expect(spy.recordedCancelledIDs().count >= 2)

    try await Task.sleep(for: .milliseconds(180))
    #expect(store.report == nil)
    #expect(store.similarState.report == nil)
  }

  /// 验证缩略图缓存支持按规范路径、目录前缀与全量清除失效，并在删除或外部移除时同步清空 previewURL。
  @Test(
    "Issue #86: Thumbnail cache invalidates by path/prefix/clearAll and clears stale previewURL"
  )
  func thumbnailCacheInvalidationAndPreviewURLClearing() async throws {
    let dir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-thumb-cache-\(UUID().uuidString)", isDirectory: true)
    let subDir = dir.appendingPathComponent("nested", isDirectory: true)
    try FileManager.default.createDirectory(at: subDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let photoA = dir.appendingPathComponent("a.png")
    let photoB = subDir.appendingPathComponent("b.png")
    try writeTinyPNG(to: photoA)
    try writeTinyPNG(to: photoB)

    let cache = ClutterSimilarThumbnailCache()
    #expect(await cache.loadThumbnail(for: photoA.path, maxPixelSize: 320) != nil)
    #expect(await cache.loadThumbnail(for: photoA.path, maxPixelSize: 960) != nil)
    #expect(await cache.loadThumbnail(for: photoB.path, maxPixelSize: 320) != nil)

    cache.invalidate(paths: [photoA.path])
    #expect(cache.cachedThumbnail(for: photoA.path, maxPixelSize: 320) == nil)
    #expect(cache.cachedThumbnail(for: photoA.path, maxPixelSize: 960) == nil)
    #expect(cache.cachedThumbnail(for: photoB.path, maxPixelSize: 320) != nil)

    cache.invalidate(paths: [subDir.path])
    #expect(cache.cachedThumbnail(for: photoB.path, maxPixelSize: 320) == nil)

    #expect(await cache.loadThumbnail(for: photoA.path, maxPixelSize: 320) != nil)
    let bus = WorkspaceMutationBus()
    let store = ClutterStore(
      engine: MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0),
      mutationBus: bus
    )
    store.thumbnailCache = cache
    store.previewURL = photoA
    bus.publish(
      .filesRemoved(source: .spaceLens, itemIDs: [], paths: [photoA.path], movedToTrash: true)
    )
    #expect(store.previewURL == nil)
    #expect(cache.cachedThumbnail(for: photoA.path, maxPixelSize: 320) == nil)

    #expect(await cache.loadThumbnail(for: photoB.path, maxPixelSize: 320) != nil)
    await store.scanSimilarImagesNow()
    #expect(cache.cachedThumbnail(for: photoB.path, maxPixelSize: 320) == nil)
  }

  /// 验证侧边栏 totalReclaimableBytes 统计同时涵盖杂乱文件主报告与相似图片报告。
  @Test("Issue #86: totalReclaimableBytes includes similarState report reclaimable bytes")
  func totalReclaimableBytesIncludesSimilarImages() {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let similar = makeThreePhotoSimilarReport()
    let onlySimilarStore = ClutterStore(
      engine: engine,
      initialReport: nil,
      initialSimilarReport: similar,
      mutationBus: WorkspaceMutationBus()
    )
    #expect(onlySimilarStore.totalReclaimableBytes == similar.totalReclaimableBytes)

    let combinedStore = ClutterStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleClutterReport,
      initialSimilarReport: similar,
      mutationBus: WorkspaceMutationBus()
    )
    #expect(
      combinedStore.totalReclaimableBytes
        == combinedStore.mainReclaimableBytes &+ similar.totalReclaimableBytes
    )
  }

  /// 验证外置卷弹出重置受影响范围、忽略规则按作用域与精确 ID 剪枝，且两侧扫描守卫互不阻塞。
  @Test(
    "Issue #86 & #87: volumeEjected, ignoreRulesUpdated scope/exactId, independent scan guards, and /private/tmp lock"
  )
  func volumeEjectedIgnoreRulesIndependentGuardsAndPrivateTmpLock() {
    let bus = WorkspaceMutationBus()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let ssd = MockOhMyMacEngine.sampleClutterVolumes[0]
    let archive = MockOhMyMacEngine.sampleClutterVolumes[1]
    let store = ClutterStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleClutterReport,
      initialSimilarReport: makeThreePhotoSimilarReport(),
      initialScope: .externalVolume(ssd),
      initialVolumes: [ssd, archive],
      mutationBus: bus
    )
    store.thumbnailCache = ClutterSimilarThumbnailCache()
    store.previewURL = URL(fileURLWithPath: "\(ssd.path)/photo.jpg")

    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .applications,
        addedTargets: ["dl:dmg-chrome", "sim:p2"],
        removedTargets: []
      )
    )
    #expect(store.report?.downloads.contains { $0.id == "dl:dmg-chrome" } == true)
    #expect(store.filteredSimilarGroups.first?.photos.count == 3)

    store.isScanning = true
    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .clutter,
        addedTargets: ["dl:dmg-chrome", "sim:p2"],
        removedTargets: []
      )
    )
    #expect(store.report?.downloads.contains { $0.id == "dl:dmg-chrome" } == true)
    #expect(store.filteredSimilarGroups.first?.photos.count == 2)
    store.isScanning = false

    bus.publish(
      .ignoreRulesUpdated(
        source: .deepCleanup,
        scope: .cleanup,
        addedTargets: ["dl:dmg-chrome"],
        removedTargets: []
      )
    )
    #expect(store.report?.downloads.contains { $0.id == "dl:dmg-chrome" } == false)

    engine.clutterMock.setVolumes([archive])
    bus.publish(.volumeEjected(source: .settings, mountPaths: [ssd.path]))
    #expect(store.scope == .home)
    #expect(store.report == nil)
    #expect(store.similarState.report == nil)
    #expect(store.previewURL == nil)
    #expect(store.availableVolumes == [archive])

    let privatePrimary = CleanupItem(
      id: "dup:priv",
      category: .duplicateFiles,
      subcategory: "Primary",
      title: "shared.dmg",
      targetPath: "/private/tmp/shared.dmg",
      resourceID: "/private/tmp/shared.dmg",
      sizeBytes: 1_000,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "Primary",
      groupID: "g:priv",
      isGroupPrimary: true
    )
    let dlAlias = DownloadClutterItem(
      id: "dl:alias",
      title: "shared.dmg",
      path: "/tmp/shared.dmg",
      sizeBytes: 1_000,
      sourceKind: .safari,
      sourceLabel: "Safari",
      itemKind: .installer,
      isProtected: false
    )
    let aliasStore = ClutterStore(
      engine: engine,
      initialReport: ClutterScanReport(downloads: [dlAlias], duplicates: [privatePrimary]),
      mutationBus: WorkspaceMutationBus()
    )
    #expect(aliasStore.isLockedByDuplicatePrimary(path: "/tmp/shared.dmg"))
    #expect(!aliasStore.canSelectDownload(dlAlias))
  }

  /// 验证四个杂乱文件子标签页拥有完全隔离的 AI 复核作用域，横幅摘要、错误与清空互不串台。
  @Test("Issue #80: Clutter 4 tabs isolate AI verdicts, summaries, errors, and clear by scopeKey")
  func clutterFourTabsAIReviewScopeIsolation() async {
    let configured = AIReviewCoordinator.makeMock(
      configured: true,
      mutationBus: WorkspaceMutationBus()
    )
    let dlItem = AIReviewItemInput(id: "shared-item", title: "Installer.dmg", path: "/tmp/a.dmg")
    let dupItem = AIReviewItemInput(id: "shared-item", title: "Copy.pdf", path: "/tmp/b.pdf")
    let largeItem = AIReviewItemInput(id: "large-1", title: "Movie.mov", path: "/tmp/c.mov")
    let aiItem = AIReviewItemInput(id: "ai-1", title: "Cache", path: "/tmp/d")

    _ = await configured.review(
      domain: .clutterFiles,
      items: [dlItem],
      scopeKey: ClutterAIReviewSupport.downloadsScopeKey
    )
    _ = await configured.review(
      domain: .clutterFiles,
      items: [dupItem],
      scopeKey: ClutterAIReviewSupport.duplicatesScopeKey
    )
    _ = await configured.review(
      domain: .clutterFiles,
      items: [largeItem],
      scopeKey: ClutterAIReviewSupport.largeOldScopeKey
    )
    _ = await configured.review(
      domain: .clutterFiles,
      items: [aiItem],
      scopeKey: ClutterAIReviewSupport.aiClutterScopeKey
    )

    configured.clearVerdicts(
      in: .clutterFiles,
      scopeKey: ClutterAIReviewSupport.downloadsScopeKey
    )
    #expect(
      configured.verdict(
        for: "shared-item",
        in: .clutterFiles,
        scopeKey: ClutterAIReviewSupport.downloadsScopeKey
      ) == nil
    )
    #expect(
      configured.batchSummary(
        for: .clutterFiles,
        scopeKey: ClutterAIReviewSupport.downloadsScopeKey
      ) == nil
    )
    #expect(
      configured.verdict(
        for: "shared-item",
        in: .clutterFiles,
        scopeKey: ClutterAIReviewSupport.duplicatesScopeKey
      ) != nil
    )
    #expect(
      configured.verdict(
        for: "large-1",
        in: .clutterFiles,
        scopeKey: ClutterAIReviewSupport.largeOldScopeKey
      ) != nil
    )
    #expect(
      configured.verdict(
        for: "ai-1",
        in: .clutterFiles,
        scopeKey: ClutterAIReviewSupport.aiClutterScopeKey
      ) != nil
    )

    let unconfigured = AIReviewCoordinator.makeMock(
      configured: false,
      mutationBus: WorkspaceMutationBus()
    )
    _ = await unconfigured.review(
      domain: .clutterFiles,
      items: [dlItem],
      scopeKey: ClutterAIReviewSupport.downloadsScopeKey
    )
    #expect(
      unconfigured.domainError(
        for: .clutterFiles,
        scopeKey: ClutterAIReviewSupport.downloadsScopeKey
      ) != nil
    )
    #expect(
      unconfigured.domainError(
        for: .clutterFiles,
        scopeKey: ClutterAIReviewSupport.duplicatesScopeKey
      ) == nil
    )
  }
}
