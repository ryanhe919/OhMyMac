// 验证真实 Apple Vision 特征聚类召回率、拉普拉斯清晰度主图评分与不可绕过主图废纸篓保护护栏。

import CoreGraphics
import FeatureClutter
import Foundation
import ImageIO
import OhMyMacCore
import Testing
import UniformTypeIdentifiers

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
    let store = ClutterStore(engine: engine, initialTab: .similarImages)

    await store.scanSimilarImagesNow()
    #expect(store.filteredSimilarGroups.count == 2)

    store.selectSimilarSensitivity(.strict)
    try await Task.sleep(for: .milliseconds(60))
    #expect(store.similarState.sensitivity == .strict)
    #expect(store.filteredSimilarGroups.count == 1)

    store.selectSimilarSensitivity(.broad)
    try await Task.sleep(for: .milliseconds(60))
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
      trashExecutor: { _ in }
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
      trashExecutor: { _ in }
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

  /// 创建独立临时图片目录用于存放真实合成 PNG 测试样本。
  private func makeTemporaryImageDirectory() throws -> URL {
    let url = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-similar-unit-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
  }

  /// 构造包含丰富锐利建筑边缘与天空太阳几何细节的合成图像，支持亮度偏移、裁剪与盒式模糊。
  private func makeDetailedSceneImage(
    width: Int,
    height: Int,
    brightnessOffset: Int,
    cropInset: Int,
    blurRadius: Int
  ) throws -> CGImage {
    let fullW = width + cropInset * 2
    let fullH = height + cropInset * 2
    var pixels = [UInt8](repeating: 0, count: width * height * 4)

    for y in 0..<height {
      let fy = Double(y + cropInset) / Double(fullH)
      for x in 0..<width {
        let fx = Double(x + cropInset) / Double(fullW)
        let skyR = 70.0 + (1.0 - fy) * 140.0
        let skyG = 110.0 + (1.0 - fy) * 95.0
        let skyB = 165.0 + fx * 65.0

        var r = skyR
        var g = skyG
        var b = skyB

        let dx = fx - 0.25
        let dy = fy - 0.24
        if dx * dx + dy * dy < 0.014 {
          r = 250
          g = 225
          b = 120
        }

        if fy > 0.56 {
          let stripe = ((x + cropInset) % 12 < 6) ? 1.0 : 0.0
          let windowRow = ((y + cropInset) % 14 < 7) ? 1.0 : 0.0
          let building =
            (fx > 0.12 && fx < 0.44 && fy > 0.42) || (fx > 0.54 && fx < 0.88 && fy > 0.48)
          if building {
            let lit = (stripe > 0.5 && windowRow > 0.5) ? 225.0 : 32.0
            r = lit
            g = lit * 0.92
            b = lit * 0.78
          } else {
            let wave = ((x + y) % 8 < 4) ? 58.0 : 28.0
            r = wave
            g = wave + 24.0
            b = wave + 52.0
          }
        }

        let offset = (y * width + x) * 4
        pixels[offset] = UInt8(clamping: Int(r.rounded()) + brightnessOffset)
        pixels[offset + 1] = UInt8(clamping: Int(g.rounded()) + brightnessOffset)
        pixels[offset + 2] = UInt8(clamping: Int(b.rounded()) + brightnessOffset)
        pixels[offset + 3] = 255
      }
    }

    if blurRadius > 0 {
      pixels = boxBlurRGBA(pixels, width: width, height: height, radius: blurRadius)
    }
    return try makeCGImage(rgba: pixels, width: width, height: height)
  }

  /// 构造高对比度红黑对角条纹图像作为与自然风景截然不同的负样本。
  private func makeDistinctCheckerSceneImage(width: Int, height: Int) throws -> CGImage {
    var pixels = [UInt8](repeating: 0, count: width * height * 4)
    for y in 0..<height {
      for x in 0..<width {
        let diag = ((x / 18) + (y / 18)) % 2 == 0
        let offset = (y * width + x) * 4
        pixels[offset] = diag ? 220 : 18
        pixels[offset + 1] = diag ? 28 : 210
        pixels[offset + 2] = diag ? 42 : 30
        pixels[offset + 3] = 255
      }
    }
    return try makeCGImage(rgba: pixels, width: width, height: height)
  }

  /// 对 RGBA8 缓冲区执行两次可分离盒式模糊以模拟真实对焦偏移与运动模糊。
  private func boxBlurRGBA(_ input: [UInt8], width: Int, height: Int, radius: Int) -> [UInt8] {
    let pass1 = boxBlurPass(input, width: width, height: height, radius: radius)
    return boxBlurPass(pass1, width: width, height: height, radius: radius)
  }

  /// 执行单轮二维邻域均值模糊以平滑高频边缘细节。
  private func boxBlurPass(_ input: [UInt8], width: Int, height: Int, radius: Int) -> [UInt8] {
    var output = input
    for y in 0..<height {
      for x in 0..<width {
        var rSum = 0
        var gSum = 0
        var bSum = 0
        var count = 0
        let y0 = max(0, y - radius)
        let y1 = min(height - 1, y + radius)
        let x0 = max(0, x - radius)
        let x1 = min(width - 1, x + radius)
        for ny in y0...y1 {
          for nx in x0...x1 {
            let off = (ny * width + nx) * 4
            rSum += Int(input[off])
            gSum += Int(input[off + 1])
            bSum += Int(input[off + 2])
            count += 1
          }
        }
        let dst = (y * width + x) * 4
        output[dst] = UInt8(rSum / max(1, count))
        output[dst + 1] = UInt8(gSum / max(1, count))
        output[dst + 2] = UInt8(bSum / max(1, count))
        output[dst + 3] = 255
      }
    }
    return output
  }

  /// 从 RGBA8 字节数组创建 CoreGraphics 位图图像对象。
  private func makeCGImage(rgba: [UInt8], width: Int, height: Int) throws -> CGImage {
    var mutable = rgba
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bitmapInfo =
      CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
    let created: CGImage? = mutable.withUnsafeMutableBytes { ptr in
      guard let base = ptr.baseAddress else { return nil }
      guard
        let ctx = CGContext(
          data: base,
          width: width,
          height: height,
          bitsPerComponent: 8,
          bytesPerRow: width * 4,
          space: colorSpace,
          bitmapInfo: bitmapInfo
        )
      else {
        return nil
      }
      return ctx.makeImage()
    }
    return try #require(created)
  }

  /// 将 CGImage 以标准 PNG 格式编码落盘。
  private func writePNG(_ image: CGImage, to url: URL) throws {
    let dest = try #require(
      CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)
    )
    CGImageDestinationAddImage(dest, image, nil)
    #expect(CGImageDestinationFinalize(dest))
  }

  /// 按落盘文件真实字节大小构造供 Vision 聚类测试使用的候选照片记录。
  private func makeCandidate(
    id: String,
    url: URL,
    width: UInt32,
    height: UInt32,
    exifScore: UInt32
  ) -> SimilarImageCandidate {
    let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
    let size = (attrs?[.size] as? NSNumber)?.uint64Value ?? 4_096
    return SimilarImageCandidate(
      id: id,
      path: url.path,
      fileName: url.lastPathComponent,
      sizeBytes: size,
      width: width,
      height: height,
      dhash: 0xAA00_BB00_CC00_DD00,
      phash: 0xAA00_BB00_CC00_DD00,
      capturedEpochSecs: 1_760_000_000,
      modifiedEpochSecs: 1_760_000_000,
      exifScore: exifScore,
      format: "PNG"
    )
  }
}
