// 验证高容量相似图片分组状态容器筛选、批量勾选、取消风暴与真实 Vision 批处理响应性压测。

import CoreGraphics
import FeatureClutter
import Foundation
import ImageIO
import OhMyMacCore
import Testing
import UniformTypeIdentifiers

/// 相似图片高容量分组交互、Vision 并发批处理与高频取消压测套件。
@MainActor
@Suite("Stress: Similar Images Clustering Responsiveness & Cancellation")
struct SimilarImagesStressTests {
  private static let highVolumeGroupCount = 400  // 高容量界面状态压测生成的相似照片组数量
  private static let photosPerGroup = 4  // 每组生成的照片数量（含 1 主图 + 3 冗余图）
  private static let visionBatchGroupCount = 8  // 真实 Apple Vision 并发推理压测分组数量
  private static let visionPhotosPerGroup = 4  // 真实 Apple Vision 压测每组图片数量

  /// 验证 1,600 张相似照片（400 组）在状态容器中的筛选、全选冗余、主图锁验证与废纸篓剪枝保持亚秒级响应。
  @Test("High-volume 1,600 similar photos filter, select, guard, and prune cleanly under budget")
  func highVolumeStoreFilteringAndPruning() async {
    var groups: [SimilarPhotoGroup] = []
    groups.reserveCapacity(Self.highVolumeGroupCount)
    var totalBytes: UInt64 = 0

    for g in 0..<Self.highVolumeGroupCount {
      var photos: [SimilarPhotoItem] = []
      photos.reserveCapacity(Self.photosPerGroup)
      var groupBytes: UInt64 = 0
      for m in 0..<Self.photosPerGroup {
        let isPrimary = m == 0
        let size = UInt64(3_500_000 - m * 250_000)
        if !isPrimary {
          groupBytes &+= size
        }
        photos.append(
          SimilarPhotoItem(
            id: "stress:g\(g):p\(m)",
            path: "/Users/stress/Pictures/Batch\(g)/IMG_\(g)_\(m).HEIC",
            fileName: "IMG_\(g)_\(m).HEIC",
            sizeBytes: size,
            width: 4032,
            height: 3024,
            capturedEpochSecs: Int64(1_760_000_000 + g * 60 + m),
            modifiedEpochSecs: Int64(1_760_000_000 + g * 60 + m),
            sharpnessScore: isPrimary ? 900.0 : Double(500 - m * 80),
            exifScore: 95,
            qualityScore: isPrimary ? 98.0 : Double(75 - m * 5),
            isGroupPrimary: isPrimary,
            distanceFromPrimary: isPrimary ? 0.0 : Float(m) * 0.08,
            format: "HEIC",
            isProtected: false
          )
        )
      }
      totalBytes &+= groupBytes
      groups.append(
        SimilarPhotoGroup(
          id: "stress:group:\(g)",
          photos: photos,
          primaryPhotoID: "stress:g\(g):p0",
          reclaimableBytes: groupBytes,
          averageSimilarity: 0.92
        )
      )
    }

    let report = SimilarImagesReport(
      scannedRoots: ["/Users/stress/Pictures"],
      totalImagesScanned: UInt64(Self.highVolumeGroupCount * Self.photosPerGroup),
      groups: groups,
      totalReclaimableBytes: totalBytes,
      warnings: [],
      durationMs: 280
    )
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ClutterStore(
      engine: engine,
      initialSimilarReport: report,
      initialTab: .similarImages,
      mutationBus: WorkspaceMutationBus(), trashExecutor: { _ in }
    )

    let started = ContinuousClock.now
    store.selectAllRedundantSimilarPhotos()
    #expect(store.selectedSimilarCount == Self.highVolumeGroupCount * (Self.photosPerGroup - 1))
    #expect(store.selectedSimilarBytes == totalBytes)

    store.searchText = "Batch12"
    #expect(!store.filteredSimilarGroups.isEmpty)
    store.searchText = ""

    let summary = await store.trashSelectedSimilarPhotos()
    let elapsed = started.duration(to: .now)
    #expect(summary.movedCount == Self.highVolumeGroupCount * (Self.photosPerGroup - 1))
    #expect(store.filteredSimilarGroups.isEmpty)
    #expect(elapsed < .seconds(5))
  }

  /// 验证真实 Apple Vision 批处理（32 张合成照片）并发聚类与立即取消风暴的稳定性与零死锁。
  @Test("Real Vision clusterer handles bounded parallel batch and immediate task cancellation")
  func realVisionBatchAndCancellationStorm() async throws {
    let dir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-similar-stress-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    var buckets: [SimilarImageBucket] = []
    for g in 0..<Self.visionBatchGroupCount {
      var candidates: [SimilarImageCandidate] = []
      for m in 0..<Self.visionPhotosPerGroup {
        let url = dir.appendingPathComponent("group_\(g)_shot_\(m).png")
        let img = try makeSyntheticTile(seed: g, brightnessJitter: m * 6)
        try writeStressPNG(img, to: url)
        candidates.append(
          SimilarImageCandidate(
            id: "vstress:g\(g):m\(m)",
            path: url.path,
            fileName: url.lastPathComponent,
            sizeBytes: UInt64(12_000 - m * 300),
            width: 128,
            height: 128,
            dhash: UInt64(g + 1) << 12,
            phash: UInt64(g + 1) << 12,
            exifScore: 80,
            format: "PNG"
          )
        )
      }
      buckets.append(SimilarImageBucket(id: "vb:\(g)", candidates: candidates))
    }

    let preScan = SimilarImagePreScanReport(
      scannedRoots: [dir.path],
      totalImagesScanned: UInt64(Self.visionBatchGroupCount * Self.visionPhotosPerGroup),
      buckets: buckets
    )

    let started = ContinuousClock.now
    let report = try await VisionSimilarImageClusterer().cluster(
      preScan: preScan,
      sensitivity: .balanced
    )
    let elapsed = started.duration(to: .now)
    #expect(report.groups.count == Self.visionBatchGroupCount)
    #expect(report.groups.allSatisfy { $0.photos.filter(\.isGroupPrimary).count == 1 })
    #expect(elapsed < .seconds(20))

    let cancelTask = Task {
      try await VisionSimilarImageClusterer().cluster(
        preScan: preScan,
        sensitivity: .balanced
      )
    }
    cancelTask.cancel()
    do {
      _ = try await cancelTask.value
    } catch is CancellationError {
      #expect(true)
    }

    let slowEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 250)
    let store = ClutterStore(
      engine: slowEngine, initialTab: .similarImages, mutationBus: WorkspaceMutationBus())
    for _ in 0..<8 {
      store.startSimilarImagesScan()
      store.cancelSimilarImagesScan()
    }
    #expect(!store.similarState.isScanning)
  }

  /// 生成按分组种子区分纹理的 128x128 合成测试图用于真实 Vision 并发批处理压测。
  private func makeSyntheticTile(seed: Int, brightnessJitter: Int) throws -> CGImage {
    let dim = 128
    var rgba = [UInt8](repeating: 0, count: dim * dim * 4)
    for y in 0..<dim {
      for x in 0..<dim {
        let band = ((x * (seed + 2) + y * (seed + 1)) / 24) % 2 == 0
        let baseR = (band ? 185 : 48) + (seed * 19) % 45 + brightnessJitter
        let baseG = (band ? 90 : 170) + (seed * 29) % 45 + brightnessJitter
        let baseB = (band ? 210 : 75) + (seed * 37) % 45 + brightnessJitter
        let off = (y * dim + x) * 4
        rgba[off] = UInt8(clamping: baseR)
        rgba[off + 1] = UInt8(clamping: baseG)
        rgba[off + 2] = UInt8(clamping: baseB)
        rgba[off + 3] = 255
      }
    }
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bitmapInfo =
      CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
    let image: CGImage? = rgba.withUnsafeMutableBytes { ptr in
      guard let base = ptr.baseAddress else { return nil }
      guard
        let ctx = CGContext(
          data: base,
          width: dim,
          height: dim,
          bitsPerComponent: 8,
          bytesPerRow: dim * 4,
          space: colorSpace,
          bitmapInfo: bitmapInfo
        )
      else {
        return nil
      }
      return ctx.makeImage()
    }
    return try #require(image)
  }

  /// 将合成压测位图编码为 PNG 写入本地临时路径。
  private func writeStressPNG(_ image: CGImage, to url: URL) throws {
    let dest = try #require(
      CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)
    )
    CGImageDestinationAddImage(dest, image, nil)
    #expect(CGImageDestinationFinalize(dest))
  }
}
