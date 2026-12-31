// 实现基于 Apple Vision 特征向量、质量优先锚点链接聚类与拉普拉斯方差清晰度评分的第二阶段聚类引擎。

import CoreGraphics
import Foundation
import ImageIO
import Vision

/// 封装不可变 Vision 特征打印观测对象以安全跨越 Swift 6 并发任务边界。
private struct ObservationBox: @unchecked Sendable {
  let observation: VNFeaturePrintObservation
}

/// 封装单张候选照片完成第二阶段 Vision 特征提取与清晰度计算后的中间产物。
private struct ExtractedPhotoFeature: Sendable {
  let candidate: SimilarImageCandidate
  let observation: ObservationBox?
  let sharpnessScore: Double
  let warning: String?
}

/// 提供基于 Apple Vision FeaturePrint、质量优先锚点聚类与拉普拉斯清晰度评分的第二阶段聚类引擎。
public struct VisionSimilarImageClusterer: Sendable {
  private static let maxConcurrentWorkers = 4  // 限制同时解码与推理的并发上限以控制内存峰值
  private static let visionThumbnailMaxEdge = 299  // 供 Vision 特征提取使用的缩略图最大边长像素
  private static let sharpnessMaxEdge = 256  // 供拉普拉斯清晰度计算的灰度位图最大边长像素
  private static let fallbackHammingDivisor: Float = 24.0  // Vision 降级时汉明距离换算至特征距离的比例因子
  private static let resolutionWeight = 0.30  // 最佳照片综合评分中的分辨率权重
  private static let sharpnessWeight = 0.40  // 最佳照片综合评分中的拉普拉斯清晰度权重
  private static let sizeWeight = 0.15  // 最佳照片综合评分中的文件体积权重
  private static let exifWeight = 0.15  // 最佳照片综合评分中的 EXIF 元数据完整度权重

  /// 初始化无状态的 Vision 相似图片聚类引擎实例。
  public init() {}

  /// 对第一阶段预分桶结果执行受控并发 Vision 特征提取、质量优先锚点聚类与唯一主图锁定。
  public func cluster(
    preScan: SimilarImagePreScanReport,
    sensitivity: SimilarImageSensitivity,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)? = nil
  ) async throws -> SimilarImagesReport {
    let startedAt = ContinuousClock.now
    try Task.checkCancellation()

    let uniqueCandidates = collectUniqueCandidates(from: preScan.buckets)
    if uniqueCandidates.isEmpty {
      return SimilarImagesReport(
        scannedRoots: preScan.scannedRoots,
        totalImagesScanned: preScan.totalImagesScanned,
        groups: [],
        totalReclaimableBytes: 0,
        warnings: preScan.warnings,
        durationMs: preScan.durationMs
      )
    }

    onProgress?(
      ScanProgressEvent(
        stage: "vision_extract",
        message: L10n.tr("clutter.similar.progress.vision", uniqueCandidates.count),
        completedSteps: 52,
        totalSteps: 100,
        discoveredCount: UInt32(min(uniqueCandidates.count, Int(UInt32.max)))
      )
    )

    let (featuresByID, extractionWarnings) = try await extractFeaturesBounded(
      candidates: uniqueCandidates,
      onProgress: onProgress
    )
    try Task.checkCancellation()

    var groups: [SimilarPhotoGroup] = []
    var clusterIndex = 0
    for bucket in preScan.buckets {
      try Task.checkCancellation()
      let bucketFeatures = bucket.candidates.compactMap { featuresByID[$0.id] }
      guard bucketFeatures.count >= 2 else { continue }
      let refined = try buildRefinedGroups(
        from: bucketFeatures,
        threshold: sensitivity.visionMaxDistance,
        startIndex: &clusterIndex
      )
      groups.append(contentsOf: refined)
    }

    groups.sort { lhs, rhs in
      if lhs.reclaimableBytes != rhs.reclaimableBytes {
        return lhs.reclaimableBytes > rhs.reclaimableBytes
      }
      if lhs.photos.count != rhs.photos.count {
        return lhs.photos.count > rhs.photos.count
      }
      return lhs.id < rhs.id
    }

    let totalReclaimable = groups.reduce(UInt64(0)) { $0 &+ $1.reclaimableBytes }
    let elapsed = startedAt.duration(to: .now)
    let stage2Ms = UInt64(
      max(
        0,
        elapsed.components.seconds * 1_000
          + elapsed.components.attoseconds / 1_000_000_000_000_000
      )
    )

    onProgress?(
      ScanProgressEvent(
        stage: "completed",
        message: L10n.tr("clutter.similar.progress.done", groups.count),
        completedSteps: 100,
        totalSteps: 100,
        discoveredCount: UInt32(min(groups.count, Int(UInt32.max)))
      )
    )

    return SimilarImagesReport(
      scannedRoots: preScan.scannedRoots,
      totalImagesScanned: preScan.totalImagesScanned,
      groups: groups,
      totalReclaimableBytes: totalReclaimable,
      warnings: preScan.warnings + extractionWarnings,
      durationMs: preScan.durationMs &+ stage2Ms
    )
  }

  /// 计算指定本地图片文件的拉普拉斯算子方差清晰度评分，文件无效时返回 0。
  public static func computeLaplacianSharpness(atPath path: String) -> Double {
    autoreleasepool {
      guard let image = loadThumbnailCGImage(atPath: path, maxPixelSize: sharpnessMaxEdge) else {
        return 0
      }
      return computeLaplacianSharpness(cgImage: image)
    }
  }

  /// 通过 3x3 拉普拉斯卷积核方差计算给定 CGImage 的客观图像锐度评分。
  public static func computeLaplacianSharpness(cgImage: CGImage) -> Double {
    let srcW = cgImage.width
    let srcH = cgImage.height
    guard srcW >= 3, srcH >= 3 else { return 0 }

    let maxDim = max(srcW, srcH)
    let scale = maxDim > sharpnessMaxEdge ? Double(sharpnessMaxEdge) / Double(maxDim) : 1.0
    let width = max(3, Int((Double(srcW) * scale).rounded()))
    let height = max(3, Int((Double(srcH) * scale).rounded()))

    var gray = [UInt8](repeating: 0, count: width * height)
    let drawn = drawGrayscaleBitmap(cgImage: cgImage, width: width, height: height, into: &gray)
    guard drawn else { return 0 }

    return computeLaplacianVariance(gray: gray, width: width, height: height)
  }

  /// 将任意 CGImage 渲染至 8 位单通道灰度像素缓冲区供清晰度卷积使用。
  private static func drawGrayscaleBitmap(
    cgImage: CGImage,
    width: Int,
    height: Int,
    into buffer: inout [UInt8]
  ) -> Bool {
    let colorSpace = CGColorSpaceCreateDeviceGray()
    return buffer.withUnsafeMutableBytes { rawPtr in
      guard let base = rawPtr.baseAddress else { return false }
      guard
        let context = CGContext(
          data: base,
          width: width,
          height: height,
          bitsPerComponent: 8,
          bytesPerRow: width,
          space: colorSpace,
          bitmapInfo: CGImageAlphaInfo.none.rawValue
        )
      else {
        return false
      }
      context.interpolationQuality = .medium
      context.draw(cgImage, in: CGRect(x: 0, y: 0, width: width, height: height))
      return true
    }
  }

  /// 计算灰度像素矩阵所有内部像素的 3x3 拉普拉斯响应总体方差。
  private static func computeLaplacianVariance(gray: [UInt8], width: Int, height: Int) -> Double {
    var sum = 0.0
    var sumSq = 0.0
    let interiorCount = Double((width - 2) * (height - 2))
    guard interiorCount > 0 else { return 0 }

    for y in 1..<(height - 1) {
      let row = y * width
      let up = (y - 1) * width
      let down = (y + 1) * width
      for x in 1..<(width - 1) {
        let center = Int(gray[row + x])
        let lap =
          Int(gray[up + x]) + Int(gray[down + x]) + Int(gray[row + x - 1])
          + Int(gray[row + x + 1]) - 4 * center
        let value = Double(lap)
        sum += value
        sumSq += value * value
      }
    }

    let mean = sum / interiorCount
    return max(0.0, (sumSq / interiorCount) - (mean * mean))
  }

  /// 跨候选桶按唯一标识去重收集所有待提取特征的候选图片列表。
  private func collectUniqueCandidates(
    from buckets: [SimilarImageBucket]
  ) -> [SimilarImageCandidate] {
    var seen = Set<String>()
    var result: [SimilarImageCandidate] = []
    for bucket in buckets {
      for candidate in bucket.candidates where seen.insert(candidate.id).inserted {
        result.append(candidate)
      }
    }
    return result
  }

  /// 以固定并发上限批量提取所有候选照片的 Vision FeaturePrint 与拉普拉斯清晰度评分。
  private func extractFeaturesBounded(
    candidates: [SimilarImageCandidate],
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ([String: ExtractedPhotoFeature], [String]) {
    let total = candidates.count
    var byID: [String: ExtractedPhotoFeature] = [:]
    byID.reserveCapacity(total)
    var warnings: [String] = []

    try await withThrowingTaskGroup(of: ExtractedPhotoFeature.self) { group in
      var nextIndex = 0
      let initialBatch = min(Self.maxConcurrentWorkers, total)
      for _ in 0..<initialBatch {
        let candidate = candidates[nextIndex]
        nextIndex += 1
        group.addTask {
          try Task.checkCancellation()
          return Self.extractSingleFeature(for: candidate)
        }
      }

      var completed = 0
      while let extracted = try await group.next() {
        try Task.checkCancellation()
        byID[extracted.candidate.id] = extracted
        if let warning = extracted.warning {
          warnings.append(warning)
        }
        completed += 1
        if completed == total || completed.isMultiple(of: 8) {
          let step = 52 + UInt32((completed * 42) / max(1, total))
          onProgress?(
            ScanProgressEvent(
              stage: "vision_extract",
              message: L10n.tr("clutter.similar.progress.analyzing", completed, total),
              completedSteps: min(step, 94),
              totalSteps: 100,
              discoveredCount: UInt32(min(completed, Int(UInt32.max)))
            )
          )
        }
        if nextIndex < total {
          let candidate = candidates[nextIndex]
          nextIndex += 1
          group.addTask {
            try Task.checkCancellation()
            return Self.extractSingleFeature(for: candidate)
          }
        }
      }
    }

    return (byID, warnings)
  }

  /// 在独立自动释放池中加载缩略图、计算拉普拉斯锐度并运行 Apple Vision 特征向量推理。
  private static func extractSingleFeature(
    for candidate: SimilarImageCandidate
  ) -> ExtractedPhotoFeature {
    autoreleasepool {
      guard
        let cgImage = loadThumbnailCGImage(
          atPath: candidate.path,
          maxPixelSize: visionThumbnailMaxEdge
        )
      else {
        return ExtractedPhotoFeature(
          candidate: candidate,
          observation: nil,
          sharpnessScore: 0,
          warning: L10n.tr("clutter.similar.warning.decodeFallback", candidate.fileName)
        )
      }

      let sharpness = computeLaplacianSharpness(cgImage: cgImage)
      let request = VNGenerateImageFeaturePrintRequest()
      request.revision = VNGenerateImageFeaturePrintRequestRevision2
      let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
      do {
        try handler.perform([request])
        if let observation = request.results?.first as? VNFeaturePrintObservation {
          return ExtractedPhotoFeature(
            candidate: candidate,
            observation: ObservationBox(observation: observation),
            sharpnessScore: sharpness,
            warning: nil
          )
        }
      } catch {
        return ExtractedPhotoFeature(
          candidate: candidate,
          observation: nil,
          sharpnessScore: sharpness,
          warning: L10n.tr("clutter.similar.warning.visionFallback", candidate.fileName)
        )
      }
      return ExtractedPhotoFeature(
        candidate: candidate,
        observation: nil,
        sharpnessScore: sharpness,
        warning: L10n.tr("clutter.similar.warning.visionFallback", candidate.fileName)
      )
    }
  }

  /// 使用 ImageIO 方向校正缩略图接口按上限边长高效解码 CGImage 以避免整图高内存占用。
  private static func loadThumbnailCGImage(atPath path: String, maxPixelSize: Int) -> CGImage? {
    let url = URL(fileURLWithPath: path)
    guard let source = CGImageSourceCreateWithURL(url as CFURL, nil) else {
      return nil
    }
    let options: [CFString: Any] = [
      kCGImageSourceCreateThumbnailFromImageAlways: true,
      kCGImageSourceCreateThumbnailWithTransform: true,
      kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
      kCGImageSourceShouldCache: false,
      kCGImageSourceShouldCacheImmediately: false,
    ]
    return CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
  }

  /// 采用质量优先锚点链接在候选桶内确定性聚类，确保每组成员均严格落于主图阈值半径内且杜绝链式漂移。
  private func buildRefinedGroups(
    from features: [ExtractedPhotoFeature],
    threshold: Float,
    startIndex: inout Int
  ) throws -> [SimilarPhotoGroup] {
    let ranked = rankMembersByQuality(features)
    var assigned = [Bool](repeating: false, count: ranked.count)
    var groups: [SimilarPhotoGroup] = []

    for anchorIdx in 0..<ranked.count {
      try Task.checkCancellation()
      if assigned[anchorIdx] { continue }
      let anchor = ranked[anchorIdx]
      var matchedIndices: [(index: Int, distance: Float)] = []

      for candIdx in (anchorIdx + 1)..<ranked.count where !assigned[candIdx] {
        let distance = Self.featureDistance(anchor.feature, ranked[candIdx].feature)
        if distance <= threshold {
          matchedIndices.append((index: candIdx, distance: distance))
        }
      }
      guard !matchedIndices.isEmpty else { continue }

      assigned[anchorIdx] = true
      var clusterFeatures: [ExtractedPhotoFeature] = [anchor.feature]
      for match in matchedIndices {
        assigned[match.index] = true
        clusterFeatures.append(ranked[match.index].feature)
      }
      let localRanked = rankMembersByQuality(clusterFeatures)
      guard let localPrimary = localRanked.first else { continue }
      let members: [(feature: ExtractedPhotoFeature, quality: Double, distance: Float)] =
        localRanked.enumerated().map { idx, entry in
          let dist: Float =
            idx == 0 ? 0.0 : Self.featureDistance(localPrimary.feature, entry.feature)
          return (entry.feature, entry.quality, dist)
        }
      startIndex += 1
      groups.append(buildLockedGroup(anchoredMembers: members, groupNumber: startIndex))
    }

    return groups
  }

  /// 计算组内成员综合质量得分并按清晰度、分辨率、体积与路径确定性降序排列。
  private func rankMembersByQuality(
    _ members: [ExtractedPhotoFeature]
  ) -> [(feature: ExtractedPhotoFeature, quality: Double)] {
    let maxPixels = max(
      1.0,
      Double(members.map { UInt64($0.candidate.width) &* UInt64($0.candidate.height) }.max() ?? 1)
    )
    let maxLogSharp = max(
      0.0001, members.map { log1p(max(0.0, $0.sharpnessScore)) }.max() ?? 0.0001
    )
    let maxSize = max(1.0, Double(members.map(\.candidate.sizeBytes).max() ?? 1))

    let scored: [(feature: ExtractedPhotoFeature, quality: Double)] = members.map { feature in
      let pixels = Double(UInt64(feature.candidate.width) &* UInt64(feature.candidate.height))
      let resNorm = pixels / maxPixels
      let sharpNorm = log1p(max(0.0, feature.sharpnessScore)) / maxLogSharp
      let sizeNorm = Double(feature.candidate.sizeBytes) / maxSize
      let exifNorm = min(1.0, Double(feature.candidate.exifScore) / 100.0)
      let total =
        (resNorm * Self.resolutionWeight
          + sharpNorm * Self.sharpnessWeight
          + sizeNorm * Self.sizeWeight
          + exifNorm * Self.exifWeight) * 100.0
      return (feature, (total * 10.0).rounded() / 10.0)
    }

    return scored.sorted { lhs, rhs in
      if abs(lhs.quality - rhs.quality) > 0.001 { return lhs.quality > rhs.quality }
      if abs(lhs.feature.sharpnessScore - rhs.feature.sharpnessScore) > 0.001 {
        return lhs.feature.sharpnessScore > rhs.feature.sharpnessScore
      }
      let lhsPx = UInt64(lhs.feature.candidate.width) &* UInt64(lhs.feature.candidate.height)
      let rhsPx = UInt64(rhs.feature.candidate.width) &* UInt64(rhs.feature.candidate.height)
      if lhsPx != rhsPx { return lhsPx > rhsPx }
      if lhs.feature.candidate.sizeBytes != rhs.feature.candidate.sizeBytes {
        return lhs.feature.candidate.sizeBytes > rhs.feature.candidate.sizeBytes
      }
      return lhs.feature.candidate.path < rhs.feature.candidate.path
    }
  }

  /// 将锚点主图与已匹配成员封装为严格锁定唯一主图的相似照片分组。
  private func buildLockedGroup(
    anchoredMembers: [(feature: ExtractedPhotoFeature, quality: Double, distance: Float)],
    groupNumber: Int
  ) -> SimilarPhotoGroup {
    let winner = anchoredMembers[0]
    var photos: [SimilarPhotoItem] = []
    photos.reserveCapacity(anchoredMembers.count)
    var similaritySum = 0.0

    for (idx, entry) in anchoredMembers.enumerated() {
      let isPrimary = idx == 0
      if !isPrimary {
        similaritySum += max(0.0, min(1.0, 1.0 - Double(entry.distance) / 1.5))
      }
      let cand = entry.feature.candidate
      photos.append(
        SimilarPhotoItem(
          id: cand.id,
          path: cand.path,
          fileName: cand.fileName,
          sizeBytes: cand.sizeBytes,
          width: cand.width,
          height: cand.height,
          capturedEpochSecs: cand.capturedEpochSecs,
          modifiedEpochSecs: cand.modifiedEpochSecs,
          sharpnessScore: (entry.feature.sharpnessScore * 10.0).rounded() / 10.0,
          exifScore: Int(cand.exifScore),
          qualityScore: entry.quality,
          isGroupPrimary: isPrimary,
          distanceFromPrimary: entry.distance,
          format: cand.format,
          isProtected: false
        )
      )
    }

    let sortedPhotos =
      [photos[0]]
      + photos.dropFirst().sorted { lhs, rhs in
        if abs(lhs.distanceFromPrimary - rhs.distanceFromPrimary) > 0.0001 {
          return lhs.distanceFromPrimary < rhs.distanceFromPrimary
        }
        if abs(lhs.qualityScore - rhs.qualityScore) > 0.001 {
          return lhs.qualityScore > rhs.qualityScore
        }
        return lhs.path < rhs.path
      }
    let reclaimable =
      sortedPhotos
      .filter { !$0.isGroupPrimary && !$0.isProtected }
      .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let nonPrimaryCount = max(1, sortedPhotos.count - 1)
    let avgSimilarity = similaritySum / Double(nonPrimaryCount)

    return SimilarPhotoGroup(
      id: "simgroup:\(groupNumber):\(winner.feature.candidate.id)",
      photos: sortedPhotos,
      primaryPhotoID: winner.feature.candidate.id,
      reclaimableBytes: reclaimable,
      averageSimilarity: avgSimilarity
    )
  }

  /// 计算两张候选照片之间的 Vision 特征距离，缺失特征向量时优雅降级至感知哈希汉明距离。
  private static func featureDistance(
    _ lhs: ExtractedPhotoFeature,
    _ rhs: ExtractedPhotoFeature
  ) -> Float {
    if let obsL = lhs.observation?.observation, let obsR = rhs.observation?.observation {
      var dist: Float = 0
      do {
        try obsL.computeDistance(&dist, to: obsR)
        return max(0, dist)
      } catch {
        return fallbackPerceptualDistance(lhs.candidate, rhs.candidate)
      }
    }
    return fallbackPerceptualDistance(lhs.candidate, rhs.candidate)
  }

  /// 计算基于第一阶段 dHash 与 pHash 最小汉明距离的降级相似度距离估值。
  private static func fallbackPerceptualDistance(
    _ lhs: SimilarImageCandidate,
    _ rhs: SimilarImageCandidate
  ) -> Float {
    let dDist = (lhs.dhash ^ rhs.dhash).nonzeroBitCount
    let pDist = (lhs.phash ^ rhs.phash).nonzeroBitCount
    return Float(min(dDist, pDist)) / fallbackHammingDivisor
  }
}
