// 为模拟引擎提供相似图片混合检测模块的确定性样本数据、灵敏度模拟过滤与线程安全状态容器。

import Foundation

/// 维护模拟引擎相似图片样本报告与调用请求记录的线程安全状态容器。
public final class MockSimilarImagesState: @unchecked Sendable {
  private let lock = NSLock()
  private var customReport: SimilarImagesReport?
  private var recordedSensitivities: [SimilarImageSensitivity] = []
  private var recordedRoots: [[String]] = []

  /// 初始化默认模拟相似图片状态容器。
  public init() {}

  /// 覆盖模拟引擎返回的相似图片扫描报告。
  public func setReport(_ report: SimilarImagesReport?) {
    lock.withLock { customReport = report }
  }

  /// 读取当前覆写的相似图片扫描报告（未覆写时返回空）。
  public func currentCustomReport() -> SimilarImagesReport? {
    lock.withLock { customReport }
  }

  /// 记录一次相似图片扫描调用的目录列表与灵敏度档位。
  public func record(roots: [String], sensitivity: SimilarImageSensitivity) {
    lock.withLock {
      recordedRoots.append(roots)
      recordedSensitivities.append(sensitivity)
    }
  }

  /// 返回累计记录的全部灵敏度调用历史快照。
  public func capturedSensitivities() -> [SimilarImageSensitivity] {
    lock.withLock { recordedSensitivities }
  }

  /// 返回累计记录的全部扫描根目录历史快照。
  public func capturedRoots() -> [[String]] {
    lock.withLock { recordedRoots }
  }
}

extension MockOhMyMacEngine {
  public static let emptySimilarImagesReport = SimilarImagesReport(  // 空场景的相似图片扫描报告样本
    scannedRoots: [],
    totalImagesScanned: 0,
    groups: [],
    totalReclaimableBytes: 0,
    warnings: [],
    durationMs: 12
  )

  public static let sampleSimilarImagesReport: SimilarImagesReport =
    makeSampleSimilarImagesReport(  // 默认均衡灵敏度的预置相似图片样本报告
      sensitivity: .balanced
    )

  /// 按指定灵敏度档位构造确定性预置相似图片分组样本（每组严格锁定唯一推荐保留主图）。
  public static func makeSampleSimilarImagesReport(
    sensitivity: SimilarImageSensitivity,
    scanRoots: [String] = ["/Users/demo/Pictures", "/Users/demo/Downloads"]
  ) -> SimilarImagesReport {
    let portraitGroup = sampleStudioPortraitGroup()
    let sunsetGroup = sampleKyotoSunsetGroup()
    let cafeBroadGroup = sampleCafeBroadGroup()

    let groups: [SimilarPhotoGroup] =
      switch sensitivity {
      case .strict: [portraitGroup]
      case .balanced: [portraitGroup, sunsetGroup]
      case .broad: [portraitGroup, sunsetGroup, cafeBroadGroup]
      }
    let totalBytes = groups.reduce(UInt64(0)) { $0 &+ $1.reclaimableBytes }
    return SimilarImagesReport(
      scannedRoots: scanRoots.isEmpty
        ? ["/Users/demo/Pictures", "/Users/demo/Downloads"] : scanRoots,
      totalImagesScanned: 428,
      groups: groups,
      totalReclaimableBytes: totalBytes,
      warnings: [],
      durationMs: 146
    )
  }

  /// 构造京都日落三连拍模拟相似照片分组样本。
  private static func sampleKyotoSunsetGroup() -> SimilarPhotoGroup {
    SimilarPhotoGroup(
      id: "sim:group:kyoto-sunset",
      photos: [
        SimilarPhotoItem(
          id: "sim:photo:kyoto-1",
          path: "/Users/demo/Pictures/KyotoTrip/IMG_4821.HEIC",
          fileName: "IMG_4821.HEIC",
          sizeBytes: 4_850_000,
          width: 4032,
          height: 3024,
          capturedEpochSecs: 1_760_248_920,
          modifiedEpochSecs: 1_760_248_920,
          sharpnessScore: 864.5,
          exifScore: 95,
          qualityScore: 98.4,
          isGroupPrimary: true,
          distanceFromPrimary: 0.0,
          format: "HEIC",
          isProtected: false
        ),
        SimilarPhotoItem(
          id: "sim:photo:kyoto-2",
          path: "/Users/demo/Pictures/KyotoTrip/IMG_4822.HEIC",
          fileName: "IMG_4822.HEIC",
          sizeBytes: 4_120_000,
          width: 4032,
          height: 3024,
          capturedEpochSecs: 1_760_248_922,
          modifiedEpochSecs: 1_760_248_922,
          sharpnessScore: 412.0,
          exifScore: 95,
          qualityScore: 81.2,
          isGroupPrimary: false,
          distanceFromPrimary: 0.14,
          format: "HEIC",
          isProtected: false
        ),
        SimilarPhotoItem(
          id: "sim:photo:kyoto-3",
          path: "/Users/demo/Pictures/KyotoTrip/IMG_4823_edit.JPG",
          fileName: "IMG_4823_edit.JPG",
          sizeBytes: 2_380_000,
          width: 3024,
          height: 2268,
          capturedEpochSecs: 1_760_248_926,
          modifiedEpochSecs: 1_760_249_400,
          sharpnessScore: 285.4,
          exifScore: 60,
          qualityScore: 64.5,
          isGroupPrimary: false,
          distanceFromPrimary: 0.28,
          format: "JPEG",
          isProtected: false
        ),
      ],
      primaryPhotoID: "sim:photo:kyoto-1",
      reclaimableBytes: 6_500_000,
      averageSimilarity: 0.91
    )
  }

  /// 构造高分辨率影棚人像清晰与柔焦对比模拟相似照片分组样本。
  private static func sampleStudioPortraitGroup() -> SimilarPhotoGroup {
    SimilarPhotoGroup(
      id: "sim:group:studio-portrait",
      photos: [
        SimilarPhotoItem(
          id: "sim:photo:studio-1",
          path: "/Users/demo/Pictures/Studio/DSC09102.PNG",
          fileName: "DSC09102.PNG",
          sizeBytes: 12_400_000,
          width: 5472,
          height: 3648,
          capturedEpochSecs: 1_761_110_400,
          modifiedEpochSecs: 1_761_110_400,
          sharpnessScore: 1_120.8,
          exifScore: 100,
          qualityScore: 99.1,
          isGroupPrimary: true,
          distanceFromPrimary: 0.0,
          format: "PNG",
          isProtected: false
        ),
        SimilarPhotoItem(
          id: "sim:photo:studio-2",
          path: "/Users/demo/Pictures/Studio/DSC09103_soft.PNG",
          fileName: "DSC09103_soft.PNG",
          sizeBytes: 11_800_000,
          width: 5472,
          height: 3648,
          capturedEpochSecs: 1_761_110_404,
          modifiedEpochSecs: 1_761_110_404,
          sharpnessScore: 318.2,
          exifScore: 100,
          qualityScore: 76.8,
          isGroupPrimary: false,
          distanceFromPrimary: 0.19,
          format: "PNG",
          isProtected: false
        ),
      ],
      primaryPhotoID: "sim:photo:studio-1",
      reclaimableBytes: 11_800_000,
      averageSimilarity: 0.87
    )
  }

  /// 构造宽松档位下新增召回的咖啡拉花裁剪对比模拟分组样本。
  private static func sampleCafeBroadGroup() -> SimilarPhotoGroup {
    SimilarPhotoGroup(
      id: "sim:group:coffee-latte",
      photos: [
        SimilarPhotoItem(
          id: "sim:photo:cafe-1",
          path: "/Users/demo/Downloads/LatteArt_HD.WEBP",
          fileName: "LatteArt_HD.WEBP",
          sizeBytes: 1_850_000,
          width: 3024,
          height: 3024,
          capturedEpochSecs: 1_762_004_200,
          modifiedEpochSecs: 1_762_004_200,
          sharpnessScore: 690.2,
          exifScore: 70,
          qualityScore: 91.5,
          isGroupPrimary: true,
          distanceFromPrimary: 0.0,
          format: "WEBP",
          isProtected: false
        ),
        SimilarPhotoItem(
          id: "sim:photo:cafe-2",
          path: "/Users/demo/Downloads/LatteArt_Cropped.JPG",
          fileName: "LatteArt_Cropped.JPG",
          sizeBytes: 980_000,
          width: 2048,
          height: 2048,
          capturedEpochSecs: 1_762_004_240,
          modifiedEpochSecs: 1_762_004_240,
          sharpnessScore: 410.6,
          exifScore: 40,
          qualityScore: 68.3,
          isGroupPrimary: false,
          distanceFromPrimary: 0.54,
          format: "JPEG",
          isProtected: false
        ),
      ],
      primaryPhotoID: "sim:photo:cafe-1",
      reclaimableBytes: 980_000,
      averageSimilarity: 0.72
    )
  }

  /// 模拟执行相似图片第一阶段感知哈希预扫描。
  public func prescanSimilarImages(
    _ request: SimilarImageScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagePreScanReport {
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }
    onProgress?(
      ScanProgressEvent(
        stage: "hashing",
        message: L10n.tr("clutter.similar.status.scanning"),
        completedSteps: 40,
        totalSteps: 100,
        discoveredCount: 428
      )
    )
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(smartCareSimulatedDelayMs))
    }
    try Task.checkCancellation()
    return SimilarImagePreScanReport(
      scannedRoots: request.scanRoots,
      totalImagesScanned: 428,
      skippedUnreadableCount: 0,
      buckets: [],
      warnings: [],
      durationMs: 48
    )
  }

  /// 模拟执行相似图片两阶段混合检测并按灵敏度返回确定性相似照片分组报告。
  public func scanSimilarImages(
    scanRoots: [String],
    sensitivity: SimilarImageSensitivity,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagesReport {
    similarImagesMock.record(roots: scanRoots, sensitivity: sensitivity)
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }
    onProgress?(
      ScanProgressEvent(
        stage: "hashing",
        message: L10n.tr("clutter.similar.status.scanning"),
        completedSteps: 30,
        totalSteps: 100,
        discoveredCount: 428
      )
    )
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(smartCareSimulatedDelayMs))
    }
    try Task.checkCancellation()
    if let opID = operationID {
      let cancelled = stateLock.withLock { mockCancelledOperationIDs.contains(opID) }
      if cancelled {
        throw CancellationError()
      }
    }
    if let overridden = similarImagesMock.currentCustomReport() {
      return overridden
    }
    if health().engineVersion == "0.1.0-empty" {
      return Self.emptySimilarImagesReport
    }
    let built = Self.makeSampleSimilarImagesReport(sensitivity: sensitivity, scanRoots: scanRoots)
    onProgress?(
      ScanProgressEvent(
        stage: "completed",
        message: L10n.tr("clutter.similar.progress.done", built.groups.count),
        completedSteps: 100,
        totalSteps: 100,
        discoveredCount: UInt32(built.groups.count)
      )
    )
    return built
  }
}
