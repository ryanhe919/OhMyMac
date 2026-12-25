// 为核心引擎协议提供相似图片第一阶段预扫描与两阶段混合检测接口的默认兜底实现。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回空的相似图片第一阶段预扫描报告。
  public func prescanSimilarImages(
    _ request: SimilarImageScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagePreScanReport {
    SimilarImagePreScanReport(scannedRoots: request.scanRoots)
  }

  /// 默认先执行第一阶段预扫描，再通过本地 Vision 聚类引擎完成高精度分组与主图评分。
  public func scanSimilarImages(
    scanRoots: [String],
    sensitivity: SimilarImageSensitivity,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagesReport {
    let preScanRequest = SimilarImageScanRequest(
      scanRoots: scanRoots,
      timeWindowSecs: sensitivity.timeWindowSecs,
      maxHammingDistance: sensitivity.maxHammingDistance,
      operationID: operationID
    )
    let preScan = try await prescanSimilarImages(preScanRequest) { event in
      let scaledStep = min(50, event.completedSteps / 2)
      onProgress?(
        ScanProgressEvent(
          stage: event.stage,
          message: event.message,
          completedSteps: scaledStep,
          totalSteps: 100,
          discoveredCount: event.discoveredCount
        )
      )
    }
    try Task.checkCancellation()
    let clusterer = VisionSimilarImageClusterer()
    return try await clusterer.cluster(
      preScan: preScan,
      sensitivity: sensitivity,
      onProgress: onProgress
    )
  }
}
