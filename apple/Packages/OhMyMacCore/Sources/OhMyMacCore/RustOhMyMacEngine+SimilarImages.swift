// 通过 UniFFI 桥接相似图片第一阶段 Rust 预扫描接口并与本地 Apple Vision 聚类引擎组成完整混合流水线。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步调用 Rust 核心引擎执行相似图片第一阶段并行解码、感知哈希提取与快速分桶。
  public func prescanSimilarImages(
    _ request: SimilarImageScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SimilarImagePreScanReport {
    let listener: ScanProgressListener? = onProgress.map { ProgressCallbackBridge(handler: $0) }
    do {
      let raw = try await handle.prescanSimilarImages(
        request: FfiSimilarImageScanRequest(
          scanRoots: request.scanRoots,
          timeWindowSecs: request.timeWindowSecs,
          maxHammingDistance: request.maxHammingDistance,
          operationId: request.operationID
        ),
        listener: listener
      )
      return Self.mapSimilarImagePreScanReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 FFI 相似图片候选记录映射为领域候选图片模型。
  static func mapSimilarImageCandidate(
    _ raw: FfiSimilarImageCandidate
  ) -> SimilarImageCandidate {
    SimilarImageCandidate(
      id: raw.id,
      path: raw.path,
      fileName: raw.fileName,
      sizeBytes: raw.sizeBytes,
      width: raw.width,
      height: raw.height,
      dhash: raw.dhash,
      phash: raw.phash,
      capturedEpochSecs: raw.capturedEpochSecs,
      modifiedEpochSecs: raw.modifiedEpochSecs,
      exifScore: raw.exifScore,
      format: raw.format
    )
  }

  /// 将 FFI 相似图片第一阶段候选桶映射为领域候选桶模型。
  static func mapSimilarImageBucket(_ raw: FfiSimilarImageBucket) -> SimilarImageBucket {
    SimilarImageBucket(
      id: raw.bucketId,
      candidates: raw.candidates.map(mapSimilarImageCandidate)
    )
  }

  /// 将 FFI 相似图片第一阶段预扫描报告映射为领域预扫描报告模型。
  static func mapSimilarImagePreScanReport(
    _ raw: FfiSimilarImagePreScanReport
  ) -> SimilarImagePreScanReport {
    SimilarImagePreScanReport(
      scannedRoots: raw.scannedRoots,
      totalImagesScanned: raw.totalImagesScanned,
      skippedUnreadableCount: raw.skippedUnreadableCount,
      buckets: raw.buckets.map(mapSimilarImageBucket),
      warnings: raw.warnings,
      durationMs: raw.durationMs
    )
  }
}
