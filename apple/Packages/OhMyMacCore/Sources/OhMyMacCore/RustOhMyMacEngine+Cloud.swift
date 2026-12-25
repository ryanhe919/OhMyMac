// 通过 UniFFI 桥接 iCloud Drive 与本地 FileProvider 云盘零回拉元数据扫描接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步执行 iCloud Drive 与本地 FileProvider 云盘的零回拉只读元数据扫描。
  public func scanCloudStorage(
    _ request: CloudScanRequest,
    operationID: String?
  ) async throws -> CloudScanReport {
    do {
      let raw = try await handle.scanCloudStorage(
        request: Self.toFfiCloudScanRequest(request),
        operationId: operationID
      )
      return Self.mapCloudScanReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 Swift 云盘提供方枚举转换为 UniFFI 枚举。
  static func toFfiCloudProviderKind(_ value: CloudProviderKind) -> FfiCloudProviderKind {
    switch value {
    case .iCloudDrive: .iCloudDrive
    case .googleDrive: .googleDrive
    case .oneDrive: .oneDrive
    case .dropbox: .dropbox
    case .box: .box
    case .otherFileProvider: .otherFileProvider
    }
  }

  /// 将 UniFFI 云盘提供方枚举转换为 Swift 领域枚举。
  static func mapCloudProviderKind(_ raw: FfiCloudProviderKind) -> CloudProviderKind {
    switch raw {
    case .iCloudDrive: .iCloudDrive
    case .googleDrive: .googleDrive
    case .oneDrive: .oneDrive
    case .dropbox: .dropbox
    case .box: .box
    case .otherFileProvider: .otherFileProvider
    }
  }

  /// 将 Swift 云盘扫描请求转换为 UniFFI 请求结构。
  static func toFfiCloudScanRequest(_ request: CloudScanRequest) -> FfiCloudScanRequest {
    FfiCloudScanRequest(
      providerFilter: request.providerFilter.map(toFfiCloudProviderKind),
      minSizeBytes: request.minSizeBytes,
      minAgeDays: request.minAgeDays,
      includeDataless: request.includeDataless,
      maxItems: request.maxItems
    )
  }

  /// 将 UniFFI 云盘挂载卷汇总模型转换为 Swift 领域模型。
  static func mapCloudProviderSummary(_ raw: FfiCloudProviderSummary) -> CloudProviderSummary {
    CloudProviderSummary(
      provider: mapCloudProviderKind(raw.provider),
      displayName: raw.displayName,
      mountPath: raw.mountPath,
      downloadedFileCount: raw.downloadedFileCount,
      datalessFileCount: raw.datalessFileCount,
      localPhysicalBytes: raw.localPhysicalBytes,
      cloudOnlyLogicalBytes: raw.cloudOnlyLogicalBytes,
      totalLogicalBytes: raw.totalLogicalBytes,
      supportsSafeEviction: raw.supportsSafeEviction
    )
  }

  /// 将 UniFFI 单条云盘文件元数据模型转换为 Swift 领域模型。
  static func mapCloudStorageItem(_ raw: FfiCloudStorageItem) -> CloudStorageItem {
    CloudStorageItem(
      id: raw.id,
      provider: mapCloudProviderKind(raw.provider),
      displayName: raw.displayName,
      path: raw.path,
      relativePath: raw.relativePath,
      logicalBytes: raw.logicalBytes,
      physicalBytes: raw.physicalBytes,
      isDataless: raw.isDataless,
      lastAccessedEpochSecs: raw.lastAccessedEpochSecs,
      modifiedEpochSecs: raw.modifiedEpochSecs,
      ageDays: raw.ageDays,
      supportsSafeEviction: raw.supportsSafeEviction
    )
  }

  /// 将 UniFFI 云盘扫描汇总报告转换为 Swift 领域报告模型。
  static func mapCloudScanReport(_ raw: FfiCloudScanReport) -> CloudScanReport {
    CloudScanReport(
      providers: raw.providers.map(mapCloudProviderSummary),
      items: raw.items.map(mapCloudStorageItem),
      totalLocalPhysicalBytes: raw.totalLocalPhysicalBytes,
      totalCloudOnlyLogicalBytes: raw.totalCloudOnlyLogicalBytes,
      totalDownloadedFiles: raw.totalDownloadedFiles,
      totalDatalessFiles: raw.totalDatalessFiles,
      restrictedDirCount: raw.restrictedDirCount,
      warnings: raw.warnings,
      durationMs: raw.durationMs
    )
  }
}
