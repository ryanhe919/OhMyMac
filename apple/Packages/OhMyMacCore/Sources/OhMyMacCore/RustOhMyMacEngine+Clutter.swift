// 通过 UniFFI 桥接个人杂乱文件整理的外置磁盘卷发现与四维异步扫描接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步枚举当前已挂载且可供杂乱整理扫描的外置磁盘卷列表。
  public func listClutterVolumes() async -> [ClutterVolumeOption] {
    await handle.listClutterVolumes().map(Self.mapClutterVolume)
  }

  /// 异步执行个人杂乱文件四维扫描并实时推送阶段进度事件。
  public func scanClutter(
    _ request: ClutterScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ClutterScanReport {
    let listener: ScanProgressListener? = onProgress.map { ProgressCallbackBridge(handler: $0) }
    do {
      let raw = try await handle.scanClutter(
        request: FfiClutterScanRequest(
          scanRoots: request.scanRoots,
          includeDownloads: request.includeDownloads,
          includeDuplicates: request.includeDuplicates,
          includeLargeOld: request.includeLargeOld,
          includeAiClutter: request.includeAiClutter,
          duplicatePolicy: Self.toFfiDuplicatePolicy(request.duplicatePolicy),
          largeFileMinBytes: request.largeFileMinBytes,
          largeFileMinDays: request.largeFileMinDays,
          operationId: request.operationID
        ),
        listener: listener
      )
      return Self.mapClutterReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将领域重复文件保留策略转换为 FFI 策略枚举。
  static func toFfiDuplicatePolicy(
    _ policy: DuplicateRetentionPolicy
  ) -> FfiDuplicateRetentionPolicy {
    switch policy {
    case .newestModified: .newestModified
    case .oldestCreated: .oldestCreated
    case .shortestPath: .shortestPath
    case .preferDocuments: .preferDocuments
    }
  }

  /// 将 FFI 下载来源枚举映射为领域下载来源枚举。
  static func mapDownloadSourceKind(_ raw: FfiDownloadSourceKind) -> DownloadSourceKind {
    switch raw {
    case .safari: .safari
    case .chrome: .chrome
    case .arc: .arc
    case .edge: .edge
    case .firefox: .firefox
    case .slack: .slack
    case .weChat: .wechat
    case .mail: .mail
    case .airDrop: .airDrop
    case .appStoreOrInstaller: .appStoreOrInstaller
    case .directOrUnknown: .directOrUnknown
    }
  }

  /// 将 FFI 下载内容类型枚举映射为领域内容类型枚举。
  static func mapDownloadItemKind(_ raw: FfiDownloadItemKind) -> DownloadItemKind {
    switch raw {
    case .installer: .installer
    case .archive: .archive
    case .document: .document
    case .media: .media
    case .other: .other
    }
  }

  /// 将 FFI 磁盘卷选项记录映射为领域磁盘卷模型。
  static func mapClutterVolume(_ raw: FfiClutterVolumeOption) -> ClutterVolumeOption {
    ClutterVolumeOption(
      path: raw.path,
      name: raw.name,
      isExternal: raw.isExternal,
      isRemovable: raw.isRemovable,
      availableBytes: raw.availableBytes,
      totalBytes: raw.totalBytes
    )
  }

  /// 将 FFI 下载归类条目映射为领域下载条目模型。
  static func mapDownloadItem(_ raw: FfiDownloadClutterItem) -> DownloadClutterItem {
    DownloadClutterItem(
      id: raw.id,
      title: raw.title,
      path: raw.path,
      sizeBytes: raw.sizeBytes,
      sourceKind: mapDownloadSourceKind(raw.sourceKind),
      sourceLabel: raw.sourceLabel,
      whereFromURL: raw.whereFromUrl,
      itemKind: mapDownloadItemKind(raw.itemKind),
      downloadedEpochSecs: raw.downloadedEpochSecs,
      inactiveDays: raw.inactiveDays,
      isProtected: raw.isProtected
    )
  }

  /// 将 FFI 杂乱整理四维扫描报告映射为领域扫描报告模型。
  static func mapClutterReport(_ raw: FfiClutterScanReport) -> ClutterScanReport {
    ClutterScanReport(
      scannedRoots: raw.scannedRoots,
      availableVolumes: raw.availableVolumes.map(mapClutterVolume),
      downloads: raw.downloads.map(mapDownloadItem),
      duplicates: raw.duplicates.map(mapCleanupItem),
      largeOldFiles: raw.largeOldFiles.map(mapCleanupItem),
      aiClutter: raw.aiClutter.map(mapCleanupItem),
      totalReclaimableBytes: raw.totalReclaimableBytes,
      warnings: raw.warnings,
      durationMs: raw.durationMs,
      scannedAtEpochSecs: raw.scannedAtEpochSecs
    )
  }
}
