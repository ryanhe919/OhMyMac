// 通过 UniFFI 桥接空间透镜并行目录树扫描、单层 Top-N 懒加载查询与废纸篓剪枝接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步执行空间透镜目录树扫描并流式转发实时扫描进度事件。
  public func scanSpaceLens(
    rootPath: String,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SpaceLensSessionSummary {
    let listener: ScanProgressListener? = onProgress.map { ProgressCallbackBridge(handler: $0) }
    do {
      let raw = try await handle.scanSpaceLens(
        rootPath: rootPath,
        operationId: operationID,
        listener: listener
      )
      return Self.mapSpaceLensSessionSummary(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 按会话标识与目标路径懒加载空间透镜单层 Top-N 节点与面包屑视图。
  public func querySpaceLensLevel(
    sessionID: String,
    path: String,
    limit: UInt32
  ) throws -> SpaceLensLevelView {
    do {
      let raw = try handle.querySpaceLensLevel(
        sessionId: sessionID,
        path: path,
        limit: limit
      )
      return Self.mapSpaceLensLevelView(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将已移入废纸篓的路径列表从活跃目录树中剪枝并按失败数记录操作历史。
  public func pruneSpaceLensPaths(
    sessionID: String,
    removedPaths: [String],
    failedCount: UInt32
  ) throws -> SpaceLensSessionSummary {
    do {
      let raw = try handle.pruneSpaceLensPaths(
        sessionId: sessionID,
        removedPaths: removedPaths,
        failedCount: failedCount
      )
      return Self.mapSpaceLensSessionSummary(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 返回当前活跃空间透镜会话的最新统计摘要，无活跃会话时返回空值。
  public func spaceLensSessionSummary() -> SpaceLensSessionSummary? {
    handle.spaceLensSessionSummary().map(Self.mapSpaceLensSessionSummary)
  }

  /// 将 FFI 空间节点分类枚举转换为 Swift 领域枚举。
  static func mapSpaceNodeKind(_ raw: FfiSpaceNodeKind) -> SpaceNodeKind {
    switch raw {
    case .directory: .directory
    case .file: .file
    case .appBundle: .appBundle
    case .otherAggregated: .otherAggregated
    }
  }

  /// 将 FFI 卷空间构成记录转换为 Swift 模型。
  static func mapSpaceVolumeBreakdown(_ raw: FfiSpaceVolumeBreakdown) -> SpaceVolumeBreakdown {
    SpaceVolumeBreakdown(
      volumePath: raw.volumePath,
      totalBytes: raw.totalBytes,
      usedBytes: raw.usedBytes,
      availableBytes: raw.availableBytes,
      purgeableBytes: raw.purgeableBytes,
      userBytes: raw.userBytes,
      appsBytes: raw.appsBytes,
      systemBytes: raw.systemBytes
    )
  }

  /// 将 FFI 空间透镜会话摘要记录转换为 Swift 模型。
  static func mapSpaceLensSessionSummary(
    _ raw: FfiSpaceLensSessionSummary
  ) -> SpaceLensSessionSummary {
    SpaceLensSessionSummary(
      sessionID: raw.sessionId,
      rootPath: raw.rootPath,
      totalScannedBytes: raw.totalScannedBytes,
      totalFiles: raw.totalFiles,
      totalDirectories: raw.totalDirectories,
      restrictedDirCount: raw.restrictedDirCount,
      hardlinkDedupCount: raw.hardlinkDedupCount,
      durationMs: raw.durationMs,
      volumeBreakdown: mapSpaceVolumeBreakdown(raw.volumeBreakdown),
      scannedAtEpochSecs: raw.scannedAtEpochSecs
    )
  }

  /// 将 FFI 空间透镜单节点记录转换为 Swift 模型。
  static func mapSpaceLensNode(_ raw: FfiSpaceLensNode) -> SpaceLensNode {
    SpaceLensNode(
      id: raw.id,
      name: raw.name,
      path: raw.path,
      parentPath: raw.parentPath,
      kind: mapSpaceNodeKind(raw.kind),
      sizeBytes: raw.sizeBytes,
      apparentSizeBytes: raw.apparentSizeBytes,
      itemCount: raw.itemCount,
      shareOfParent: raw.shareOfParent,
      isProtected: raw.isProtected,
      protectionReason: raw.protectionReason,
      isRestricted: raw.isRestricted,
      hasChildren: raw.hasChildren,
      modifiedEpochSecs: raw.modifiedEpochSecs
    )
  }

  /// 将 FFI 空间透镜单层视图记录转换为 Swift 模型。
  static func mapSpaceLensLevelView(_ raw: FfiSpaceLensLevelView) -> SpaceLensLevelView {
    SpaceLensLevelView(
      sessionID: raw.sessionId,
      currentPath: raw.currentPath,
      parentPath: raw.parentPath,
      breadcrumbs: raw.breadcrumbs.map { SpaceLensBreadcrumb(name: $0.name, path: $0.path) },
      totalBytes: raw.totalBytes,
      nodes: raw.nodes.map(mapSpaceLensNode)
    )
  }
}
