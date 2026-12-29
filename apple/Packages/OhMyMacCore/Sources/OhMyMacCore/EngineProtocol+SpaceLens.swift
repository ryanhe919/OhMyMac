// 为核心引擎协议提供空间透镜扫描、单层查询与剪枝方法的默认实现和便捷重载。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回空的空间透镜扫描会话占位摘要。
  public func scanSpaceLens(
    rootPath: String,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SpaceLensSessionSummary {
    SpaceLensSessionSummary(
      sessionID: "space-default",
      rootPath: rootPath,
      totalScannedBytes: 0,
      totalFiles: 0,
      totalDirectories: 0
    )
  }

  /// 默认返回空的空间透镜单层节点占位视图。
  public func querySpaceLensLevel(
    sessionID: String,
    path: String,
    limit: UInt32
  ) throws -> SpaceLensLevelView {
    SpaceLensLevelView(
      sessionID: sessionID,
      currentPath: path,
      parentPath: nil,
      breadcrumbs: [
        SpaceLensBreadcrumb(name: URL(fileURLWithPath: path).lastPathComponent, path: path)
      ],
      totalBytes: 0,
      nodes: []
    )
  }

  /// 默认返回未剪枝的空间透镜会话占位摘要。
  public func pruneSpaceLensPaths(
    sessionID: String,
    removedPaths: [String],
    failedCount: UInt32
  ) throws -> SpaceLensSessionSummary {
    SpaceLensSessionSummary(
      sessionID: sessionID,
      rootPath: "/",
      totalScannedBytes: 0,
      totalFiles: 0,
      totalDirectories: 0
    )
  }

  /// 默认零失败计数地便捷调用空间透镜路径剪枝接口。
  public func pruneSpaceLensPaths(
    sessionID: String,
    removedPaths: [String]
  ) throws -> SpaceLensSessionSummary {
    try pruneSpaceLensPaths(sessionID: sessionID, removedPaths: removedPaths, failedCount: 0)
  }

  /// 默认返回空的空间透镜当前活跃会话摘要。
  public func spaceLensSessionSummary() -> SpaceLensSessionSummary? { nil }
}
