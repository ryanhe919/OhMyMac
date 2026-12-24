// 为核心引擎协议提供个人杂乱文件整理接口的默认占位实现。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回空的已挂载外置磁盘卷列表。
  public func listClutterVolumes() async -> [ClutterVolumeOption] {
    []
  }

  /// 默认返回空的个人杂乱文件四维扫描报告。
  public func scanClutter(
    _ request: ClutterScanRequest,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ClutterScanReport {
    ClutterScanReport()
  }
}
