// 为核心引擎协议提供云盘零回拉只读元数据扫描的默认实现与便捷重载。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回空的云盘本地只读元数据扫描报告。
  public func scanCloudStorage(
    _ request: CloudScanRequest,
    operationID: String?
  ) async throws -> CloudScanReport {
    CloudScanReport()
  }

  /// 使用默认参数与自动操作编号便捷执行云盘本地只读元数据扫描。
  public func scanCloudStorage(
    _ request: CloudScanRequest = CloudScanRequest()
  ) async throws -> CloudScanReport {
    try await scanCloudStorage(request, operationID: nil)
  }
}
