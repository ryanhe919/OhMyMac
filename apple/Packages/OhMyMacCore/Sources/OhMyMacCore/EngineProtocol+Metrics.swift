// 为核心引擎协议提供硬件实时指标采样与按需网络测速接口的默认实现与便捷重载。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回按请求模式标记的空系统指标快照。
  public func sampleSystemMetrics(mode: MetricsSamplingMode) async -> SystemMetricsSnapshot {
    SystemMetricsSnapshot(mode: mode)
  }

  /// 默认在未实现按需网络测速的引擎上返回不支持错误。
  public func runNetworkSpeedTest(operationID: String?) async throws -> NetworkSpeedTestResult {
    throw OhMyMacEngineError.operationFailed(L10n.tr("metrics.error.speedTestUnsupported"))
  }

  /// 省略操作标识参数的便捷按需网络测速重载。
  public func runNetworkSpeedTest() async throws -> NetworkSpeedTestResult {
    try await runNetworkSpeedTest(operationID: nil)
  }
}
