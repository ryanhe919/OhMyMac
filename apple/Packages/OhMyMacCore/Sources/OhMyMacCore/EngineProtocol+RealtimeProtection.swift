// 为核心引擎协议提供实时恶意软件监控与后台定期增量查杀的默认兜底实现。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回关闭实时监听、每日增量扫描的安全默认配置。
  public func realtimeProtectionConfig() throws -> RealtimeProtectionConfig {
    RealtimeProtectionConfig()
  }

  /// 默认直接回传传入的实时防护配置。
  public func saveRealtimeProtectionConfig(
    _ config: RealtimeProtectionConfig
  ) throws -> RealtimeProtectionConfig {
    config
  }

  /// 默认返回未运行的实时监控状态占位快照。
  public func startRealtimeProtection() throws -> RealtimeProtectionStatus {
    RealtimeProtectionStatus(isRunning: false, backendName: "Sandbox Feeder")
  }

  /// 默认返回已停止的实时监控状态占位快照。
  public func stopRealtimeProtection() throws -> RealtimeProtectionStatus {
    RealtimeProtectionStatus(isRunning: false, backendName: "Sandbox Feeder")
  }

  /// 默认返回未运行的实时监控状态快照。
  public func realtimeProtectionStatus() throws -> RealtimeProtectionStatus {
    RealtimeProtectionStatus(isRunning: false, backendName: "Sandbox Feeder")
  }

  /// 默认返回空的实时恶意威胁告警列表。
  public func listRealtimeAlerts(
    limit: UInt32,
    activeOnly: Bool
  ) throws -> [RealtimeMalwareAlert] {
    []
  }

  /// 默认返回未匹配任何实时告警记录。
  public func acknowledgeRealtimeAlert(alertID: String) throws -> Bool {
    false
  }

  /// 默认返回不支持通过实时告警直接隔离的错误。
  public func quarantineRealtimeAlert(alertID: String) throws -> QuarantineEntry {
    throw OhMyMacEngineError.operationFailed(
      "realtime alert quarantine is unsupported by this engine"
    )
  }

  /// 默认返回空的后台增量扫描汇总报告。
  public func scanMalwareIncremental(
    _ request: IncrementalScanRequest,
    operationID: String?
  ) async throws -> IncrementalScanReport {
    IncrementalScanReport()
  }

  /// 默认返回零条已清空的增量缓存记录。
  public func clearIncrementalScanCache() throws -> UInt64 {
    0
  }
}
