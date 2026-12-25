// 为核心引擎协议提供文件粉碎预检与不可逆执行方法的默认实现及便捷重载。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回包含 APFS 写时复制物理限制说明的空粉碎预检计划。
  public func inspectShredTargets(paths: [String]) async throws -> ShredPlanReport {
    ShredPlanReport(
      targets: [],
      allowedCount: 0,
      blockedCount: 0,
      totalAllowedBytes: 0,
      apfsCowNotice: L10n.tr("shredder.cow.body")
    )
  }

  /// 默认强制执行未确认硬门控并在无底层实现时返回空粉碎报告。
  public func executeShredTargets(
    paths: [String],
    mode: ShredOverwriteMode,
    confirmedIrreversible: Bool,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ShredExecutionReport {
    guard confirmedIrreversible else {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("shredder.error.confirmationRequired"))
    }
    return ShredExecutionReport(
      dryRun: false,
      mode: mode,
      outcomes: [],
      shreddedCount: 0,
      failedCount: 0,
      totalShreddedBytes: 0,
      durationMs: 0,
      warnings: []
    )
  }

  /// 省略操作标识与进度回调的便捷文件粉碎执行重载。
  public func executeShredTargets(
    paths: [String],
    mode: ShredOverwriteMode,
    confirmedIrreversible: Bool
  ) async throws -> ShredExecutionReport {
    try await executeShredTargets(
      paths: paths,
      mode: mode,
      confirmedIrreversible: confirmedIrreversible,
      operationID: nil,
      onProgress: nil
    )
  }
}
