// 通过 UniFFI 桥接文件粉碎机安全预检与受硬确认门控保护的不可逆粉碎执行接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步预检待粉碎路径的安全准入状态、不可变锁定标志、占用进程与 APFS 限制说明。
  public func inspectShredTargets(paths: [String]) async throws -> ShredPlanReport {
    do {
      let raw = try await handle.inspectShredTargets(paths: paths)
      return Self.mapShredPlanReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 异步执行正式不可逆文件粉碎并通过回调流式推送处理进度。
  public func executeShredTargets(
    paths: [String],
    mode: ShredOverwriteMode,
    confirmedIrreversible: Bool,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ShredExecutionReport {
    let listener: ScanProgressListener? = onProgress.map { ProgressCallbackBridge(handler: $0) }
    do {
      let raw = try await handle.executeShredTargets(
        paths: paths,
        mode: Self.toFfiShredOverwriteMode(mode),
        confirmedIrreversible: confirmedIrreversible,
        operationId: operationID,
        listener: listener
      )
      return Self.mapShredExecutionReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 Swift 覆写模式枚举转换为 FFI 覆写模式枚举。
  static func toFfiShredOverwriteMode(_ mode: ShredOverwriteMode) -> FfiShredOverwriteMode {
    switch mode {
    case .singlePassRandom: .singlePassRandom
    case .threePassRandom: .threePassRandom
    }
  }

  /// 将 FFI 覆写模式枚举还原为 Swift 覆写模式枚举。
  static func mapShredOverwriteMode(_ raw: FfiShredOverwriteMode) -> ShredOverwriteMode {
    switch raw {
    case .singlePassRandom: .singlePassRandom
    case .threePassRandom: .threePassRandom
    }
  }

  /// 将 FFI 目标类别枚举转换为 Swift 目标类别枚举。
  static func mapShredTargetKind(_ raw: FfiShredTargetKind) -> ShredTargetKind {
    switch raw {
    case .file: .file
    case .directory: .directory
    case .symlink: .symlink
    }
  }

  /// 将 FFI 安全准入状态枚举转换为 Swift 安全准入枚举。
  static func mapShredTargetSafety(_ raw: FfiShredTargetSafety) -> ShredTargetSafety {
    switch raw {
    case .allowed: .allowed
    case .blocked(let reason): .blocked(reason: reason)
    }
  }

  /// 将 FFI 单目标预检详情记录转换为 Swift 模型。
  static func mapShredTargetInspection(_ raw: FfiShredTargetInspection) -> ShredTargetInspection {
    ShredTargetInspection(
      path: raw.path,
      canonicalPath: raw.canonicalPath,
      name: raw.name,
      kind: mapShredTargetKind(raw.kind),
      sizeBytes: raw.sizeBytes,
      itemCount: raw.itemCount,
      isUserImmutable: raw.isUserImmutable,
      isSystemImmutable: raw.isSystemImmutable,
      occupyingProcesses: raw.occupyingProcesses,
      safety: mapShredTargetSafety(raw.safety)
    )
  }

  /// 将 FFI 预检总览计划记录转换为 Swift 模型。
  static func mapShredPlanReport(_ raw: FfiShredPlanReport) -> ShredPlanReport {
    ShredPlanReport(
      targets: raw.targets.map(mapShredTargetInspection),
      allowedCount: raw.allowedCount,
      blockedCount: raw.blockedCount,
      totalAllowedBytes: raw.totalAllowedBytes,
      apfsCowNotice: raw.apfsCowNotice
    )
  }

  /// 将 FFI 单项粉碎执行结果记录转换为 Swift 模型。
  static func mapShredItemOutcome(_ raw: FfiShredItemOutcome) -> ShredItemOutcome {
    ShredItemOutcome(
      path: raw.path,
      succeeded: raw.succeeded,
      bytesShredded: raw.bytesShredded,
      unlockedImmutable: raw.unlockedImmutable,
      error: raw.error
    )
  }

  /// 将 FFI 文件粉碎汇总报告记录转换为 Swift 模型。
  static func mapShredExecutionReport(_ raw: FfiShredExecutionReport) -> ShredExecutionReport {
    ShredExecutionReport(
      dryRun: raw.dryRun,
      mode: mapShredOverwriteMode(raw.mode),
      outcomes: raw.outcomes.map(mapShredItemOutcome),
      shreddedCount: raw.shreddedCount,
      failedCount: raw.failedCount,
      totalShreddedBytes: raw.totalShreddedBytes,
      durationMs: raw.durationMs,
      warnings: raw.warnings
    )
  }
}
