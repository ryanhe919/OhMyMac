// 通过 UniFFI 桥接系统性能维护任务总览查询与异步流式执行接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步采集系统性能维护任务目录、安全可选卷与实时内存统计总览。
  public func maintenanceOverview() async -> MaintenanceOverview {
    Self.mapMaintenanceOverview(await handle.maintenanceOverview())
  }

  /// 异步执行选定的系统性能维护任务并实时回调流式日志事件。
  public func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    try await runMaintenanceTasks(request, onLog: onLog, onSudoPrompt: nil)
  }

  /// 异步执行选定的系统性能维护任务、实时回调流式日志并按需通过 Askpass 请求管理员授权。
  public func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> MaintenanceRunReport {
    let listener: MaintenanceLogListener? = onLog.map { MaintenanceLogBridge(handler: $0) }
    let askpass: SudoAskpassProvider? = onSudoPrompt.map { SudoAskpassBridge(handler: $0) }
    do {
      let raw = try await handle.runMaintenanceTasks(
        request: FfiMaintenanceRunRequest(
          taskIds: request.taskIDs.map(Self.toFfiMaintenanceTaskID),
          targetVolume: request.targetVolume,
          operationId: request.operationID
        ),
        listener: listener,
        askpass: askpass
      )
      return Self.mapMaintenanceRunReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 Swift 维护任务标识枚举转换为 FFI 枚举。
  static func toFfiMaintenanceTaskID(_ id: MaintenanceTaskID) -> FfiMaintenanceTaskId {
    switch id {
    case .freeUpRam: .freeUpRam
    case .flushDnsCache: .flushDnsCache
    case .reindexSpotlight: .reindexSpotlight
    case .freeUpPurgeableSpace: .freeUpPurgeableSpace
    case .speedUpMail: .speedUpMail
    case .verifyStartupDisk: .verifyStartupDisk
    case .repairHomePermissionsAndLaunchServices: .repairHomePermissionsAndLaunchServices
    case .periodicMaintenance: .periodicMaintenance
    }
  }

  /// 将 FFI 维护任务标识枚举转换为 Swift 枚举。
  static func mapMaintenanceTaskID(_ raw: FfiMaintenanceTaskId) -> MaintenanceTaskID {
    switch raw {
    case .freeUpRam: .freeUpRam
    case .flushDnsCache: .flushDnsCache
    case .reindexSpotlight: .reindexSpotlight
    case .freeUpPurgeableSpace: .freeUpPurgeableSpace
    case .speedUpMail: .speedUpMail
    case .verifyStartupDisk: .verifyStartupDisk
    case .repairHomePermissionsAndLaunchServices: .repairHomePermissionsAndLaunchServices
    case .periodicMaintenance: .periodicMaintenance
    }
  }

  /// 将 FFI 维护任务终态枚举转换为 Swift 枚举。
  static func mapMaintenanceTaskStatus(
    _ raw: FfiMaintenanceTaskStatus
  ) -> MaintenanceTaskStatus {
    switch raw {
    case .succeeded: .succeeded
    case .partial: .partial
    case .failed: .failed
    case .blocked: .blocked
    case .cancelled: .cancelled
    }
  }

  /// 将 FFI 维护任务风险分级枚举转换为 Swift 枚举。
  static func mapMaintenanceRiskLevel(_ raw: FfiMaintenanceRiskLevel) -> MaintenanceRiskLevel {
    switch raw {
    case .safe: .safe
    case .requiresAdmin: .requiresAdmin
    case .destructiveReview: .destructiveReview
    }
  }

  /// 将 FFI 系统性能维护总览记录转换为 Swift 模型。
  static func mapMaintenanceOverview(_ raw: FfiMaintenanceOverview) -> MaintenanceOverview {
    MaintenanceOverview(
      tasks: raw.tasks.map {
        MaintenanceTaskDescriptor(
          id: mapMaintenanceTaskID($0.id),
          title: $0.title,
          summary: $0.summary,
          risk: mapMaintenanceRiskLevel($0.risk),
          requiresAdmin: $0.requiresAdmin,
          supportsVolumeSelection: $0.supportsVolumeSelection,
          recommendedSelected: $0.recommendedSelected,
          privilegeNote: $0.privilegeNote
        )
      },
      volumes: raw.volumes.map {
        MaintenanceVolumeOption(
          path: $0.path,
          name: $0.name,
          indexingStatus: $0.indexingStatus,
          isStartupDisk: $0.isStartupDisk
        )
      },
      ramTotalBytes: raw.ramTotalBytes,
      ramAvailableBytes: raw.ramAvailableBytes,
      lastRunEpochSecs: raw.lastRunEpochSecs,
      recommendedTaskCount: raw.recommendedTaskCount
    )
  }

  /// 将 FFI 批量维护执行报告记录转换为 Swift 模型。
  static func mapMaintenanceRunReport(_ raw: FfiMaintenanceRunReport) -> MaintenanceRunReport {
    MaintenanceRunReport(
      results: raw.results.map {
        MaintenanceTaskResult(
          taskID: mapMaintenanceTaskID($0.taskId),
          status: mapMaintenanceTaskStatus($0.status),
          summary: $0.summary,
          detail: $0.detail,
          beforeMetric: $0.beforeMetric,
          afterMetric: $0.afterMetric,
          reclaimedBytes: $0.reclaimedBytes,
          durationMs: $0.durationMs,
          requiresAdminElevation: $0.requiresAdminElevation,
          logs: $0.logs
        )
      },
      succeededCount: raw.succeededCount,
      failedCount: raw.failedCount,
      blockedCount: raw.blockedCount,
      totalReclaimedBytes: raw.totalReclaimedBytes,
      durationMs: raw.durationMs,
      completedAtEpochSecs: raw.completedAtEpochSecs
    )
  }

  /// 将 FFI 单条流式维护日志记录转换为 Swift 日志事件模型。
  static func mapMaintenanceLogEvent(_ raw: FfiMaintenanceLogEvent) -> MaintenanceLogEvent {
    MaintenanceLogEvent(
      operationID: raw.operationId,
      taskID: mapMaintenanceTaskID(raw.taskId),
      stream: raw.stream,
      line: raw.line,
      timestampEpochSecs: raw.timestampEpochSecs
    )
  }
}

/// 将 Rust 系统维护流式日志监听回调安全转发至 Swift 闭包。
private final class MaintenanceLogBridge: MaintenanceLogListener, Sendable {
  private let handler: @Sendable (MaintenanceLogEvent) -> Void

  /// 初始化系统维护日志回调桥接器。
  init(handler: @escaping @Sendable (MaintenanceLogEvent) -> Void) {
    self.handler = handler
  }

  /// 接收底层推送的流式日志事件并转换为 Swift 模型后派发。
  func onLog(event: FfiMaintenanceLogEvent) {
    handler(RustOhMyMacEngine.mapMaintenanceLogEvent(event))
  }
}
