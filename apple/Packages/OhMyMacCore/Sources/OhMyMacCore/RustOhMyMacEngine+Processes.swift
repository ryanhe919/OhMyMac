// 通过 UniFFI 桥接全机登录与后台项扫描、实时进程采样以及受护栏保护的进程终止接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步扫描全机登录项、后台启动代理、守护进程与 BTM 条目并转换为 Swift 清单模型。
  public func scanGlobalStartupItems() async -> GlobalStartupInventory {
    Self.mapGlobalStartupInventory(await handle.scanGlobalStartupItems())
  }

  /// 异步采集当前全机活跃进程与高负载计数快照并转换为 Swift 模型。
  public func sampleRunningProcesses() async throws -> ProcessSnapshot {
    do {
      return Self.mapProcessSnapshot(try await handle.sampleRunningProcesses())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 经由底层 Rust 不可绕过保护护栏与身份防复用复验后向目标进程发送终止信号。
  public func terminateProcess(
    pid: UInt32,
    signal: ProcessSignalKind,
    expectedName: String?,
    expectedExecutablePath: String?
  ) async throws -> ProcessActionResult {
    do {
      let raw = try await handle.terminateProcess(
        pid: pid,
        signal: Self.toFfiProcessSignalKind(signal),
        expectedName: expectedName,
        expectedExecutablePath: expectedExecutablePath
      )
      return ProcessActionResult(
        pid: raw.pid,
        processName: raw.processName,
        succeeded: raw.succeeded,
        message: raw.message
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 Swift 进程信号类型枚举转换为 FFI 枚举。
  static func toFfiProcessSignalKind(_ signal: ProcessSignalKind) -> FfiProcessSignalKind {
    switch signal {
    case .gracefulTerminate: .gracefulTerminate
    case .forceKill: .forceKill
    }
  }

  /// 将 FFI 后台启动项来源枚举转换为 Swift 枚举。
  static func mapBackgroundItemKind(_ raw: FfiBackgroundItemKind) -> BackgroundItemKind {
    switch raw {
    case .loginItem: .loginItem
    case .userLaunchAgent: .userLaunchAgent
    case .globalLaunchAgent: .globalLaunchAgent
    case .globalLaunchDaemon: .globalLaunchDaemon
    case .embeddedHelper: .embeddedHelper
    case .btmBackgroundTask: .btmBackgroundTask
    }
  }

  /// 将 FFI 单条全局启动项记录转换为 Swift 模型。
  static func mapGlobalStartupItem(_ raw: FfiGlobalStartupItem) -> GlobalStartupItem {
    GlobalStartupItem(
      id: raw.id,
      label: raw.label,
      displayName: raw.displayName,
      kind: mapBackgroundItemKind(raw.kind),
      plistPath: raw.plistPath,
      programPath: raw.programPath,
      hostAppName: raw.hostAppName,
      hostBundleID: raw.hostBundleId,
      isEnabled: raw.isEnabled,
      isRunning: raw.isRunning,
      runningPID: raw.runningPid,
      cpuPercentTenths: raw.cpuPercentTenths,
      memoryBytes: raw.memoryBytes,
      isOrphaned: raw.isOrphaned,
      isAppleSystem: raw.isAppleSystem,
      requiresAdmin: raw.requiresAdmin,
      canToggleDirectly: raw.canToggleDirectly,
      canRemoveToTrash: raw.canRemoveToTrash,
      statusNote: raw.statusNote
    )
  }

  /// 将 FFI 全机登录与后台项清单转换为 Swift 模型。
  static func mapGlobalStartupInventory(
    _ raw: FfiGlobalStartupInventory
  ) -> GlobalStartupInventory {
    GlobalStartupInventory(
      loginItems: raw.loginItems.map(mapGlobalStartupItem),
      backgroundItems: raw.backgroundItems.map(mapGlobalStartupItem),
      orphanedCount: raw.orphanedCount,
      runningCount: raw.runningCount,
      scannedAtEpochSecs: raw.scannedAtEpochSecs
    )
  }

  /// 将 FFI 单条进程采样记录转换为 Swift 模型。
  static func mapProcessSample(_ raw: FfiProcessSample) -> ProcessSample {
    ProcessSample(
      pid: raw.pid,
      ppid: raw.ppid,
      uid: raw.uid,
      name: raw.name,
      executablePath: raw.executablePath,
      bundleID: raw.bundleId,
      userName: raw.userName,
      cpuPercentTenths: raw.cpuPercentTenths,
      memoryBytes: raw.memoryBytes,
      cpuTimeSecs: raw.cpuTimeSecs,
      isSystemProtected: raw.isSystemProtected,
      isSelfProcess: raw.isSelfProcess,
      isGuiApp: raw.isGuiApp,
      protectionReason: raw.protectionReason,
      isHung: false
    )
  }

  /// 将 FFI 实时进程快照转换为 Swift 模型。
  static func mapProcessSnapshot(_ raw: FfiProcessSnapshot) -> ProcessSnapshot {
    ProcessSnapshot(
      processes: raw.processes.map(mapProcessSample),
      heavyCPUCount: raw.heavyCpuCount,
      heavyMemoryCount: raw.heavyMemoryCount,
      totalProcessCount: raw.totalProcessCount,
      sampledAtEpochSecs: raw.sampledAtEpochSecs
    )
  }
}
