// 扩展性能状态容器，提供异步实时进程采样、去重高负载计数、无响应应用融合与安全退出控制。

import Foundation
import OhMyMacCore

/// 为实时进程采样领域模型提供可安全终止资格的单一真源判定扩展。
extension ProcessSample {
  /// 指示该进程是否允许由用户发起优雅退出或强制终止（排除系统保护、自身进程及核心 PID）。
  public var canTerminate: Bool {
    let selfPID = UInt32(ProcessInfo.processInfo.processIdentifier)
    return !isSystemProtected && !isSelfProcess && pid > 1 && pid != selfPID
  }
}

extension PerformanceStore {
  private static let heavyCPUTenthsThreshold: UInt32 = 250  // 高 CPU 负载进程阈值（25.0%）
  private static let heavyMemoryBytesThreshold: UInt64 = 512 * 1024 * 1024  // 高内存进程阈值（512 MiB）

  /// 返回当前快照中检测到的无响应图形应用数量。
  public var hungProcessCount: Int {
    processSnapshot.processes.filter(\.isHung).count
  }

  /// 返回当前快照中达到高 CPU 阈值（>= 25%）的进程数量。
  public var heavyCPUProcessCount: Int {
    Int(processSnapshot.heavyCPUCount)
  }

  /// 返回当前快照中达到高内存阈值（>= 512 MB）的进程数量。
  public var heavyMemoryProcessCount: Int {
    Int(processSnapshot.heavyMemoryCount)
  }

  /// 返回同时或任一命中高 CPU 或高内存阈值的去重进程总数（避免双重计数）。
  public var heavyDistinctProcessCount: Int {
    processSnapshot.processes.filter {
      $0.cpuPercentTenths >= Self.heavyCPUTenthsThreshold
        || $0.memoryBytes >= Self.heavyMemoryBytesThreshold
    }.count
  }

  /// 返回按搜索词、受保护开关与排序维度过滤排序后的活跃进程列表。
  public var filteredProcesses: [ProcessSample] {
    let query = processSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let filtered = processSnapshot.processes.filter { proc in
      if !showProtectedProcesses && !proc.canTerminate {
        return false
      }
      guard !query.isEmpty else { return true }
      return proc.name.lowercased().contains(query)
        || String(proc.pid).contains(query)
        || proc.userName.lowercased().contains(query)
        || (proc.bundleID?.lowercased().contains(query) ?? false)
        || (proc.executablePath?.lowercased().contains(query) ?? false)
    }

    return filtered.sorted { lhs, rhs in
      switch processSortOrder {
      case .cpu:
        if lhs.cpuPercentTenths != rhs.cpuPercentTenths {
          return lhs.cpuPercentTenths > rhs.cpuPercentTenths
        }
        if lhs.memoryBytes != rhs.memoryBytes {
          return lhs.memoryBytes > rhs.memoryBytes
        }
        return lhs.pid < rhs.pid
      case .memory:
        if lhs.memoryBytes != rhs.memoryBytes {
          return lhs.memoryBytes > rhs.memoryBytes
        }
        if lhs.cpuPercentTenths != rhs.cpuPercentTenths {
          return lhs.cpuPercentTenths > rhs.cpuPercentTenths
        }
        return lhs.pid < rhs.pid
      case .hungFirst:
        if lhs.isHung != rhs.isHung {
          return lhs.isHung && !rhs.isHung
        }
        if lhs.cpuPercentTenths != rhs.cpuPercentTenths {
          return lhs.cpuPercentTenths > rhs.cpuPercentTenths
        }
        if lhs.memoryBytes != rhs.memoryBytes {
          return lhs.memoryBytes > rhs.memoryBytes
        }
        return lhs.pid < rhs.pid
      }
    }
  }

  /// 首次进入资源大户工作区时异步采样一次实时进程快照。
  public func loadProcessesIfNeeded() async {
    guard !hasLoadedProcesses, !isSamplingProcesses else { return }
    await refreshProcesses()
  }

  /// 在后台非主线程执行实时进程采样并融合 AppKit 图形应用无响应状态叠加。
  public func refreshProcesses() async {
    guard !isSamplingProcesses else { return }
    isSamplingProcesses = true
    defer { isSamplingProcesses = false }

    let coreEngine = engine
    do {
      let rawSnapshot = try await Task.detached(priority: .userInitiated) {
        try await coreEngine.sampleRunningProcesses()
      }.value
      let overlays = runningAppOverlayProvider()
      let merged = Self.mergeProcessOverlays(rawSnapshot, overlays: overlays)
      processSnapshot = merged
      hasLoadedProcesses = true
      processError = nil
    } catch {
      if !(error is CancellationError) {
        processError = error.localizedDescription
      }
    }
  }

  /// 启动可取消的定时后台进程自动刷新循环。
  public func startProcessAutoRefresh(intervalSeconds: Double = 3.0) {
    stopProcessAutoRefresh()
    autoRefreshProcesses = true
    let intervalNs = UInt64(max(intervalSeconds, 0.5) * 1_000_000_000)
    processRefreshTask = Task { @MainActor [weak self] in
      while !Task.isCancelled {
        guard let self, self.autoRefreshProcesses else { break }
        await self.refreshProcesses()
        try? await Task.sleep(nanoseconds: intervalNs)
      }
    }
  }

  /// 停止并取消当前运行中的定时进程自动刷新循环。
  public func stopProcessAutoRefresh() {
    autoRefreshProcesses = false
    processRefreshTask?.cancel()
    processRefreshTask = nil
  }

  /// 切换定时自动刷新开关状态。
  public func toggleProcessAutoRefresh() {
    if autoRefreshProcesses {
      stopProcessAutoRefresh()
    } else {
      startProcessAutoRefresh()
    }
  }

  /// 校验目标进程不在系统与自身保护名单内后，弹出退出或强制退出二次确认对话框。
  public func requestTerminateProcess(_ process: ProcessSample, signal: ProcessSignalKind) {
    guard process.canTerminate else {
      processError = L10n.tr(
        "perf.process.error.protectedRefused",
        process.protectionReason ?? process.name
      )
      return
    }
    processError = nil
    pendingQuitRequest = PendingProcessQuitRequest(process: process, signal: signal)
  }

  /// 取消当前待确认的进程退出对话框。
  public func cancelTerminateProcess() {
    pendingQuitRequest = nil
  }

  /// 复验保护护栏并附带原始采样身份防复用参数委托核心引擎发送终止信号，支持显式请求参数以免疫 SwiftUI 先 dismiss 时序。
  public func confirmTerminateProcess(
    _ explicitRequest: PendingProcessQuitRequest? = nil
  ) async {
    guard let request = explicitRequest ?? pendingQuitRequest else { return }
    pendingQuitRequest = nil

    let target = request.process
    guard target.canTerminate else {
      processError = L10n.tr(
        "perf.process.error.protectedRefused",
        target.protectionReason ?? target.name
      )
      return
    }

    do {
      let result = try await engine.terminateProcess(
        pid: target.pid,
        signal: request.signal,
        expectedName: target.expectedIdentityName,
        expectedExecutablePath: target.executablePath
      )
      if result.succeeded {
        processNotice = result.message
        processError = nil
        markStartupItemStopped(forTerminatedPID: target.pid)
        if request.signal == .forceKill {
          removeLocalProcess(pid: target.pid)
        } else {
          await finalizeGracefulTermination(for: target)
        }
        mutationBus.publish(
          .processTerminated(
            source: .performance,
            pid: target.pid,
            bundleID: target.bundleID,
            processName: target.name
          )
        )
        mutationBus.publish(.activityRecorded(source: .performance))
        NotificationCenter.default.post(
          name: BackgroundDaemonCoordinator.didCompleteHostRemediationNotification,
          object: nil
        )
      } else {
        processError = result.message
        mutationBus.publish(.activityRecorded(source: .performance))
      }
    } catch {
      processError = error.localizedDescription
    }
  }

  /// 在优雅退出信号发出后短暂等待目标进程退出并在确认离场后同步刷新实时快照。
  private func finalizeGracefulTermination(for target: ProcessSample) async {
    let exited = await MacOSHostServices.waitForGracefulExitIfLive(
      pid: target.pid,
      expectedExecutablePath: target.executablePath,
      isGuiApp: target.isGuiApp
    )
    if exited {
      removeLocalProcess(pid: target.pid)
    }
    await refreshProcesses()
  }

  /// 关闭资源大户区域顶部的操作成功提示横幅。
  public func dismissProcessNotice() {
    processNotice = nil
  }

  /// 关闭资源大户区域顶部的错误与护栏拒绝提示横幅。
  public func dismissProcessError() {
    processError = nil
  }

  /// 将 AppKit 采集的图形应用叠加信息按 PID 合并至 Rust 实时进程快照中。
  internal static func mergeProcessOverlays(
    _ snapshot: ProcessSnapshot,
    overlays: [UInt32: RunningAppProcessOverlay]
  ) -> ProcessSnapshot {
    guard !overlays.isEmpty else { return snapshot }
    let merged = snapshot.processes.map { sample -> ProcessSample in
      guard let overlay = overlays[sample.pid] else { return sample }
      return sample.withRunningAppOverlay(overlay)
    }
    return ProcessSnapshot(
      processes: merged,
      heavyCPUCount: snapshot.heavyCPUCount,
      heavyMemoryCount: snapshot.heavyMemoryCount,
      totalProcessCount: snapshot.totalProcessCount,
      sampledAtEpochSecs: snapshot.sampledAtEpochSecs
    )
  }

  /// 从本地快照缓存中立即移除已强杀的目标进程并重算高负载计数。
  private func removeLocalProcess(pid: UInt32) {
    let remaining = processSnapshot.processes.filter { $0.pid != pid }
    processSnapshot = ProcessSnapshot(
      processes: remaining,
      heavyCPUCount: UInt32(
        remaining.filter { $0.cpuPercentTenths >= Self.heavyCPUTenthsThreshold }.count
      ),
      heavyMemoryCount: UInt32(
        remaining.filter { $0.memoryBytes >= Self.heavyMemoryBytesThreshold }.count
      ),
      totalProcessCount: UInt32(remaining.count),
      sampledAtEpochSecs: processSnapshot.sampledAtEpochSecs
    )
  }
}
