// 扩展性能状态容器，提供异步实时进程采样、无响应应用融合、排序筛选与安全退出控制。

import Foundation
import OhMyMacCore

extension PerformanceStore {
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

  /// 返回按搜索词、受保护开关与排序维度过滤排序后的活跃进程列表。
  public var filteredProcesses: [ProcessSample] {
    let query = processSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let filtered = processSnapshot.processes.filter { proc in
      if !showProtectedProcesses && (proc.isSystemProtected || proc.isSelfProcess) {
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
    } catch {
      if !(error is CancellationError) {
        lastError = error.localizedDescription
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
    guard !process.isSystemProtected, !process.isSelfProcess, process.pid > 1 else {
      lastError = L10n.tr(
        "perf.process.error.protectedRefused",
        process.protectionReason ?? process.name
      )
      return
    }
    lastError = nil
    pendingQuitRequest = PendingProcessQuitRequest(process: process, signal: signal)
  }

  /// 取消当前待确认的进程退出对话框。
  public func cancelTerminateProcess() {
    pendingQuitRequest = nil
  }

  /// 复验保护护栏后委托核心引擎发送优雅退出或强制终止信号并更新快照。
  public func confirmTerminateProcess() async {
    guard let request = pendingQuitRequest else { return }
    pendingQuitRequest = nil

    let target = request.process
    guard !target.isSystemProtected, !target.isSelfProcess, target.pid > 1 else {
      lastError = L10n.tr(
        "perf.process.error.protectedRefused",
        target.protectionReason ?? target.name
      )
      return
    }

    do {
      let result = try await engine.terminateProcess(pid: target.pid, signal: request.signal)
      if result.succeeded {
        processNotice = result.message
        removeLocalProcess(pid: target.pid)
      } else {
        lastError = result.message
      }
    } catch {
      lastError = error.localizedDescription
    }
  }

  /// 关闭资源大户区域顶部的操作成功提示横幅。
  public func dismissProcessNotice() {
    processNotice = nil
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

  /// 从本地快照缓存中立即移除已成功终止的目标进程并重算高负载计数。
  private func removeLocalProcess(pid: UInt32) {
    let remaining = processSnapshot.processes.filter { $0.pid != pid }
    processSnapshot = ProcessSnapshot(
      processes: remaining,
      heavyCPUCount: UInt32(remaining.filter { $0.cpuPercentTenths >= 250 }.count),
      heavyMemoryCount: UInt32(remaining.filter { $0.memoryBytes >= 512 * 1024 * 1024 }.count),
      totalProcessCount: UInt32(remaining.count),
      sampledAtEpochSecs: processSnapshot.sampledAtEpochSecs
    )
  }
}
