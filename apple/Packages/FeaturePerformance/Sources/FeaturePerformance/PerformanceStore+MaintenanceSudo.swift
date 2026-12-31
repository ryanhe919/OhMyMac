// 扩展性能维护状态容器，提供特权 XPC 助手路由、Askpass 密码弹窗桥接与批次内安全内存凭据复用。

import Darwin
import Foundation
import OhMyMacCore
import Synchronization

extension PerformanceStore {
  private static let thinSnapshotTargetBytes: UInt64 = 10_000_000_000  // 特权助手执行本地快照瘦身的默认回收字节目标
  private static let thinSnapshotUrgency = 4  // 特权助手执行本地快照瘦身的默认紧急等级

  /// 按当前特权助手可用性编排批量系统维护执行，优先走 XPC 助手并在未启用时无缝回退 Askpass 提权。
  internal func executeMaintenanceWithElevation(
    request: MaintenanceRunRequest,
    operationID: String,
    logContinuation: AsyncStream<MaintenanceLogEvent>.Continuation
  ) async -> Result<MaintenanceRunReport, Error> {
    if let router = resolveActivePrivilegedRouter(),
      request.taskIDs.contains(where: { Self.xpcCommand(for: $0) != nil })
    {
      return await runBatchWithPrivilegedRouter(
        router: router,
        request: request,
        operationID: operationID,
        logContinuation: logContinuation
      )
    }

    let taskIDs = request.taskIDs
    let targetVolume = request.targetVolume
    return await executeMaintenanceWithStream(
      request: request,
      operationID: operationID,
      logContinuation: logContinuation,
      onSudoPrompt: { [weak self] sudoReq in
        self?.requestMaintenanceSudoPasswordBlocking(
          sudoReq,
          taskIDs: taskIDs,
          targetVolume: targetVolume
        )
      }
    )
  }

  /// 在后台提权回调线程上阻塞等待主线程密码弹窗授权，或直接复用当前维护批次已校验密码。
  nonisolated internal func requestMaintenanceSudoPasswordBlocking(
    _ request: SudoPromptRequest,
    taskIDs: [MaintenanceTaskID],
    targetVolume: String?
  ) -> String? {
    let semaphore = DispatchSemaphore(value: 0)
    let box = Mutex<String?>(nil)

    Task { @MainActor [weak self] in
      guard let self,
        self.activeOperationID == request.operationID,
        !self.cancelledOperationIDs.contains(request.operationID),
        !self.cancelledMaintenanceSudoOperationIDs.contains(request.operationID)
      else {
        semaphore.signal()
        return
      }

      let authErrors = self.countMaintenanceSudoAuthErrors(in: request.operationID)
      if authErrors > self.maintenanceSudoAuthErrorCount {
        self.maintenanceSudoAuthErrorCount = authErrors
        self.clearMaintenanceSudoPasswordBytes()
      }

      if let cached = self.cachedMaintenanceSudoPasswordString() {
        box.withLock { $0 = cached }
        semaphore.signal()
        return
      }

      let previous = self.pendingSudoContinuation
      self.pendingSudoContinuation = nil
      previous?(nil)

      let descriptors = self.overview.tasks
      let label = Self.maintenanceSudoLabel(for: taskIDs, descriptors: descriptors)
      let preview = Self.maintenanceSudoCommandPreview(
        for: taskIDs,
        targetVolume: targetVolume,
        descriptors: descriptors
      )
      let subtitle = L10n.tr("perf.sudo.maintenanceSubtitle")
      self.pendingSudoContinuation = { password in
        box.withLock { $0 = password }
        semaphore.signal()
      }
      self.pendingSudoPrompt = PerformancePendingSudoPrompt(
        operationID: request.operationID,
        label: label,
        commandPreview: preview,
        prompt: request.prompt,
        attempt: request.attempt,
        subtitle: subtitle
      )
    }

    semaphore.wait()
    return box.withLock { $0 }
  }

  /// 原地清零内存中缓存的当前维护批次管理员密码字节缓冲。
  internal func clearMaintenanceSudoPasswordBytes() {
    if var bytes = maintenanceSudoPasswordBytes {
      maintenanceSudoPasswordBytes = nil
      bytes.withUnsafeMutableBytes { buffer in
        if let base = buffer.baseAddress, !buffer.isEmpty {
          _ = memset_s(base, buffer.count, 0, buffer.count)
        }
      }
    }
  }

  /// 清零并重置当前维护批次的管理员授权会话缓存与取消标记。
  internal func clearMaintenanceSudoSession() {
    clearMaintenanceSudoPasswordBytes()
    cancelledMaintenanceSudoOperationIDs.removeAll()
    maintenanceSudoAuthErrorCount = 0
  }

  /// 解析当前可优先使用的特权执行路由器（仅在注入测试路由器或 XPC 助手激活时返回）。
  internal func resolveActivePrivilegedRouter() -> PrivilegedExecutionRouter? {
    if let override = privilegedRouterOverride {
      return override
    }
    guard let manager = privilegedHelperManager, manager.effectiveExecutionMode.isXPCHelperActive
    else {
      return nil
    }
    return PrivilegedExecutionRouter(
      availability: PrivilegedHelperManagerAvailability(manager: manager)
    )
  }

  /// 逐项调度批量维护任务，将白名单支持的特权任务优先经由 XPC 助手执行并在不可用时回退 Askpass。
  private func runBatchWithPrivilegedRouter(
    router: PrivilegedExecutionRouter,
    request: MaintenanceRunRequest,
    operationID: String,
    logContinuation: AsyncStream<MaintenanceLogEvent>.Continuation
  ) async -> Result<MaintenanceRunReport, Error> {
    let batchStart = ContinuousClock.now
    var results: [MaintenanceTaskResult] = []
    results.reserveCapacity(request.taskIDs.count)

    for taskID in request.taskIDs {
      if Task.isCancelled || cancelledOperationIDs.contains(operationID) {
        results.append(Self.makeCancelledTaskResult(taskID: taskID))
        continue
      }
      let taskOutcome = await runSingleTaskWithRouterOrEngine(
        router: router,
        taskID: taskID,
        request: request,
        operationID: operationID,
        logContinuation: logContinuation
      )
      switch taskOutcome {
      case .success(let taskResult):
        results.append(taskResult)
      case .failure(let error):
        return .failure(error)
      }
    }

    let elapsedMs = Self.elapsedMilliseconds(since: batchStart)
    let report = Self.assembleMaintenanceReport(results: results, durationMs: elapsedMs)
    return .success(report)
  }

  /// 针对单项维护任务在 XPC 白名单通道与 Rust Askpass 通道之间选择最佳执行路径。
  private func runSingleTaskWithRouterOrEngine(
    router: PrivilegedExecutionRouter,
    taskID: MaintenanceTaskID,
    request: MaintenanceRunRequest,
    operationID: String,
    logContinuation: AsyncStream<MaintenanceLogEvent>.Continuation
  ) async -> Result<MaintenanceTaskResult, Error> {
    guard let command = Self.xpcCommand(for: taskID) else {
      return await runSingleTaskViaEngine(
        taskID: taskID,
        promptTaskIDs: [taskID],
        targetVolume: request.targetVolume,
        operationID: operationID,
        logContinuation: logContinuation
      )
    }

    let taskStart = ContinuousClock.now
    let beforeOverview = taskID == .freeUpRam ? await engine.maintenanceOverview() : overview
    let fallbackBox = Mutex<Result<MaintenanceTaskResult, Error>?>(nil)
    let capturedTargetVolume = request.targetVolume

    do {
      let outcome = try await router.execute(command) { _ in
        let engineResult = await self.runSingleTaskViaEngine(
          taskID: taskID,
          promptTaskIDs: [taskID],
          targetVolume: capturedTargetVolume,
          operationID: operationID,
          logContinuation: logContinuation
        )
        fallbackBox.withLock { $0 = engineResult }
        switch engineResult {
        case .success(let taskRes):
          let ok = taskRes.status == .succeeded
          return PrivilegedHelperCommandOutput(
            succeeded: ok,
            exitCode: ok ? 0 : 1,
            detail: taskRes.summary
          )
        case .failure(let err):
          throw err
        }
      }

      if outcome.routeUsed == .askpassFallback, let captured = fallbackBox.withLock({ $0 }) {
        return captured
      }
      return await finalizeXPCTaskResult(
        taskID: taskID,
        output: outcome.output,
        beforeOverview: beforeOverview,
        operationID: operationID,
        durationMs: Self.elapsedMilliseconds(since: taskStart),
        logContinuation: logContinuation
      )
    } catch is CancellationError {
      return .success(Self.makeCancelledTaskResult(taskID: taskID))
    } catch {
      return .success(
        MaintenanceTaskResult(
          taskID: taskID,
          status: .failed,
          summary: "\(taskID.displayName) 执行失败",
          detail: error.localizedDescription,
          durationMs: Self.elapsedMilliseconds(since: taskStart)
        )
      )
    }
  }

  /// 经由底层 Rust 引擎与 Askpass 提权回调执行单条维护任务并提取单项回执。
  private func runSingleTaskViaEngine(
    taskID: MaintenanceTaskID,
    promptTaskIDs: [MaintenanceTaskID],
    targetVolume: String?,
    operationID: String,
    logContinuation: AsyncStream<MaintenanceLogEvent>.Continuation
  ) async -> Result<MaintenanceTaskResult, Error> {
    let singleRequest = MaintenanceRunRequest(
      taskIDs: [taskID],
      targetVolume: taskID == .reindexSpotlight ? targetVolume : nil,
      operationID: operationID
    )
    let outcome = await executeMaintenanceWithStream(
      request: singleRequest,
      operationID: operationID,
      logContinuation: logContinuation,
      onSudoPrompt: { [weak self] sudoReq in
        self?.requestMaintenanceSudoPasswordBlocking(
          sudoReq,
          taskIDs: promptTaskIDs,
          targetVolume: targetVolume
        )
      }
    )
    switch outcome {
    case .success(let report):
      guard let first = report.results.first else {
        return .success(Self.makeCancelledTaskResult(taskID: taskID))
      }
      return .success(first)
    case .failure(let error):
      return .failure(error)
    }
  }

  /// 将特权 XPC 助手返回的离散执行回执转化为包含前后指标与流式日志的标准维护结果。
  private func finalizeXPCTaskResult(
    taskID: MaintenanceTaskID,
    output: PrivilegedHelperCommandOutput,
    beforeOverview: MaintenanceOverview,
    operationID: String,
    durationMs: UInt64,
    logContinuation: AsyncStream<MaintenanceLogEvent>.Continuation
  ) async -> Result<MaintenanceTaskResult, Error> {
    let nowSecs = Int64(Date().timeIntervalSince1970)
    logContinuation.yield(
      MaintenanceLogEvent(
        operationID: operationID,
        taskID: taskID,
        stream: output.succeeded ? "status" : "stderr",
        line: output.succeeded
          ? "[XPC] 已通过 SMAppService 特权助手完成 \(taskID.displayName)"
          : "[XPC] 特权助手执行失败：\(output.detail)",
        timestampEpochSecs: nowSecs
      )
    )

    let afterOverview = taskID == .freeUpRam ? await engine.maintenanceOverview() : beforeOverview
    let result = Self.buildXPCMaintenanceResult(
      taskID: taskID,
      output: output,
      beforeOverview: beforeOverview,
      afterOverview: afterOverview,
      durationMs: durationMs
    )
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .performance,
        action: "maintenance_run",
        title: "系统性能维护（\(taskID.displayName)）",
        detail: result.summary,
        reclaimedBytes: result.reclaimedBytes,
        itemCount: 1,
        status: result.status == .succeeded ? .succeeded : .failed
      )
    )
    return .success(result)
  }

  /// 读取当前内存中缓存的批次提权密码文本。
  private func cachedMaintenanceSudoPasswordString() -> String? {
    guard let bytes = maintenanceSudoPasswordBytes, !bytes.isEmpty else { return nil }
    return String(decoding: bytes, as: UTF8.self)
  }

  /// 统计当前维护批次日志中出现的 sudo 密码校验失败次数以便及时淘汰失效缓存。
  private func countMaintenanceSudoAuthErrors(in operationID: String) -> Int {
    logEvents.filter { event in
      guard event.operationID == operationID && event.stream == "stderr" else { return false }
      let lower = event.line.lowercased()
      return lower.contains("sorry, try again") || lower.contains("incorrect password")
    }.count
  }

  /// 将支持特权 XPC 助手白名单直连的维护任务映射为离散白名单命令。
  private static func xpcCommand(for taskID: MaintenanceTaskID) -> PrivilegedWhitelistedCommand? {
    switch taskID {
    case .freeUpRam:
      return .purgeRAM
    case .flushDnsCache:
      return .flushDNS
    case .freeUpPurgeableSpace:
      return .thinSnapshots(
        bytesToFree: Self.thinSnapshotTargetBytes,
        urgency: Self.thinSnapshotUrgency
      )
    case .reindexSpotlight, .speedUpMail, .verifyStartupDisk,
      .repairHomePermissionsAndLaunchServices, .periodicMaintenance:
      return nil
    }
  }

  /// 构造 XPC 特权助手执行单项维护例程后的结构化前后指标回执。
  private static func buildXPCMaintenanceResult(
    taskID: MaintenanceTaskID,
    output: PrivilegedHelperCommandOutput,
    beforeOverview: MaintenanceOverview,
    afterOverview: MaintenanceOverview,
    durationMs: UInt64
  ) -> MaintenanceTaskResult {
    let status: MaintenanceTaskStatus = output.succeeded ? .succeeded : .failed
    switch taskID {
    case .freeUpRam:
      let beforeText = formatRamMetric(overview: beforeOverview)
      let afterText = formatRamMetric(overview: afterOverview)
      let delta =
        afterOverview.ramAvailableBytes > beforeOverview.ramAvailableBytes
        ? afterOverview.ramAvailableBytes - beforeOverview.ramAvailableBytes
        : 0
      let summary =
        output.succeeded
        ? "已通过特权助手释放磁盘缓存，可用内存增加 \(PerformanceFormatting.formatMemoryBytes(delta))"
        : "通过特权助手执行内存释放失败"
      return MaintenanceTaskResult(
        taskID: .freeUpRam,
        status: status,
        summary: summary,
        detail: output.detail.isEmpty ? "\(beforeText) -> \(afterText)" : output.detail,
        beforeMetric: beforeText,
        afterMetric: afterText,
        durationMs: durationMs
      )
    case .flushDnsCache:
      return MaintenanceTaskResult(
        taskID: .flushDnsCache,
        status: status,
        summary: output.succeeded ? "已通过特权助手刷新 DNS 缓存并重载 mDNSResponder" : "通过特权助手刷新 DNS 缓存失败",
        detail: output.detail.isEmpty
          ? "已通过 SMAppService 特权助手完成 dscacheutil 与 mDNSResponder 重载。"
          : output.detail,
        beforeMetric: "DNS 缓存待刷新",
        afterMetric: output.succeeded ? "DNS 缓存已完整刷新" : nil,
        durationMs: durationMs
      )
    default:
      return MaintenanceTaskResult(
        taskID: taskID,
        status: status,
        summary: output.succeeded
          ? "已通过特权助手完成 \(taskID.displayName)" : "\(taskID.displayName) 执行失败",
        detail: output.detail,
        durationMs: durationMs
      )
    }
  }

  /// 汇总批量单项维护任务结果并生成与 Rust 引擎口径一致的汇总报告。
  private static func assembleMaintenanceReport(
    results: [MaintenanceTaskResult],
    durationMs: UInt64
  ) -> MaintenanceRunReport {
    var succeeded: UInt32 = 0
    var failed: UInt32 = 0
    var blocked: UInt32 = 0
    var reclaimed: UInt64 = 0
    for item in results {
      reclaimed &+= item.reclaimedBytes
      switch item.status {
      case .succeeded, .partial: succeeded += 1
      case .failed: failed += 1
      case .blocked: blocked += 1
      case .cancelled: break
      }
    }
    return MaintenanceRunReport(
      results: results,
      succeededCount: succeeded,
      failedCount: failed,
      blockedCount: blocked,
      totalReclaimedBytes: reclaimed,
      durationMs: durationMs,
      completedAtEpochSecs: Int64(Date().timeIntervalSince1970)
    )
  }

  /// 生成用于管理员密码弹窗展示的待提权维护任务标题摘要。
  private static func maintenanceSudoLabel(
    for taskIDs: [MaintenanceTaskID],
    descriptors: [MaintenanceTaskDescriptor]
  ) -> String {
    let privileged = taskIDs.filter { taskRequiresAdmin($0, in: descriptors) }
    let targets = privileged.isEmpty ? taskIDs : privileged
    return targets.map(\.displayName).joined(separator: " · ")
  }

  /// 生成用于管理员密码弹窗透明展示的待授权 sudo 命令预览文本。
  private static func maintenanceSudoCommandPreview(
    for taskIDs: [MaintenanceTaskID],
    targetVolume: String?,
    descriptors: [MaintenanceTaskDescriptor]
  ) -> String {
    let vol = targetVolume ?? "/"
    let privileged = taskIDs.filter { taskRequiresAdmin($0, in: descriptors) }
    let commands: [String] = privileged.compactMap { taskID in
      switch taskID {
      case .freeUpRam:
        return "sudo /usr/sbin/purge"
      case .flushDnsCache:
        return "sudo /usr/bin/killall -u _mdnsresponder -HUP mDNSResponder"
      case .reindexSpotlight:
        return "sudo /usr/bin/mdutil -E \(vol)"
      case .freeUpPurgeableSpace:
        return "sudo /usr/bin/tmutil thinlocalsnapshots / 10000000000 4"
      case .speedUpMail, .verifyStartupDisk, .repairHomePermissionsAndLaunchServices,
        .periodicMaintenance:
        return nil
      }
    }
    return commands.isEmpty ? "sudo <maintenance>" : commands.joined(separator: " && ")
  }

  /// 优先从维护任务描述符的 requiresAdmin 元数据判定提权需求，仅在描述符缺失时回退静态映射。
  internal static func taskRequiresAdmin(
    _ taskID: MaintenanceTaskID,
    in descriptors: [MaintenanceTaskDescriptor]
  ) -> Bool {
    if let descriptor = descriptors.first(where: { $0.id == taskID }) {
      return descriptor.requiresAdmin
    }
    switch taskID {
    case .freeUpRam, .flushDnsCache, .reindexSpotlight, .freeUpPurgeableSpace:
      return true
    case .speedUpMail, .verifyStartupDisk, .repairHomePermissionsAndLaunchServices,
      .periodicMaintenance:
      return false
    }
  }

  /// 将内存概览字节数格式化为紧凑的可读前后指标字符串。
  private static func formatRamMetric(overview: MaintenanceOverview) -> String {
    let avail = PerformanceFormatting.formatMemoryBytes(overview.ramAvailableBytes)
    let total = PerformanceFormatting.formatMemoryBytes(overview.ramTotalBytes)
    return "可用 \(avail) / 总计 \(total)"
  }

  /// 构造任务被用户取消时的标准维护结果回执。
  private static func makeCancelledTaskResult(taskID: MaintenanceTaskID) -> MaintenanceTaskResult {
    MaintenanceTaskResult(
      taskID: taskID,
      status: .cancelled,
      summary: "维护任务已被用户取消",
      detail: "已及时中止关联提权与子进程执行。"
    )
  }

  /// 计算自单调时钟起点至今经过的毫秒数。
  private static func elapsedMilliseconds(since start: ContinuousClock.Instant) -> UInt64 {
    let duration = ContinuousClock.now - start
    let secsMs = UInt64(max(duration.components.seconds, 0)) &* 1_000
    let attoMs = UInt64(max(duration.components.attoseconds, 0) / 1_000_000_000_000_000)
    return secsMs &+ attoMs
  }
}
