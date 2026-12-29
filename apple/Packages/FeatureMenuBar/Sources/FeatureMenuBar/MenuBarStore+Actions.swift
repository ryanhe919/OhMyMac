// 实现菜单栏伴侣的一键释放内存、二次确认清倒废纸篓、按需网络测速及外置卷隐藏文件清理与安全弹出操作。

import Darwin
import Foundation
import OhMyMacCore

extension MenuBarStore {
  /// 执行一键释放内存维护例程，优先走已激活的特权 XPC 助手并精准记录活动与发布总线事件。
  public func freeUpRam() async {
    guard !isFreeingRam else { return }
    setRamFreeing(true)
    defer { setRamFreeing(false) }

    if let xpcFeedback = await tryFreeUpRamViaXPCHelper() {
      _ = try? engine.recordActivity(
        NewActivityEvent(
          module: .performance,
          action: "free_up_ram",
          title: L10n.tr("menubar.memory.action.freeRam"),
          detail: xpcFeedback.message,
          reclaimedBytes: 0,
          itemCount: 1,
          status: xpcFeedback.succeeded ? .succeeded : .failed
        )
      )
      publishFeedback(tone: xpcFeedback.tone, message: xpcFeedback.message)
      if xpcFeedback.succeeded {
        mutationBus.publish(.maintenanceCompleted(source: .menuBar))
      }
      mutationBus.publish(.activityRecorded(source: .menuBar))
      let latestSnapshot = await metricsCoordinator.refreshNow()
      await daemonCoordinator?.reconcileAlertsNow(metricsSnapshot: latestSnapshot)
      return
    }

    let request = MaintenanceRunRequest(
      taskIDs: [.freeUpRam],
      operationID: "menubar-free-ram-\(UUID().uuidString.prefix(8))"
    )
    do {
      let report = try await engine.runMaintenanceTasks(request, onLog: nil)
      let firstResult = report.results.first
      let feedback = resolveRamFeedback(result: firstResult)
      publishFeedback(tone: feedback.tone, message: feedback.message)
      if let status = firstResult?.status {
        if status == .succeeded || status == .partial {
          mutationBus.publish(.maintenanceCompleted(source: .menuBar))
        }
        if status != .blocked && status != .cancelled {
          mutationBus.publish(.activityRecorded(source: .menuBar))
        }
      }
    } catch {
      publishFeedback(
        tone: .error,
        message: L10n.tr("menubar.memory.freeFailed", error.localizedDescription)
      )
    }
    let latestSnapshot = await metricsCoordinator.refreshNow()
    await daemonCoordinator?.reconcileAlertsNow(metricsSnapshot: latestSnapshot)
  }

  /// 在已签名特权 XPC 助手处于激活状态时直接通过白名单通道释放内存，否则返回空以回退默认链路。
  private func tryFreeUpRamViaXPCHelper() async -> (
    succeeded: Bool, tone: MenuBarFeedbackTone, message: String
  )? {
    let router: PrivilegedExecutionRouter
    if let override = privilegedRouterOverride {
      router = override
    } else if let manager = privilegedHelperManager,
      manager.effectiveExecutionMode.isXPCHelperActive
    {
      router = PrivilegedExecutionRouter(
        availability: PrivilegedHelperManagerAvailability(manager: manager)
      )
    } else {
      return nil
    }

    do {
      let outcome = try await router.execute(.purgeRAM) { _ in
        PrivilegedHelperCommandOutput(succeeded: false, exitCode: EACCES, detail: "fallback")
      }
      guard outcome.routeUsed == .xpcHelper else { return nil }
      if outcome.output.succeeded {
        return (true, .success, L10n.tr("menubar.memory.freeCompleted"))
      }
      return (false, .error, L10n.tr("menubar.memory.freeFailed", outcome.output.detail))
    } catch {
      return nil
    }
  }

  /// 准备不可逆清倒废纸篓的冻结二次确认快照（绝不在首次点击时直接执行清倒）。
  public func requestEmptyTrashConfirmation() {
    guard !isEmptyingTrash else { return }
    let targets = resolvedTrashTargets
    let totalBytes = displayedTrashTotalBytes
    setTrashState(
      confirmation: MenuBarTrashConfirmation(totalBytes: totalBytes, targets: targets),
      emptying: false
    )
  }

  /// 取消当前待确认的不可逆清倒废纸篓流程。
  public func cancelEmptyTrashConfirmation() {
    guard !isEmptyingTrash else { return }
    setTrashState(confirmation: nil, emptying: false)
  }

  /// 仅在存在显式冻结确认快照时执行全卷不可逆清倒废纸篓，如实记录回收字节与部分失败审计并刷新指标。
  @discardableResult
  public func confirmAndEmptyTrash() async -> Bool {
    guard !isEmptyingTrash, let frozen = pendingTrashConfirmation else {
      return false
    }
    setTrashState(confirmation: frozen, emptying: true)
    defer { setTrashState(confirmation: nil, emptying: false) }

    var succeededVolumePaths: [String] = []
    var failedMessages: [String] = []
    var totalReclaimed: UInt64 = 0

    for target in frozen.targets {
      let request = CleanupActionRequest(
        itemID: "menubar:trash:\(target.volumeLabel)",
        action: .emptyTrashVolume,
        resourceID: target.path,
        targetPath: target.path
      )
      let outcome = await engine.executeCleanupAction(request)
      if outcome.succeeded {
        succeededVolumePaths.append(target.path)
        totalReclaimed &+= outcome.reclaimedBytes
      } else {
        failedMessages.append(outcome.message)
      }
    }

    let fullySucceeded = failedMessages.isEmpty
    publishTrashEmptyOutcome(
      succeededCount: succeededVolumePaths.count,
      failedMessages: failedMessages,
      totalReclaimed: totalReclaimed
    )
    if !succeededVolumePaths.isEmpty {
      let coreEngine = engine
      let pathsToReconcile = succeededVolumePaths
      await Task.detached(priority: .utility) {
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: pathsToReconcile,
          trashEmptied: fullySucceeded
        )
      }.value
    }
    let latestSnapshot = await metricsCoordinator.refreshNow()
    await reconcileDaemonAfterTrashEmpty(
      latestSnapshot: latestSnapshot,
      fullySucceeded: fullySucceeded
    )
    if !succeededVolumePaths.isEmpty {
      mutationBus.publish(
        .trashEmptied(
          source: .menuBar,
          volumePaths: WorkspacePathMatcher.normalizeSet(succeededVolumePaths)
        )
      )
      mutationBus.publish(.activityRecorded(source: .menuBar))
    }
    return fullySucceeded
  }

  /// 在清倒废纸篓后立即基于归零废纸篓字节或最新系统快照对账守护告警与残留提议。
  private func reconcileDaemonAfterTrashEmpty(
    latestSnapshot: SystemMetricsSnapshot?,
    fullySucceeded: Bool
  ) async {
    guard let daemonCoordinator else { return }
    guard fullySucceeded, let base = latestSnapshot else {
      await daemonCoordinator.reconcileAlertsNow(metricsSnapshot: latestSnapshot)
      return
    }
    let zeroedTrash = SystemMetricsSnapshot(
      mode: base.mode,
      sampledAtEpochSecs: base.sampledAtEpochSecs,
      disk: base.disk,
      memory: base.memory,
      cpu: base.cpu,
      network: base.network,
      battery: base.battery,
      trashTotalBytes: 0,
      externalDevices: base.externalDevices
    )
    await daemonCoordinator.reconcileAlertsNow(metricsSnapshot: zeroedTrash)
  }

  /// 启动或取消按需网络测速并同步驱动协调器测速状态。
  public func toggleSpeedTest() async {
    if metricsCoordinator.isRunningSpeedTest {
      metricsCoordinator.cancelSpeedTest()
      return
    }
    _ = await metricsCoordinator.runSpeedTest()
  }

  /// 只读预检单个外置存储卷内的 .DS_Store 与 ._* 隐藏服务文件。
  public func previewHiddenFiles(forVolumePath volumePath: String) async {
    if let preview = try? await externalVolumeService.previewHiddenServiceFiles(at: volumePath) {
      setExternalVolumePreview(preview, for: volumePath)
    }
  }

  /// 清理单个外置存储卷内的 .DS_Store 与 ._* 隐藏服务文件并完整闭合活动审计、引擎对账、总线与守护同步。
  @discardableResult
  public func cleanHiddenFiles(forVolumePath volumePath: String) async -> Bool {
    guard !busyVolumePaths.contains(volumePath) else { return false }
    setVolumeBusy(volumePath, busy: true)
    defer { setVolumeBusy(volumePath, busy: false) }

    let beforePreview: ExternalVolumeCleanupPreview?
    if let cached = externalVolumePreviews[volumePath] {
      beforePreview = cached
    } else {
      beforePreview = try? await externalVolumeService.previewHiddenServiceFiles(at: volumePath)
    }
    let beforePaths = beforePreview?.candidates.map(\.path) ?? []

    do {
      let result = try await externalVolumeService.cleanHiddenServiceFiles(at: volumePath)
      let bytesText = MenuBarFormatters.formatDiskBytes(result.reclaimedBytes)
      let feedbackMessage: String
      let removedPaths: [String]
      if result.failedCount == 0 {
        setExternalVolumePreview(
          ExternalVolumeCleanupPreview(
            volumePath: result.volumePath,
            candidates: [],
            totalBytes: 0,
            skippedSymlinks: 0
          ),
          for: volumePath
        )
        feedbackMessage = L10n.tr(
          "menubar.devices.cleanSucceeded",
          Int64(result.removedCount),
          bytesText
        )
        publishFeedback(tone: .success, message: feedbackMessage)
        removedPaths = beforePaths
      } else {
        await previewHiddenFiles(forVolumePath: volumePath)
        let remainingSet = Set(
          externalVolumePreviews[volumePath]?.candidates.map(\.path) ?? []
        )
        let firstReason = result.failureMessages.first ?? ""
        feedbackMessage = L10n.tr(
          "menubar.devices.cleanPartial",
          Int64(result.removedCount),
          Int64(result.failedCount),
          firstReason
        )
        publishFeedback(tone: result.removedCount > 0 ? .warning : .error, message: feedbackMessage)
        removedPaths = beforePaths.filter { !remainingSet.contains($0) }
      }
      await recordAndBroadcastHiddenFilesClean(
        result: result,
        removedPaths: removedPaths,
        feedbackMessage: feedbackMessage
      )
      let latestSnapshot = await metricsCoordinator.refreshNow()
      await daemonCoordinator?.reconcileAlertsNow(metricsSnapshot: latestSnapshot)
      return result.failedCount == 0
    } catch {
      publishFeedback(tone: .error, message: error.localizedDescription)
      return false
    }
  }

  /// 先中止在途隐藏文件扫描释放句柄，再安全卸载弹出外置卷并向全应用广播卷弹出事件。
  @discardableResult
  public func safeEjectVolume(at volumePath: String, displayName: String) async -> Bool {
    guard !busyVolumePaths.contains(volumePath) else { return false }
    cancelDetailFetch()
    setVolumeBusy(volumePath, busy: true)
    defer { setVolumeBusy(volumePath, busy: false) }

    do {
      try await externalVolumeService.safeEjectVolume(at: volumePath)
      setExternalVolumePreview(nil, for: volumePath)
      publishFeedback(
        tone: .success,
        message: L10n.tr("menubar.devices.ejectSucceeded", displayName)
      )
      mutationBus.publish(
        .volumeEjected(
          source: .menuBar,
          mountPaths: WorkspacePathMatcher.normalizeSet([volumePath])
        )
      )
      _ = await metricsCoordinator.refreshNow()
      pruneStaleExternalVolumePreviews()
      return true
    } catch {
      publishFeedback(tone: .error, message: error.localizedDescription)
      return false
    }
  }

  /// 在外置卷隐藏文件移入废纸篓后按标准顺序落盘活动日志、对账底层引擎并发布跨模块事件。
  private func recordAndBroadcastHiddenFilesClean(
    result: ExternalVolumeCleanupResult,
    removedPaths: [String],
    feedbackMessage: String
  ) async {
    guard result.removedCount > 0 || result.failedCount > 0 else { return }
    if result.removedCount > 0 {
      clearPostEmptyTrashOverride()
    }
    let status: ActivityStatus =
      result.failedCount == 0 ? .succeeded : (result.removedCount > 0 ? .partial : .failed)
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .cleanup,
        action: "clean_external_volume_hidden_files",
        title: L10n.tr("menubar.devices.action.cleanHidden"),
        detail: feedbackMessage,
        reclaimedBytes: result.reclaimedBytes,
        itemCount: UInt32(result.removedCount > 0 ? result.removedCount : result.failedCount),
        status: status
      )
    )
    if result.removedCount > 0 {
      let normalizedRemoved = WorkspacePathMatcher.normalizeSet(removedPaths)
      if !normalizedRemoved.isEmpty {
        let coreEngine = engine
        let pathList = Array(normalizedRemoved)
        await Task.detached(priority: .utility) {
          _ = try? coreEngine.reconcileRemovedPaths(
            removedIDs: [],
            removedPaths: pathList,
            trashEmptied: false
          )
        }.value
        mutationBus.publish(
          .filesRemoved(
            source: .menuBar,
            itemIDs: [],
            paths: normalizedRemoved,
            movedToTrash: true
          )
        )
      }
    }
    mutationBus.publish(.activityRecorded(source: .menuBar))
  }

  /// 按真实回收字节与失败详情发布废纸篓清倒横幅并记录成功或部分成功活动审计事件（绝不编造字节数）。
  private func publishTrashEmptyOutcome(
    succeededCount: Int,
    failedMessages: [String],
    totalReclaimed: UInt64
  ) {
    let reclaimedDisplay = MenuBarFormatters.formatDiskBytes(totalReclaimed)
    if failedMessages.isEmpty {
      markTrashEmptiedNow()
      let message =
        totalReclaimed > 0
        ? L10n.tr("menubar.trash.emptySucceeded", reclaimedDisplay)
        : L10n.tr("menubar.trash.emptySucceededZero")
      publishFeedback(tone: .success, message: message)
      _ = try? engine.recordActivity(
        NewActivityEvent(
          module: .cleanup,
          action: "empty_trash_volume",
          title: L10n.tr("menubar.trash.activityTitle"),
          detail: message,
          reclaimedBytes: totalReclaimed,
          itemCount: UInt32(succeededCount),
          status: .succeeded
        )
      )
      return
    }

    let detail = failedMessages.first ?? ""
    if succeededCount > 0 {
      let message = L10n.tr(
        "menubar.trash.emptyPartial",
        Int64(succeededCount),
        Int64(failedMessages.count),
        reclaimedDisplay,
        detail
      )
      publishFeedback(tone: .warning, message: message)
      _ = try? engine.recordActivity(
        NewActivityEvent(
          module: .cleanup,
          action: "empty_trash_volume",
          title: L10n.tr("menubar.trash.activityTitle"),
          detail: message,
          reclaimedBytes: totalReclaimed,
          itemCount: UInt32(succeededCount),
          status: .partial
        )
      )
    } else {
      publishFeedback(
        tone: .error,
        message: L10n.tr("menubar.trash.emptyFailed", detail)
      )
    }
  }

  /// 将单项释放内存维护结果回执准确映射为语义级别与本地化提示文本。
  private func resolveRamFeedback(
    result: MaintenanceTaskResult?
  ) -> (tone: MenuBarFeedbackTone, message: String) {
    guard let result else {
      return (.success, L10n.tr("menubar.memory.freeCompleted"))
    }
    switch result.status {
    case .succeeded:
      let text = result.summary.isEmpty ? L10n.tr("menubar.memory.freeCompleted") : result.summary
      return (.success, text)
    case .partial:
      let text = result.summary.isEmpty ? L10n.tr("menubar.memory.freeCompleted") : result.summary
      return (.warning, text)
    case .blocked:
      let text =
        result.requiresAdminElevation
        ? L10n.tr("menubar.memory.freeAdminHint")
        : (result.summary.isEmpty ? L10n.tr("menubar.memory.freeAdminHint") : result.summary)
      return (.warning, text)
    case .cancelled:
      let text = result.summary.isEmpty ? L10n.tr("menubar.memory.freeCancelled") : result.summary
      return (.warning, text)
    case .failed:
      let text =
        result.summary.isEmpty ? L10n.tr("menubar.memory.freeFailedGeneric") : result.summary
      return (.error, text)
    }
  }
}
