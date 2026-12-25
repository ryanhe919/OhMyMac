// 实现菜单栏伴侣的一键释放内存、二次确认清倒废纸篓、按需网络测速及外置卷隐藏文件清理与安全弹出操作。

import Foundation
import OhMyMacCore

extension MenuBarStore {
  /// 执行一键释放内存维护例程、汇报执行状态并立即触发实时硬件快照刷新。
  public func freeUpRam() async {
    guard !isFreeingRam else { return }
    setRamState(freeing: true)
    defer { setRamState(freeing: false) }

    let request = MaintenanceRunRequest(
      taskIDs: [.freeUpRam],
      operationID: "menubar-free-ram-\(UUID().uuidString.prefix(8))"
    )
    do {
      let report = try await engine.runMaintenanceTasks(request, onLog: nil)
      let first = report.results.first
      let message = resolveRamFeedbackMessage(result: first)
      let isError = first?.status == .failed
      setRamState(freeing: false, feedback: message)
      publishFeedback(isError: isError, message: message)
    } catch {
      let message = L10n.tr("menubar.memory.freeFailed", error.localizedDescription)
      setRamState(freeing: false, feedback: message)
      publishFeedback(isError: true, message: message)
    }
    _ = await metricsCoordinator.refreshNow()
  }

  /// 准备不可逆清倒废纸篓的冻结二次确认快照（绝不在首次点击时直接执行清倒）。
  public func requestEmptyTrashConfirmation() {
    guard !isEmptyingTrash else { return }
    let targets = trashTargetsResolver(snapshot)
    let totalBytes = snapshot?.trashTotalBytes ?? 0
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

  /// 仅在存在显式冻结确认快照时执行全卷不可逆清倒废纸篓并立即刷新指标。
  @discardableResult
  public func confirmAndEmptyTrash() async -> Bool {
    guard !isEmptyingTrash, let frozen = pendingTrashConfirmation else {
      return false
    }
    setTrashState(confirmation: frozen, emptying: true)
    defer { setTrashState(confirmation: nil, emptying: false) }

    var succeededCount = 0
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
        succeededCount += 1
        totalReclaimed &+= outcome.reclaimedBytes
      } else {
        failedMessages.append(outcome.message)
      }
    }

    let reclaimedDisplay = MenuBarFormatters.formatDiskBytes(
      totalReclaimed > 0 ? totalReclaimed : frozen.totalBytes
    )
    if failedMessages.isEmpty {
      publishFeedback(
        isError: false,
        message: L10n.tr("menubar.trash.emptySucceeded", reclaimedDisplay)
      )
      _ = try? engine.recordActivity(
        NewActivityEvent(
          module: .cleanup,
          action: "empty_trash_volume",
          title: L10n.tr("menubar.trash.activityTitle"),
          detail: L10n.tr("menubar.trash.emptySucceeded", reclaimedDisplay),
          reclaimedBytes: totalReclaimed > 0 ? totalReclaimed : frozen.totalBytes,
          itemCount: UInt32(succeededCount),
          status: .succeeded
        )
      )
    } else {
      let detail = failedMessages.first ?? ""
      publishFeedback(
        isError: true,
        message: L10n.tr("menubar.trash.emptyFailed", detail)
      )
    }

    _ = await metricsCoordinator.refreshNow()
    return failedMessages.isEmpty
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

  /// 清理单个外置存储卷内的 .DS_Store 与 ._* 隐藏服务文件并汇报回收空间。
  @discardableResult
  public func cleanHiddenFiles(forVolumePath volumePath: String) async -> Bool {
    guard !busyVolumePaths.contains(volumePath) else { return false }
    setVolumeBusy(volumePath, busy: true)
    defer { setVolumeBusy(volumePath, busy: false) }

    do {
      let result = try await externalVolumeService.cleanHiddenServiceFiles(at: volumePath)
      setExternalVolumePreview(
        ExternalVolumeCleanupPreview(
          volumePath: result.volumePath,
          candidates: [],
          totalBytes: 0,
          skippedSymlinks: 0
        ),
        for: volumePath
      )
      let bytesText = MenuBarFormatters.formatDiskBytes(result.reclaimedBytes)
      if result.failedCount == 0 {
        publishFeedback(
          isError: false,
          message: L10n.tr(
            "menubar.devices.cleanSucceeded",
            Int64(result.removedCount),
            bytesText
          )
        )
      } else {
        publishFeedback(
          isError: true,
          message: L10n.tr(
            "menubar.devices.cleanPartial",
            Int64(result.removedCount),
            Int64(result.failedCount)
          )
        )
      }
      _ = await metricsCoordinator.refreshNow()
      return result.failedCount == 0
    } catch {
      publishFeedback(isError: true, message: error.localizedDescription)
      return false
    }
  }

  /// 安全卸载并弹出指定外置存储卷，若卷被占用则向用户明确展示失败原因。
  @discardableResult
  public func safeEjectVolume(at volumePath: String, displayName: String) async -> Bool {
    guard !busyVolumePaths.contains(volumePath) else { return false }
    setVolumeBusy(volumePath, busy: true)
    defer { setVolumeBusy(volumePath, busy: false) }

    do {
      try await externalVolumeService.safeEjectVolume(at: volumePath)
      setExternalVolumePreview(nil, for: volumePath)
      publishFeedback(
        isError: false,
        message: L10n.tr("menubar.devices.ejectSucceeded", displayName)
      )
      _ = await metricsCoordinator.refreshNow()
      return true
    } catch {
      publishFeedback(isError: true, message: error.localizedDescription)
      return false
    }
  }

  /// 将单项释放内存维护结果回执转化为简洁的本地化提示文本。
  private func resolveRamFeedbackMessage(result: MaintenanceTaskResult?) -> String {
    guard let result else {
      return L10n.tr("menubar.memory.freeCompleted")
    }
    switch result.status {
    case .succeeded, .partial:
      return result.summary.isEmpty ? L10n.tr("menubar.memory.freeCompleted") : result.summary
    case .blocked:
      return result.requiresAdminElevation
        ? L10n.tr("menubar.memory.freeAdminHint")
        : (result.summary.isEmpty ? L10n.tr("menubar.memory.freeAdminHint") : result.summary)
    case .failed, .cancelled:
      return result.summary.isEmpty ? L10n.tr("menubar.memory.freeCompleted") : result.summary
    }
  }
}
