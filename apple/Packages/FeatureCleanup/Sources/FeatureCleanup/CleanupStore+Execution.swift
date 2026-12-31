// 提供深度清理执行队列、不可逆二次确认门禁、精确回收统计与活动历史持久化扩展。

import Foundation
import OhMyMacCore

/// 汇总单批深度清理执行过程中的逐项结果、未对账废纸篓子集与已清空卷路径。
private struct CleanupBatchResult {
  var outcomes: [CleanupActionOutcome] = []
  var succeededIDs: Set<String> = []
  var alreadyGoneIDs: Set<String> = []
  var nonTrashEmptyPrunedIDs: Set<String> = []
  var moveToTrashPrunedIDs: Set<String> = []
  var movedToTrashCount = 0
  var removedPaths: [String] = []
  var emptiedTrashVolumes: Set<String> = []
  var freedBytes: UInt64 = 0

  var allPrunedIDs: Set<String> {
    succeededIDs.union(alreadyGoneIDs)
  }
}

extension CleanupStore {
  /// 校验给定待清理条目在当前二次确认状态下是否允许进入执行流程。
  public func canExecute(items: [CleanupItem], confirmedIrreversible: Bool) -> Bool {
    guard !items.isEmpty else { return false }
    let needsConfirm = items.contains { $0.action.requiresIrreversibleConfirmation }
    return !needsConfirm || confirmedIrreversible
  }

  /// 依次执行全部已勾选条目的清理操作，按先落盘活动、再完成底层对账、最后广播事件的顺序同步状态。
  public func executeSelectedCleanup(
    confirmedIrreversible: Bool = false
  ) async -> CleanupExecutionSummary {
    let targets = selectedItems
    guard !targets.isEmpty, !isExecutingCleanup else {
      return CleanupExecutionSummary(succeededCount: 0, failedCount: 0, freedBytes: 0, outcomes: [])
    }

    guard canExecute(items: targets, confirmedIrreversible: confirmedIrreversible) else {
      return buildUnconfirmedBlockSummary(for: targets)
    }

    isExecutingCleanup = true
    executionStatusText = L10n.tr("cleanup.exec.preparing", targets.count)
    let batch = await executeTargetBatch(targets)
    let summary = await finalizeExecution(targets: targets, batch: batch)
    self.lastExecutionSummary = summary
    self.executionStatusText = nil
    self.isExecutingCleanup = false
    flushPendingExternalMutations()
    return summary
  }

  /// 依次执行待清理条目队列并将文件废纸篓移入离主线程执行以杜绝大批量清理阻塞界面。
  private func executeTargetBatch(_ targets: [CleanupItem]) async -> CleanupBatchResult {
    var batch = CleanupBatchResult()
    let coreEngine = engine
    for (idx, item) in targets.enumerated() {
      executionStatusText = L10n.tr("cleanup.exec.item", idx + 1, targets.count, item.title)
      if item.action == .moveToTrash {
        let (outcome, alreadyGone) = await Task.detached(priority: .userInitiated) {
          Self.executeTrashItemOffMain(item, engine: coreEngine)
        }.value
        recordTrashExecutionOutcome(
          for: item,
          outcome: outcome,
          alreadyGone: alreadyGone,
          into: &batch
        )
      } else if item.action.isIrreversibleCLI {
        let outcome = await executeCLIItem(item)
        recordCLIExecutionResult(for: item, outcome: outcome, into: &batch)
      }
    }
    return batch
  }

  /// 将单项离主线程废纸篓执行结果归并至批次统计集合。
  private func recordTrashExecutionOutcome(
    for item: CleanupItem,
    outcome: CleanupActionOutcome,
    alreadyGone: Bool,
    into batch: inout CleanupBatchResult
  ) {
    if alreadyGone {
      batch.alreadyGoneIDs.insert(item.id)
      batch.nonTrashEmptyPrunedIDs.insert(item.id)
      batch.moveToTrashPrunedIDs.insert(item.id)
      batch.removedPaths.append(item.targetPath)
    } else if outcome.succeeded {
      batch.succeededIDs.insert(item.id)
      batch.nonTrashEmptyPrunedIDs.insert(item.id)
      batch.moveToTrashPrunedIDs.insert(item.id)
      batch.movedToTrashCount += 1
      batch.removedPaths.append(item.targetPath)
      batch.freedBytes += item.sizeBytes
    }
    batch.outcomes.append(outcome)
  }

  /// 将单项命令行清理结果归并至批次统计，仅记录实际成功的废纸篓卷路径。
  private func recordCLIExecutionResult(
    for item: CleanupItem,
    outcome: CleanupActionOutcome,
    into batch: inout CleanupBatchResult
  ) {
    if outcome.succeeded {
      batch.succeededIDs.insert(item.id)
      batch.freedBytes += outcome.reclaimedBytes
      if item.action == .emptyTrashVolume {
        batch.emptiedTrashVolumes.insert(item.targetPath)
      } else {
        batch.nonTrashEmptyPrunedIDs.insert(item.id)
      }
    } else if outcome.reclaimedBytes > 0 {
      batch.freedBytes += outcome.reclaimedBytes
    }
    batch.outcomes.append(outcome)
  }

  /// 完成活动记录落盘、未对账移入废纸篓子集的引擎对账以及跨模块事件广播。
  private func finalizeExecution(
    targets: [CleanupItem],
    batch: CleanupBatchResult
  ) async -> CleanupExecutionSummary {
    let failedCount = max(
      0,
      batch.outcomes.count - batch.succeededIDs.count - batch.alreadyGoneIDs.count
    )
    let summary = CleanupExecutionSummary(
      succeededCount: batch.succeededIDs.count,
      failedCount: failedCount,
      alreadyGoneCount: batch.alreadyGoneIDs.count,
      freedBytes: batch.freedBytes,
      outcomes: batch.outcomes
    )

    recordCleanupActivity(targets: targets, summary: summary)

    let allPrunedIDs = batch.allPrunedIDs
    if !allPrunedIDs.isEmpty {
      removeItemsFromLocalReport(ids: allPrunedIDs, paths: Set(batch.removedPaths))
    }

    if !batch.moveToTrashPrunedIDs.isEmpty || !batch.removedPaths.isEmpty {
      let coreEngine = engine
      let reconcileIDs = Array(batch.moveToTrashPrunedIDs)
      let reconcilePaths = batch.removedPaths
      await Task.detached(priority: .userInitiated) {
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: reconcileIDs,
          removedPaths: reconcilePaths,
          trashEmptied: false
        )
      }.value
    }

    if !batch.nonTrashEmptyPrunedIDs.isEmpty || !batch.removedPaths.isEmpty {
      mutationBus.publish(
        .filesRemoved(
          source: .deepCleanup,
          itemIDs: batch.nonTrashEmptyPrunedIDs,
          paths: WorkspacePathMatcher.normalizeSet(batch.removedPaths),
          movedToTrash: batch.movedToTrashCount > 0
        )
      )
    }
    if !batch.emptiedTrashVolumes.isEmpty {
      mutationBus.publish(
        .trashEmptied(
          source: .deepCleanup,
          volumePaths: WorkspacePathMatcher.normalizeSet(batch.emptiedTrashVolumes)
        )
      )
    }
    if summary.succeededCount > 0 || summary.failedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .deepCleanup))
    }
    return summary
  }

  /// 为未完成二次确认的不可逆清理请求构造拦截结果并更新界面提示。
  private func buildUnconfirmedBlockSummary(
    for targets: [CleanupItem]
  ) -> CleanupExecutionSummary {
    let message = L10n.tr("cleanup.guard.confirmationRequired")
    let blockedOutcomes =
      targets
      .filter { $0.action.requiresIrreversibleConfirmation }
      .map { item in
        CleanupActionOutcome(
          itemID: item.id,
          succeeded: false,
          reclaimedBytes: 0,
          message: message
        )
      }
    self.selectionGuardNotice = message
    return CleanupExecutionSummary(
      succeededCount: 0,
      failedCount: blockedOutcomes.count,
      freedBytes: 0,
      outcomes: blockedOutcomes
    )
  }

  /// 将本次深度清理执行结果写入持久化活动历史；仅当全部条目此前已移除时不写入空流水。
  private func recordCleanupActivity(
    targets: [CleanupItem],
    summary: CleanupExecutionSummary
  ) {
    guard summary.succeededCount > 0 || summary.failedCount > 0 else { return }
    let status: ActivityStatus
    if summary.failedCount == 0 {
      status = .succeeded
    } else if summary.succeededCount > 0 || summary.freedBytes > 0 {
      status = .partial
    } else {
      status = .failed
    }
    let metadata = resolveActivityMetadata(for: targets)
    let detail = L10n.tr(
      "cleanup.confirm.resultCounts",
      summary.succeededCount,
      summary.failedCount
    )
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .cleanup,
        action: metadata.action,
        title: metadata.title,
        detail: detail,
        reclaimedBytes: summary.freedBytes,
        itemCount: UInt32(summary.succeededCount),
        status: status
      )
    )
  }

  /// 根据本次清理目标类型推导语义化的活动记录动作标识与标题。
  private func resolveActivityMetadata(for targets: [CleanupItem]) -> (
    action: String, title: String
  ) {
    if targets.allSatisfy({ $0.action == .emptyTrashVolume }) {
      return ("empty_trash_volume", L10n.tr("cleanup.activity.emptyTrash"))
    }
    if targets.allSatisfy({ $0.action == .timeMachineThinSnapshots }) {
      return ("timemachine_thin", L10n.tr("cleanup.activity.timemachine"))
    }
    if targets.allSatisfy({ $0.action.isBinarySlimmingAction }) {
      return ("app_binary_slimming", L10n.tr("cleanup.activity.binarySlimming"))
    }
    if targets.allSatisfy({ $0.id.hasPrefix("mail:") }) {
      return ("mail_attachments_cleanup", L10n.tr("cleanup.activity.mailAttachments"))
    }
    return ("deep_cleanup", L10n.tr("cleanup.title"))
  }

  /// 在后台工作线程将单个文件系统清理条目移入废纸篓并返回执行结果与是否此前已不存在标志。
  private nonisolated static func executeTrashItemOffMain(
    _ item: CleanupItem,
    engine: any OhMyMacEngineProtocol
  ) -> (
    outcome: CleanupActionOutcome, alreadyGone: Bool
  ) {
    do {
      switch try MacOSHostServices.moveToTrashReconcilingMissing(
        path: item.targetPath,
        validatedBy: engine
      ) {
      case .moved:
        return (
          CleanupActionOutcome(
            itemID: item.id,
            succeeded: true,
            reclaimedBytes: item.sizeBytes,
            message: L10n.tr("cleanup.exec.trashed", item.title)
          ),
          false
        )
      case .alreadyGone:
        return (
          CleanupActionOutcome(
            itemID: item.id,
            succeeded: true,
            reclaimedBytes: 0,
            message: L10n.tr("sync.alreadyGone.only", Int64(1))
          ),
          true
        )
      }
    } catch {
      return (
        CleanupActionOutcome(
          itemID: item.id,
          succeeded: false,
          reclaimedBytes: 0,
          message: L10n.tr("cleanup.exec.trashFailed", item.title, error.localizedDescription)
        ),
        false
      )
    }
  }

  /// 通过引擎执行单个命令行清理动作并按动作语义保留精确回收字节数。
  private func executeCLIItem(_ item: CleanupItem) async -> CleanupActionOutcome {
    let req = CleanupActionRequest(
      itemID: item.id,
      action: item.action,
      resourceID: item.resourceID,
      targetPath: item.targetPath
    )
    let outcome = await engine.executeCleanupAction(req)
    guard outcome.succeeded else { return outcome }
    let reclaimed: UInt64 =
      switch item.action {
      case .emptyTrashVolume, .removeAppLanguages, .thinUniversalBinary:
        outcome.reclaimedBytes
      default:
        max(outcome.reclaimedBytes, item.sizeBytes)
      }
    return CleanupActionOutcome(
      itemID: item.id,
      succeeded: true,
      reclaimedBytes: reclaimed,
      message: outcome.message
    )
  }
}
