// 提供智能养护安全一键清理的后台文件移入废纸篓执行、状态裁剪同步与活动落盘逻辑。

import Foundation
import OhMyMacCore

/// 封装批量安全移入废纸篓执行结果。
struct SafeTrashBatchResult: Sendable {
  let succeededIDs: Set<String>
  let alreadyGoneIDs: Set<String>
  let removedPaths: [String]
  let failedCount: Int
  let freedBytes: UInt64
  let outcomes: [CleanupActionOutcome]
}

extension SmartCareStore {
  /// 仅针对严格通过路径与策略安全门禁的条目在后台执行一键移入废纸篓并同步 Rust 与 SQLite 快照。
  public func executeSafeCleanup() async -> SmartCareExecutionSummary {
    guard !isExecutingSafeCleanup, !isScanning, let currentReport = report else {
      return SmartCareExecutionSummary(
        succeededCount: 0, failedCount: 0, freedBytes: 0, outcomes: [])
    }

    let partitioned = partitionSafeCleanupCandidates(from: currentReport)
    guard !partitioned.safeTargets.isEmpty else {
      let blocked = SmartCareExecutionSummary(
        succeededCount: 0,
        failedCount: 0,
        skippedUnsafeCount: partitioned.skippedUnsafeCount,
        freedBytes: 0,
        outcomes: partitioned.skippedOutcomes
      )
      lastExecutionSummary = blocked
      appendCleanupOutcomeNotification(for: blocked)
      return blocked
    }

    isExecutingSafeCleanup = true
    executionStatusText = L10n.tr("smartCare.exec.preparing", partitioned.safeTargets.count)
    defer {
      executionStatusText = nil
      isExecutingSafeCleanup = false
    }

    let batch = await executeTrashBatch(partitioned.safeTargets)
    let summary = SmartCareExecutionSummary(
      succeededCount: batch.succeededIDs.count,
      failedCount: batch.failedCount,
      skippedUnsafeCount: partitioned.skippedUnsafeCount,
      alreadyGoneCount: batch.alreadyGoneIDs.count,
      freedBytes: batch.freedBytes,
      outcomes: partitioned.skippedOutcomes + batch.outcomes
    )

    let allPrunedIDs = batch.succeededIDs.union(batch.alreadyGoneIDs)
    recordSafeCleanupActivity(summary: summary)
    let syncedFromEngine = await syncStateAfterSafeCleanup(
      currentReport: currentReport,
      prunedIDs: allPrunedIDs,
      removedPaths: batch.removedPaths
    )
    if !allPrunedIDs.isEmpty || !batch.removedPaths.isEmpty {
      mutationBus.publish(
        .filesRemoved(
          source: .smartCare,
          itemIDs: allPrunedIDs,
          paths: WorkspacePathMatcher.normalizeSet(batch.removedPaths),
          movedToTrash: !batch.succeededIDs.isEmpty
        )
      )
    }
    if summary.succeededCount > 0 || summary.failedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .smartCare))
    }
    refreshActivities(refreshHealthScore: !syncedFromEngine)
    appendCleanupOutcomeNotification(for: summary)
    lastExecutionSummary = summary
    return summary
  }

  /// 将扫描报告中的待执行条目按路径安全与策略门禁拆分为可执行列表与前置跳过记录。
  private func partitionSafeCleanupCandidates(
    from currentReport: SmartCareReport
  ) -> (
    safeTargets: [CleanupItem], skippedUnsafeCount: Int, skippedOutcomes: [CleanupActionOutcome]
  ) {
    let allowedIDs = Set(currentReport.safeActionableItemIDs)
    let candidates = (currentReport.cleanupReport?.items ?? []).filter {
      allowedIDs.contains($0.id)
    }
    var safeTargets: [CleanupItem] = []
    var skippedUnsafeCount = 0
    var skippedOutcomes: [CleanupActionOutcome] = []

    for item in candidates {
      if isEligibleForOneClickCleanup(item) {
        safeTargets.append(item)
      } else {
        skippedUnsafeCount += 1
        skippedOutcomes.append(
          CleanupActionOutcome(
            itemID: item.id,
            succeeded: false,
            reclaimedBytes: 0,
            message: L10n.tr("smartCare.exec.skippedUnsafe")
          )
        )
      }
    }
    return (safeTargets, skippedUnsafeCount, skippedOutcomes)
  }

  /// 将逐项移入废纸篓的同步文件系统 I/O 下沉至后台任务，避免阻塞主线程界面刷新。
  private func executeTrashBatch(_ targets: [CleanupItem]) async -> SafeTrashBatchResult {
    var succeededIDs: Set<String> = []
    var alreadyGoneIDs: Set<String> = []
    var removedPaths: [String] = []
    var freedBytes: UInt64 = 0
    var failedCount = 0
    var outcomes: [CleanupActionOutcome] = []
    let total = targets.count

    for (index, item) in targets.enumerated() {
      executionStatusText = L10n.tr("smartCare.exec.itemProgress", index + 1, total, item.title)
      let executor = trashExecutor
      let coreEngine = engine
      let path = item.targetPath
      let result: Result<URL, any Error> = await Task.detached(priority: .userInitiated) {
        Result { try executor(path, coreEngine) }
      }.value

      switch result {
      case .success:
        succeededIDs.insert(item.id)
        removedPaths.append(item.targetPath)
        freedBytes = freedBytes &+ item.sizeBytes
        outcomes.append(
          CleanupActionOutcome(
            itemID: item.id,
            succeeded: true,
            reclaimedBytes: item.sizeBytes,
            message: L10n.tr("cleanup.exec.trashed", item.title)
          )
        )
      case .failure(let error):
        if MacOSHostServices.isFileNotFoundError(error) {
          alreadyGoneIDs.insert(item.id)
          removedPaths.append(item.targetPath)
          outcomes.append(
            CleanupActionOutcome(
              itemID: item.id,
              succeeded: true,
              reclaimedBytes: 0,
              message: L10n.tr("sync.alreadyGone.only", Int64(1))
            )
          )
        } else {
          failedCount += 1
          outcomes.append(
            CleanupActionOutcome(
              itemID: item.id,
              succeeded: false,
              reclaimedBytes: 0,
              message: L10n.tr("cleanup.exec.trashFailed", item.title, error.localizedDescription)
            )
          )
        }
      }
    }

    return SafeTrashBatchResult(
      succeededIDs: succeededIDs,
      alreadyGoneIDs: alreadyGoneIDs,
      removedPaths: removedPaths,
      failedCount: failedCount,
      freedBytes: freedBytes,
      outcomes: outcomes
    )
  }

  /// 在安全清理完成后向持久化存储写入智能养护活动历史事件；仅当全部条目此前已移除时不写入空流水。
  private func recordSafeCleanupActivity(summary: SmartCareExecutionSummary) {
    guard summary.succeededCount > 0 || summary.failedCount > 0 else { return }
    let status: ActivityStatus
    if summary.failedCount == 0 && summary.succeededCount > 0 {
      status = .succeeded
    } else if summary.succeededCount > 0 {
      status = .partial
    } else {
      status = .failed
    }
    _ = try? engine.recordActivity(
      NewActivityEvent(
        module: .smartCare,
        action: "smart_care_safe_clean",
        title: L10n.tr("smartCare.exec.activityTitle"),
        detail: L10n.tr(
          "smartCare.exec.activityDetail",
          summary.succeededCount,
          summary.failedCount
        ),
        reclaimedBytes: summary.freedBytes,
        itemCount: UInt32(summary.succeededCount),
        status: status
      )
    )
  }

  /// 同步裁剪 Rust 引擎缓存与 SQLite 快照，并原子刷新当前界面报告与健康评分。
  private func syncStateAfterSafeCleanup(
    currentReport: SmartCareReport,
    prunedIDs: Set<String>,
    removedPaths: [String]
  ) async -> Bool {
    guard !prunedIDs.isEmpty else { return false }
    let coreEngine = engine
    let removedIDs = Array(prunedIDs)
    let prunedFromEngine: SmartCareReport? = await Task.detached(priority: .userInitiated) {
      try? coreEngine.reconcileRemovedPaths(
        removedIDs: removedIDs,
        removedPaths: removedPaths,
        trashEmptied: false
      )
    }.value

    let currentItemIDs = Set((currentReport.cleanupReport?.items ?? []).map(\.id))
    let prunedItemIDs = Set((prunedFromEngine?.cleanupReport?.items ?? []).map(\.id))
    if let prunedFromEngine, currentItemIDs.isSuperset(of: prunedItemIDs) {
      report = prunedFromEngine
      healthScore = prunedFromEngine.healthScore
      return true
    }

    let latestScore = prunedFromEngine?.healthScore ?? (try? engine.macHealthScore()) ?? healthScore
    healthScore = latestScore
    applyLocalFallbackPrune(
      current: currentReport,
      succeededIDs: prunedIDs,
      updatedScore: latestScore
    )
    return true
  }

  /// 当界面注入了独立离线测试报告时，在本地回退裁剪已移除条目并保持评分同步。
  func applyLocalFallbackPrune(
    current: SmartCareReport,
    succeededIDs: Set<String>,
    updatedScore: MacHealthScore
  ) {
    let remainingCleanup: CleanupScanReport? = current.cleanupReport.map { cleanup in
      let keptItems = cleanup.items.filter { !succeededIDs.contains($0.id) }
      let totalBytes =
        keptItems
        .filter { $0.isSelectable && !$0.isGroupPrimary }
        .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      let safeBytes =
        keptItems
        .filter { Self.isSafeForOneClickExecution($0) }
        .reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
      return CleanupScanReport(
        items: keptItems,
        categorySummaries: cleanup.categorySummaries,
        totalReclaimableBytes: totalBytes,
        safeReclaimableBytes: safeBytes,
        scannedProjectRoots: cleanup.scannedProjectRoots,
        scannedDirectories: cleanup.scannedDirectories,
        dockerRuntime: cleanup.dockerRuntime,
        dockerAvailable: cleanup.dockerAvailable,
        warnings: cleanup.warnings,
        durationMs: cleanup.durationMs
      )
    }

    let remainingSafeIDs = current.safeActionableItemIDs.filter { !succeededIDs.contains($0) }
    let removedItems = (current.cleanupReport?.items ?? []).filter { succeededIDs.contains($0.id) }
    let removedClean = removedItems.filter { !$0.category.isDeclutterCategory }
    let removedDeclutter = removedItems.filter { $0.category.isDeclutterCategory }

    let updatedCards = current.cards.map { card -> SmartCareCard in
      if card.dimension == .clean {
        return Self.subtractRemovedItems(removedClean, from: card)
      }
      if card.dimension == .declutter {
        return Self.subtractRemovedItems(removedDeclutter, from: card)
      }
      return card
    }

    let totalReclaimable = updatedCards.reduce(UInt64(0)) { $0 &+ $1.reclaimableBytes }
    let safeReclaimable = updatedCards.reduce(UInt64(0)) { $0 &+ $1.safeReclaimableBytes }
    let totalIssues = updatedCards.reduce(UInt32(0)) { $0 &+ $1.issueCount }

    report = SmartCareReport(
      cards: updatedCards,
      healthScore: updatedScore,
      totalReclaimableBytes: totalReclaimable,
      safeReclaimableBytes: safeReclaimable,
      totalIssueCount: totalIssues,
      safeActionableItemIDs: remainingSafeIDs,
      cleanupReport: remainingCleanup,
      recommendations: current.recommendations,
      scannedAtEpochSecs: current.scannedAtEpochSecs,
      durationMs: current.durationMs
    )
  }

  /// 从指定维度卡片中扣除已清理成功的条目计数与字节数。
  private static func subtractRemovedItems(
    _ removed: [CleanupItem],
    from card: SmartCareCard
  ) -> SmartCareCard {
    guard !removed.isEmpty else { return card }
    let removedBytes = removed.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let removedCount = UInt32(removed.count)
    let nextBytes = card.reclaimableBytes >= removedBytes ? card.reclaimableBytes - removedBytes : 0
    let nextSafeBytes =
      card.safeReclaimableBytes >= removedBytes ? card.safeReclaimableBytes - removedBytes : 0
    let nextIssues = card.issueCount >= removedCount ? card.issueCount - removedCount : 0
    let nextSafeCount = card.safeItemCount >= removedCount ? card.safeItemCount - removedCount : 0
    let nextStatus: SmartCareDimensionStatus =
      nextIssues == 0 && card.status == .actionable ? .clean : card.status
    let nextHeadline =
      nextIssues == 0
      ? L10n.tr("smartCare.card.noIssues")
      : SmartCareFormatting.formatBytes(nextBytes)
    return SmartCareCard(
      dimension: card.dimension,
      status: nextStatus,
      headline: nextHeadline,
      detail: card.detail,
      reclaimableBytes: nextBytes,
      safeReclaimableBytes: nextSafeBytes,
      issueCount: nextIssues,
      safeItemCount: nextSafeCount,
      targetSection: card.targetSection
    )
  }
}
