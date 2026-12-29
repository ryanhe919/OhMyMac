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
      flushPendingExternalMutations()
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

  /// 复用已物化缓存的安全清理集合拆分可执行目标与前置跳过记录，避免重复执行路径 FFI 校验。
  private func partitionSafeCleanupCandidates(
    from currentReport: SmartCareReport
  ) -> (
    safeTargets: [CleanupItem], skippedUnsafeCount: Int, skippedOutcomes: [CleanupActionOutcome]
  ) {
    let allowedIDs = Set(currentReport.safeActionableItemIDs)
    let safeTargets = cachedSafeExecutableItems
    let safeTargetIDs = Set(safeTargets.map(\.id))
    let candidates = (currentReport.cleanupReport?.items ?? []).filter {
      allowedIDs.contains($0.id)
    }
    var skippedUnsafeCount = 0
    var skippedOutcomes: [CleanupActionOutcome] = []

    for item in candidates where !safeTargetIDs.contains(item.id) {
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

  /// 当界面注入了独立离线测试报告时，在本地回退裁剪已移除条目、重建分类汇总与建议并保持评分同步。
  func applyLocalFallbackPrune(
    current: SmartCareReport,
    succeededIDs: Set<String>,
    updatedScore: MacHealthScore
  ) {
    let remainingCleanup: CleanupScanReport? = current.cleanupReport.map { cleanup in
      let keptItems = Self.reconcileFallbackDuplicateGroupPrimaries(
        from: cleanup.items.filter { !succeededIDs.contains($0.id) }
      )
      let aggregated = Self.rebuildFallbackCategorySummaries(
        from: keptItems,
        previousSummaries: cleanup.categorySummaries
      )
      return CleanupScanReport(
        items: keptItems,
        categorySummaries: aggregated.summaries,
        totalReclaimableBytes: aggregated.totalReclaimable,
        safeReclaimableBytes: aggregated.safeReclaimable,
        scannedProjectRoots: cleanup.scannedProjectRoots,
        scannedDirectories: cleanup.scannedDirectories,
        dockerRuntime: cleanup.dockerRuntime,
        dockerAvailable: cleanup.dockerAvailable,
        warnings: cleanup.warnings,
        durationMs: cleanup.durationMs
      )
    }

    let keptIDs = Set((remainingCleanup?.items ?? []).map(\.id))
    let remainingSafeIDs = current.safeActionableItemIDs.filter {
      !succeededIDs.contains($0) && (remainingCleanup == nil || keptIDs.contains($0))
    }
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
    let updatedRecommendations = Self.reconcileFallbackRecommendations(
      current.recommendations,
      cards: updatedCards,
      totalReclaimable: totalReclaimable,
      safeReclaimable: safeReclaimable
    )

    report = SmartCareReport(
      cards: updatedCards,
      healthScore: updatedScore,
      totalReclaimableBytes: totalReclaimable,
      safeReclaimableBytes: safeReclaimable,
      totalIssueCount: totalIssues,
      safeActionableItemIDs: remainingSafeIDs,
      cleanupReport: remainingCleanup,
      recommendations: updatedRecommendations,
      scannedAtEpochSecs: current.scannedAtEpochSecs,
      durationMs: current.durationMs
    )
  }

  /// 从指定维度卡片中精确扣除已清理条目的总指标与仅限安全一键项的安全指标并刷新文案。
  private static func subtractRemovedItems(
    _ removed: [CleanupItem],
    from card: SmartCareCard
  ) -> SmartCareCard {
    let removedActionable = removed.filter { $0.isSelectable && !$0.isGroupPrimary }
    guard !removedActionable.isEmpty else { return card }

    let removedSafe = removedActionable.filter { isSafeForOneClickExecution($0) }
    let removedBytes = removedActionable.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let removedCount = UInt32(removedActionable.count)
    let removedSafeBytes = removedSafe.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let removedSafeCount = UInt32(removedSafe.count)

    let nextBytes =
      card.reclaimableBytes >= removedBytes ? card.reclaimableBytes - removedBytes : 0
    let rawNextSafeBytes =
      card.safeReclaimableBytes >= removedSafeBytes
      ? card.safeReclaimableBytes - removedSafeBytes : 0
    let nextSafeBytes = min(nextBytes, rawNextSafeBytes)
    let nextIssues = card.issueCount >= removedCount ? card.issueCount - removedCount : 0
    let rawNextSafeCount =
      card.safeItemCount >= removedSafeCount ? card.safeItemCount - removedSafeCount : 0
    let nextSafeCount = min(nextIssues, rawNextSafeCount)

    let nextStatus: SmartCareDimensionStatus =
      nextIssues == 0 && card.status == .actionable ? .clean : card.status
    let nextHeadline =
      nextIssues == 0
      ? L10n.tr("smartCare.card.noIssues")
      : SmartCareFormatting.formatBytes(nextBytes)
    let nextDetail: String
    if nextIssues == 0 {
      nextDetail = L10n.tr("smartCare.card.noIssues")
    } else if nextSafeCount > 0 {
      let issuesText = L10n.tr("smartCare.card.issuesCount", Int(nextIssues))
      let safeText = L10n.tr(
        "smartCare.card.safeHint",
        Int(nextSafeCount),
        SmartCareFormatting.formatBytes(nextSafeBytes)
      )
      nextDetail = "\(issuesText) · \(safeText)"
    } else {
      nextDetail = L10n.tr("smartCare.card.issuesCount", Int(nextIssues))
    }

    return SmartCareCard(
      dimension: card.dimension,
      status: nextStatus,
      headline: nextHeadline,
      detail: nextDetail,
      reclaimableBytes: nextBytes,
      safeReclaimableBytes: nextSafeBytes,
      issueCount: nextIssues,
      safeItemCount: nextSafeCount,
      targetSection: card.targetSection
    )
  }

  /// 离线回退裁剪时移除仅剩单份的重复文件或旧安装包分组并在主副本消失时自动补位。
  private static func reconcileFallbackDuplicateGroupPrimaries(
    from items: [CleanupItem]
  ) -> [CleanupItem] {
    var groupCounts: [String: Int] = [:]
    var hasPrimary = Set<String>()
    for item in items {
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID, !gid.isEmpty
      else {
        continue
      }
      let key = "\(item.category.rawValue)::\(gid)"
      groupCounts[key, default: 0] += 1
      if item.isGroupPrimary {
        hasPrimary.insert(key)
      }
    }
    var promoted = Set<String>()
    var result: [CleanupItem] = []
    for item in items {
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID, !gid.isEmpty
      else {
        result.append(item)
        continue
      }
      let key = "\(item.category.rawValue)::\(gid)"
      guard (groupCounts[key] ?? 0) >= 2 else { continue }
      if !hasPrimary.contains(key), promoted.insert(key).inserted {
        result.append(
          CleanupItem(
            id: item.id,
            category: item.category,
            subcategory: item.subcategory,
            title: item.title,
            targetPath: item.targetPath,
            resourceID: item.resourceID,
            sizeBytes: item.sizeBytes,
            lastModifiedEpochSecs: item.lastModifiedEpochSecs,
            inactiveDays: item.inactiveDays,
            risk: item.risk,
            action: item.action,
            recommendedSelected: false,
            reason: item.reason,
            rebuildHint: item.rebuildHint,
            groupID: item.groupID,
            groupTitle: item.groupTitle,
            isGroupPrimary: true,
            projectRoot: item.projectRoot,
            protectionReason: item.protectionReason,
            metadataNotes: item.metadataNotes
          )
        )
      } else {
        result.append(item)
      }
    }
    return result
  }

  /// 基于裁剪后的剩余条目重新聚合各清理分类统计与总可释放及安全可释放字节数。
  private static func rebuildFallbackCategorySummaries(
    from remaining: [CleanupItem],
    previousSummaries: [CategorySummary]
  ) -> (summaries: [CategorySummary], totalReclaimable: UInt64, safeReclaimable: UInt64) {
    var totalReclaimable: UInt64 = 0
    var safeReclaimable: UInt64 = 0
    var summaries: [CategorySummary] = []

    for cat in CleanupCategory.allCases {
      let oldNote = previousSummaries.first(where: { $0.category == cat })?.statusNote
      var count: UInt32 = 0
      var bytes: UInt64 = 0
      var protectedCount: UInt32 = 0

      for item in remaining where item.category == cat {
        count += 1
        if !item.isSelectable {
          protectedCount += 1
          continue
        }
        if item.isGroupPrimary { continue }
        bytes &+= item.sizeBytes
        if isSafeForOneClickExecution(item) {
          safeReclaimable &+= item.sizeBytes
        }
      }
      totalReclaimable &+= bytes
      summaries.append(
        CategorySummary(
          category: cat,
          itemCount: count,
          reclaimableBytes: bytes,
          protectedCount: protectedCount,
          statusNote: oldNote
        )
      )
    }

    return (summaries, totalReclaimable, safeReclaimable)
  }

  /// 在本地回退裁剪后剔除已归零的过期清理与杂乱建议并刷新剩余建议的数值文案。
  private static func reconcileFallbackRecommendations(
    _ recommendations: [SmartCareRecommendation],
    cards: [SmartCareCard],
    totalReclaimable: UInt64,
    safeReclaimable: UInt64
  ) -> [SmartCareRecommendation] {
    let declutterIssues =
      cards.first(where: { $0.dimension == .declutter })?.issueCount ?? 0
    return recommendations.compactMap { rec in
      switch rec.id {
      case "rec:safe_cleanup":
        guard safeReclaimable > 0 else { return nil }
        let priority: RecommendationPriority =
          safeReclaimable >= 100_000_000 ? .high : .medium
        return SmartCareRecommendation(
          id: rec.id,
          priority: priority,
          title:
            "\(L10n.tr("smartCare.metric.safeReclaimable")) · \(SmartCareFormatting.formatBytes(safeReclaimable))",
          detail: rec.detail,
          targetSection: rec.targetSection
        )
      case "rec:review_cleanup":
        guard totalReclaimable >= 500_000_000 else { return nil }
        return SmartCareRecommendation(
          id: rec.id,
          priority: rec.priority,
          title:
            "\(L10n.tr("smartCare.metric.reclaimable")) · \(SmartCareFormatting.formatBytes(totalReclaimable))",
          detail: rec.detail,
          targetSection: rec.targetSection
        )
      case "rec:declutter_files":
        guard declutterIssues > 0 else { return nil }
        return SmartCareRecommendation(
          id: rec.id,
          priority: rec.priority,
          title:
            "\(SmartCareDimension.declutter.displayName) · \(L10n.tr("smartCare.card.issuesCount", Int(declutterIssues)))",
          detail: rec.detail,
          targetSection: rec.targetSection
        )
      default:
        return rec
      }
    }
  }
}
