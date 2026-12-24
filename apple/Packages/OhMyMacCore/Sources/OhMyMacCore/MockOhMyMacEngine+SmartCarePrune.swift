// 为模拟引擎提供智能养护安全清理后的报告裁剪、健康评分重算与建议更新能力。

import Foundation

extension MockOhMyMacEngine {
  /// 在模拟安全清理完成后同步裁剪报告、深度清理缓存、健康评分与智能建议。
  public func pruneSmartCareReport(removedItemIDs: [String]) throws -> SmartCareReport? {
    stateLock.withLock {
      guard let current = mockSmartCareReport else { return nil }
      let removedSet = Set(removedItemIDs)
      guard !removedSet.isEmpty else { return current }

      let prunedCleanup = current.cleanupReport.map { cleanup -> CleanupScanReport in
        let kept = cleanup.items.filter { !removedSet.contains($0.id) }
        return Self.makeReport(
          items: kept,
          dockerRuntime: cleanup.dockerRuntime,
          dockerAvailable: cleanup.dockerAvailable
        )
      }
      if let prunedCleanup, let cached = mockCleanupReport {
        let keptCached = cached.items.filter { !removedSet.contains($0.id) }
        mockCleanupReport = Self.makeReport(
          items: keptCached,
          dockerRuntime: prunedCleanup.dockerRuntime,
          dockerAvailable: prunedCleanup.dockerAvailable
        )
      }

      let rebuilt = Self.rebuildPrunedMockSmartCareReport(
        from: current,
        prunedCleanup: prunedCleanup,
        removedSet: removedSet
      )
      mockSmartCareReport = rebuilt
      mockHealthScore = rebuilt.healthScore
      return rebuilt
    }
  }

  /// 判断模拟清理条目是否符合安全一键移入废纸篓条件。
  static func isMockSafeOneClickItem(_ item: CleanupItem) -> Bool {
    item.risk == .safe
      && item.action == .moveToTrash
      && item.recommendedSelected
      && !item.isGroupPrimary
      && item.isSelectable
  }

  /// 根据裁剪后的清理条目重算模拟智能养护五维卡片、健康评分与建议列表。
  private static func rebuildPrunedMockSmartCareReport(
    from current: SmartCareReport,
    prunedCleanup: CleanupScanReport?,
    removedSet: Set<String>
  ) -> SmartCareReport {
    let actionable = (prunedCleanup?.items ?? []).filter { $0.isSelectable && !$0.isGroupPrimary }
    let cleanItems = actionable.filter { !$0.category.isDeclutterCategory }
    let declutterItems = actionable.filter { $0.category.isDeclutterCategory }
    let cleanSafe = cleanItems.filter(Self.isMockSafeOneClickItem)
    let declutterSafe = declutterItems.filter(Self.isMockSafeOneClickItem)

    let updatedCards = current.cards.map { card -> SmartCareCard in
      if card.dimension == .clean, card.status != .skipped {
        return Self.makePrunedCleanCard(items: cleanItems, safeItems: cleanSafe)
      }
      if card.dimension == .declutter, card.status != .skipped {
        return Self.makePrunedDeclutterCard(items: declutterItems, safeItems: declutterSafe)
      }
      return card
    }

    let remainingSafeIDs = current.safeActionableItemIDs.filter { !removedSet.contains($0) }
    let totalBytes = updatedCards.reduce(UInt64(0)) { $0 &+ $1.reclaimableBytes }
    let safeBytes = updatedCards.reduce(UInt64(0)) { $0 &+ $1.safeReclaimableBytes }
    let totalIssues = updatedCards.reduce(UInt32(0)) { $0 &+ $1.issueCount }
    let updatedScore = Self.recomputeMockHealthScore(
      from: current.healthScore,
      reclaimableBytes: totalBytes
    )
    let updateIssues =
      updatedCards.first(where: { $0.dimension == .update })?.issueCount ?? 0
    let declutterIssues =
      updatedCards.first(where: { $0.dimension == .declutter })?.issueCount ?? 0
    let updatedRecs = Self.rebuildMockRecommendations(
      safeCount: remainingSafeIDs.count,
      safeBytes: safeBytes,
      updateIssues: updateIssues,
      declutterIssues: declutterIssues
    )

    return SmartCareReport(
      cards: updatedCards,
      healthScore: updatedScore,
      totalReclaimableBytes: totalBytes,
      safeReclaimableBytes: safeBytes,
      totalIssueCount: totalIssues,
      safeActionableItemIDs: remainingSafeIDs,
      cleanupReport: prunedCleanup,
      recommendations: updatedRecs,
      scannedAtEpochSecs: current.scannedAtEpochSecs,
      durationMs: current.durationMs
    )
  }

  /// 依据裁剪后的清理维度剩余条目重算系统清理卡片。
  private static func makePrunedCleanCard(
    items: [CleanupItem],
    safeItems: [CleanupItem]
  ) -> SmartCareCard {
    let bytes = items.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let safeBytes = safeItems.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let hasIssues = !items.isEmpty
    let formatted = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: bytes),
      countStyle: .file
    )
    return SmartCareCard(
      dimension: .clean,
      status: hasIssues ? .actionable : .clean,
      headline: hasIssues ? "可释放 \(formatted)" : "未发现可清理垃圾",
      detail: hasIssues
        ? "共 \(items.count) 项缓存与开发垃圾，其中 \(safeItems.count) 项支持一键安全移入废纸篓。"
        : "系统缓存、开发缓存、Xcode、AI 缓存与应用残留均保持整洁。",
      reclaimableBytes: bytes,
      safeReclaimableBytes: safeBytes,
      issueCount: UInt32(items.count),
      safeItemCount: UInt32(safeItems.count),
      targetSection: SmartCareDimension.declutter.targetSection
    )
  }

  /// 依据裁剪后的杂乱整理维度剩余条目重算杂乱整理卡片。
  private static func makePrunedDeclutterCard(
    items: [CleanupItem],
    safeItems: [CleanupItem]
  ) -> SmartCareCard {
    let bytes = items.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let safeBytes = safeItems.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let hasIssues = !items.isEmpty
    let formatted = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: bytes),
      countStyle: .file
    )
    return SmartCareCard(
      dimension: .declutter,
      status: hasIssues ? .actionable : .clean,
      headline: hasIssues ? "可整理 \(formatted)" : "未发现重复与陈旧杂乱文件",
      detail: hasIssues
        ? "发现 \(items.count) 项重复副本、旧安装包与休眠项目产物（\(safeItems.count) 项可一键移入废纸篓）。"
        : "重复文件、旧安装包、大文件与休眠项目均未发现冗余。",
      reclaimableBytes: bytes,
      safeReclaimableBytes: safeBytes,
      issueCount: UInt32(items.count),
      safeItemCount: UInt32(safeItems.count),
      targetSection: SmartCareDimension.declutter.targetSection
    )
  }

  /// 按清理后剩余可回收字节数同步更新模拟健康评分与因子明细。
  private static func recomputeMockHealthScore(
    from base: MacHealthScore,
    reclaimableBytes: UInt64
  ) -> MacHealthScore {
    let junkPenalty: Int32
    if reclaimableBytes >= 20_000_000_000 {
      junkPenalty = -10
    } else if reclaimableBytes >= 5_000_000_000 {
      junkPenalty = -6
    } else if reclaimableBytes >= 500_000_000 {
      junkPenalty = -2
    } else {
      junkPenalty = 0
    }
    let formatted = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: reclaimableBytes),
      countStyle: .file
    )
    let updatedFactors = base.factors.map { factor -> HealthScoreFactor in
      if factor.key == "reclaimable_junk" {
        return HealthScoreFactor(
          key: factor.key,
          title: factor.title,
          impact: junkPenalty,
          detail: reclaimableBytes > 0
            ? "发现约 \(formatted) 可回收缓存与冗余文件。"
            : "当前待回收空间仅 0 B，系统保持清爽。"
        )
      }
      if factor.key == "cleanup_recency" {
        return HealthScoreFactor(
          key: factor.key,
          title: factor.title,
          impact: 0,
          detail: "刚刚已完成清理养护。"
        )
      }
      return factor
    }
    let totalImpact = updatedFactors.reduce(Int32(0)) { $0 + $1.impact }
    let nextScore = UInt8(max(0, min(100, 100 + totalImpact)))
    let nextGrade: HealthGrade
    if nextScore >= 88 {
      nextGrade = .excellent
    } else if nextScore >= 72 {
      nextGrade = .good
    } else if nextScore >= 50 {
      nextGrade = .fair
    } else {
      nextGrade = .needsAttention
    }
    return MacHealthScore(
      score: nextScore,
      grade: nextGrade,
      summary: "Mac 当前综合健康评分 \(nextScore) 分，剩余可释放约 \(formatted)。",
      factors: updatedFactors
    )
  }

  /// 按清理后的最新状态重新生成智能助手建议清单。
  private static func rebuildMockRecommendations(
    safeCount: Int,
    safeBytes: UInt64,
    updateIssues: UInt32,
    declutterIssues: UInt32
  ) -> [SmartCareRecommendation] {
    var recs: [SmartCareRecommendation] = []
    if safeCount > 0, safeBytes > 0 {
      let formatted = ByteCountFormatter.string(
        fromByteCount: Int64(clamping: safeBytes),
        countStyle: .file
      )
      recs.append(
        SmartCareRecommendation(
          id: "rec:safe_cleanup",
          priority: .high,
          title: "可安全释放 \(formatted)",
          detail: "已筛出 \(safeCount) 项低风险且可移入废纸篓恢复的缓存与重复副本，可在智能养护中一键安全清理。",
          targetSection: "smart_care"
        )
      )
    }
    if updateIssues > 0 {
      recs.append(
        SmartCareRecommendation(
          id: "rec:software_updates",
          priority: .medium,
          title: "\(updateIssues) 项软件可升级至最新版本",
          detail: "前往应用管理检查更新队列，及时获取安全补丁与性能优化。",
          targetSection: "software"
        )
      )
    }
    if declutterIssues > 0 {
      recs.append(
        SmartCareRecommendation(
          id: "rec:declutter_files",
          priority: .medium,
          title: "发现 \(declutterIssues) 项重复文件与旧安装包",
          detail: "前往杂乱整理按分组复核重复副本与旧安装包，每组自动保留唯一主副本。",
          targetSection: SmartCareDimension.declutter.targetSection
        )
      )
    }
    if recs.isEmpty {
      recs.append(
        SmartCareRecommendation(
          id: "rec:healthy",
          priority: .low,
          title: "Mac 当前状态良好",
          detail: "已完成安全清理，当前未发现急需处理的冗余与更新。",
          targetSection: "my_activity"
        )
      )
    }
    return recs
  }
}
