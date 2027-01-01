// 为模拟引擎提供智能养护安全清理后的报告裁剪、健康评分重算与建议更新能力。

import Foundation

extension MockOhMyMacEngine {
  /// 在模拟安全清理完成后同步裁剪报告、深度清理缓存、健康评分与智能建议。
  public func pruneSmartCareReport(removedItemIDs: [String]) throws -> SmartCareReport? {
    try reconcileRemovedPaths(removedIDs: removedItemIDs, removedPaths: [], trashEmptied: false)
  }

  /// 按条目标识、规范路径与废纸篓清空信号统一裁剪模拟引擎中的清理、智能养护与恶意软件状态。
  public func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    let normalizedPaths = WorkspacePathMatcher.normalizeSet(removedPaths)
    if !normalizedPaths.isEmpty {
      pruneMockSpaceLensSilently(removedPaths: removedPaths)
      malwareMock.lock.withLock {
        guard let malware = malwareMock.lastReport else { return }
        let keptThreats = malware.threats.filter {
          !WorkspacePathMatcher.matches($0.filePath, against: normalizedPaths)
        }
        guard keptThreats.count != malware.threats.count else { return }
        malwareMock.lastReport = MalwareScanReport(
          mode: malware.mode,
          threats: keptThreats,
          scannedFileCount: malware.scannedFileCount,
          scannedArchiveEntries: malware.scannedArchiveEntries,
          skippedWhitelistedCount: malware.skippedWhitelistedCount,
          restrictedDirCount: malware.restrictedDirCount,
          ruleDb: malware.ruleDb,
          warnings: malware.warnings,
          durationMs: malware.durationMs,
          scannedAtEpochSecs: malware.scannedAtEpochSecs
        )
      }
    }
    return stateLock.withLock {
      var removedSet = Set(removedIDs.filter { !$0.isEmpty })
      if trashEmptied {
        if let cached = mockCleanupReport {
          for item in cached.items where item.action == .emptyTrashVolume {
            removedSet.insert(item.id)
          }
        }
        if let smartItems = mockSmartCareReport?.cleanupReport?.items {
          for item in smartItems where item.action == .emptyTrashVolume {
            removedSet.insert(item.id)
          }
        }
      }

      if !removedSet.isEmpty || !normalizedPaths.isEmpty {
        if let cached = mockCleanupReport {
          let kept = Self.pruneMockCleanupItems(
            cached.items,
            removedIDs: removedSet,
            removedPaths: normalizedPaths
          )
          mockCleanupReport = Self.makeReport(
            items: kept,
            dockerRuntime: cached.dockerRuntime,
            dockerAvailable: cached.dockerAvailable
          )
        }
      }

      guard let current = mockSmartCareReport else { return nil }
      guard !removedSet.isEmpty || !normalizedPaths.isEmpty else { return current }

      let prunedCleanup = current.cleanupReport.map { cleanup -> CleanupScanReport in
        let kept = Self.pruneMockCleanupItems(
          cleanup.items,
          removedIDs: removedSet,
          removedPaths: normalizedPaths
        )
        return Self.makeReport(
          items: kept,
          dockerRuntime: cleanup.dockerRuntime,
          dockerAvailable: cleanup.dockerAvailable
        )
      }

      let remainingIDs = Set((prunedCleanup?.items ?? []).map(\.id))
      let removedFromSmartCare = Set(
        (current.cleanupReport?.items ?? []).map(\.id)
      ).subtracting(remainingIDs)

      let rebuilt = Self.rebuildPrunedMockSmartCareReport(
        from: current,
        prunedCleanup: prunedCleanup,
        removedSet: removedSet.union(removedFromSmartCare)
      )
      mockSmartCareReport = rebuilt
      mockHealthScore = rebuilt.healthScore
      return rebuilt
    }
  }

  /// 针对模拟 iCloud 本地副本驱逐裁剪深度清理、智能养护与空间透镜缓存而不影响安全告警。
  public func reconcileEvictedCloudPaths(evictedPaths: [String]) throws -> SmartCareReport? {
    let normalizedPaths = WorkspacePathMatcher.normalizeSet(evictedPaths)
    guard !normalizedPaths.isEmpty else { return try lastSmartCareReport() }
    pruneMockSpaceLensSilently(removedPaths: evictedPaths)
    return stateLock.withLock {
      if let cached = mockCleanupReport {
        let kept = Self.pruneMockCleanupItems(
          cached.items,
          removedIDs: [],
          removedPaths: normalizedPaths
        )
        mockCleanupReport = Self.makeReport(
          items: kept,
          dockerRuntime: cached.dockerRuntime,
          dockerAvailable: cached.dockerAvailable
        )
      }
      guard let current = mockSmartCareReport else { return nil }
      let prunedCleanup = current.cleanupReport.map { cleanup -> CleanupScanReport in
        let kept = Self.pruneMockCleanupItems(
          cleanup.items,
          removedIDs: [],
          removedPaths: normalizedPaths
        )
        return Self.makeReport(
          items: kept,
          dockerRuntime: cleanup.dockerRuntime,
          dockerAvailable: cleanup.dockerAvailable
        )
      }
      let remainingIDs = Set((prunedCleanup?.items ?? []).map(\.id))
      let removedFromSmartCare = Set(
        (current.cleanupReport?.items ?? []).map(\.id)
      ).subtracting(remainingIDs)
      let rebuilt = Self.rebuildPrunedMockSmartCareReport(
        from: current,
        prunedCleanup: prunedCleanup,
        removedSet: removedFromSmartCare
      )
      mockSmartCareReport = rebuilt
      mockHealthScore = rebuilt.healthScore
      return rebuilt
    }
  }

  /// 在模拟引擎中按软件更新解决数同步刷新智能养护卡片与综合健康评分。
  public func syncSmartCareLiveDimensions(
    invalidateOutdatedCache: Bool,
    resolvedUpdateCount: UInt32
  ) async throws -> SmartCareReport? {
    let _ = invalidateOutdatedCache
    return stateLock.withLock {
      guard let current = mockSmartCareReport else { return nil }
      guard resolvedUpdateCount > 0 else { return current }
      let updatedCards = current.cards.map { card -> SmartCareCard in
        guard card.dimension == .update, card.status != .skipped, card.status != .unavailable else {
          return card
        }
        let nextCount =
          card.issueCount >= resolvedUpdateCount ? card.issueCount - resolvedUpdateCount : 0
        return SmartCareCard(
          dimension: .update,
          status: nextCount == 0 ? .clean : .actionable,
          headline: nextCount == 0 ? "全部软件已是最新" : "\(nextCount) 项可用更新",
          detail: card.detail,
          reclaimableBytes: 0,
          safeReclaimableBytes: 0,
          issueCount: nextCount,
          safeItemCount: 0,
          targetSection: card.targetSection
        )
      }
      let totalIssues = updatedCards.reduce(UInt32(0)) { $0 &+ $1.issueCount }
      let rebuilt = SmartCareReport(
        cards: updatedCards,
        healthScore: current.healthScore,
        totalReclaimableBytes: current.totalReclaimableBytes,
        safeReclaimableBytes: current.safeReclaimableBytes,
        totalIssueCount: totalIssues,
        safeActionableItemIDs: current.safeActionableItemIDs,
        cleanupReport: current.cleanupReport,
        recommendations: current.recommendations,
        scannedAtEpochSecs: current.scannedAtEpochSecs,
        durationMs: current.durationMs
      )
      mockSmartCareReport = rebuilt
      return rebuilt
    }
  }

  /// 在模拟引擎中接收权威软件总数与待更新列表并即时同步更新卡片、健康评分因子与智能建议。
  public func syncSmartCareSoftwareUpdates(
    installedCount: UInt32,
    outdatedIDs: [String]
  ) async throws -> SmartCareReport? {
    let uniqueCount = UInt32(
      Set(
        outdatedIDs.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter {
          !$0.isEmpty
        }
      ).count
    )
    return stateLock.withLock {
      let nextScore = Self.recomputeMockHealthScoreForUpdates(
        from: mockSmartCareReport?.healthScore ?? mockHealthScore,
        outdatedCount: uniqueCount
      )
      mockHealthScore = nextScore
      guard let current = mockSmartCareReport else { return nil }
      let updatedCards = current.cards.map { card -> SmartCareCard in
        guard card.dimension == .update, card.status != .skipped else { return card }
        return SmartCareCard(
          dimension: .update,
          status: uniqueCount == 0 ? .clean : .actionable,
          headline: uniqueCount == 0 ? "全部软件已是最新" : "\(uniqueCount) 项可用更新",
          detail: uniqueCount == 0
            ? "已盘点 \(installedCount) 项软件资产，当前未检测到待更新软件包。"
            : "已盘点 \(installedCount) 项软件资产，其中 \(uniqueCount) 项可前往应用管理一键更新。",
          reclaimableBytes: 0,
          safeReclaimableBytes: 0,
          issueCount: uniqueCount,
          safeItemCount: 0,
          targetSection: card.targetSection
        )
      }
      let totalIssues = updatedCards.reduce(UInt32(0)) { $0 &+ $1.issueCount }
      let declutterIssues =
        updatedCards.first(where: { $0.dimension == .declutter })?.issueCount ?? 0
      let recs = Self.rebuildMockRecommendations(
        safeCount: current.safeActionableItemIDs.count,
        safeBytes: current.safeReclaimableBytes,
        updateIssues: uniqueCount,
        declutterIssues: declutterIssues
      )
      let rebuilt = SmartCareReport(
        cards: updatedCards,
        healthScore: nextScore,
        totalReclaimableBytes: current.totalReclaimableBytes,
        safeReclaimableBytes: current.safeReclaimableBytes,
        totalIssueCount: totalIssues,
        safeActionableItemIDs: current.safeActionableItemIDs,
        cleanupReport: current.cleanupReport,
        recommendations: recs,
        scannedAtEpochSecs: current.scannedAtEpochSecs,
        durationMs: current.durationMs
      )
      mockSmartCareReport = rebuilt
      return rebuilt
    }
  }

  /// 按最新待更新软件数量同步重算模拟健康评分中的软件更新因子与综合摘要。
  private static func recomputeMockHealthScoreForUpdates(
    from base: MacHealthScore,
    outdatedCount: UInt32
  ) -> MacHealthScore {
    let impact: Int32 =
      outdatedCount == 0 ? 0 : (outdatedCount <= 3 ? -4 : (outdatedCount <= 8 ? -9 : -15))
    let detail =
      outdatedCount == 0
      ? "已检出软件与软件包均保持最新状态。"
      : "发现 \(outdatedCount) 项可更新软件。"
    let factors = base.factors.map { factor -> HealthScoreFactor in
      guard factor.key == "outdated_software" else { return factor }
      return HealthScoreFactor(key: factor.key, title: factor.title, impact: impact, detail: detail)
    }
    let totalImpact = factors.reduce(Int32(0)) { $0 + $1.impact }
    let nextScore = UInt8(max(0, min(100, 100 + totalImpact)))
    let nextGrade: HealthGrade =
      nextScore >= 88
      ? .excellent : (nextScore >= 72 ? .good : (nextScore >= 50 ? .fair : .needsAttention))
    let summary =
      outdatedCount > 0
      ? "Mac 当前综合健康评分 \(nextScore) 分，发现 \(outdatedCount) 项待更新软件。"
      : "Mac 当前综合健康评分 \(nextScore) 分，软件均已保持最新。"
    return MacHealthScore(score: nextScore, grade: nextGrade, summary: summary, factors: factors)
  }

  /// 按标识与规范路径裁剪模拟清理列表并维护重复文件及旧安装包分组的主副本唯一不变量。
  private static func pruneMockCleanupItems(
    _ items: [CleanupItem],
    removedIDs: Set<String>,
    removedPaths: Set<String>
  ) -> [CleanupItem] {
    let filtered = items.filter { item in
      !removedIDs.contains(item.id)
        && !WorkspacePathMatcher.matches(item.targetPath, against: removedPaths)
    }
    var counts: [String: Int] = [:]
    var hasPrimary = Set<String>()
    for item in filtered {
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID, !gid.isEmpty
      else {
        continue
      }
      let key = "\(item.category.rawValue)::\(gid)"
      counts[key, default: 0] += 1
      if item.isGroupPrimary {
        hasPrimary.insert(key)
      }
    }
    var promoted = Set<String>()
    var result: [CleanupItem] = []
    for item in filtered {
      guard item.category == .duplicateFiles || item.category == .oldInstallers,
        let gid = item.groupID, !gid.isEmpty
      else {
        result.append(item)
        continue
      }
      let key = "\(item.category.rawValue)::\(gid)"
      guard (counts[key] ?? 0) >= 2 else { continue }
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
      targetSection: SmartCareDimension.clean.targetSection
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
