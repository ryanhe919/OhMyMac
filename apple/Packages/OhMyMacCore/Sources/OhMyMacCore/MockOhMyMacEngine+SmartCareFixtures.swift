// 为模拟引擎提供智能养护五维报告、健康评分与多场景预置样本及扫描方法。

import Foundation

extension MockOhMyMacEngine {
  public static let sampleHealthScore = MacHealthScore(  // 预置的填充场景健康评分示例
    score: 82,
    grade: .good,
    summary: "Mac 整体状态良好（82 分），当前可释放约 32.77 GB。",
    factors: [
      HealthScoreFactor(
        key: "disk_free_ratio",
        title: "系统盘可用空间",
        impact: 0,
        detail: "当前剩余 198.40 GB / 500.00 GB（约 40% 可用）"
      ),
      HealthScoreFactor(
        key: "cleanup_recency",
        title: "近期养护频率",
        impact: -4,
        detail: "已 11 天未执行清理养护，建议近期复查。"
      ),
      HealthScoreFactor(
        key: "outdated_software",
        title: "软件更新状态",
        impact: -4,
        detail: "发现 3 项可更新软件。"
      ),
      HealthScoreFactor(
        key: "reclaimable_junk",
        title: "可回收冗余空间",
        impact: -10,
        detail: "发现约 32.77 GB 可回收缓存与冗余文件。"
      ),
      HealthScoreFactor(
        key: "malware_protection",
        title: "恶意软件安全防护",
        impact: 0,
        detail: "本地特征规则库 v20260401 与启发式持久化检查已就绪，当前未检出活跃威胁。"
      ),
    ]
  )

  public static let emptyHealthScore = MacHealthScore(  // 预置的空状态健康评分示例
    score: 96,
    grade: .excellent,
    summary: "Mac 处于极佳状态（96 分），空间与更新均健康。",
    factors: [
      HealthScoreFactor(
        key: "disk_free_ratio",
        title: "系统盘可用空间",
        impact: 0,
        detail: "当前剩余 320.00 GB / 500.00 GB（约 64% 可用）"
      ),
      HealthScoreFactor(
        key: "cleanup_recency",
        title: "近期养护频率",
        impact: -4,
        detail: "已 8 天未执行清理养护。"
      ),
      HealthScoreFactor(
        key: "outdated_software",
        title: "软件更新状态",
        impact: 0,
        detail: "已检出软件与软件包均保持最新状态。"
      ),
      HealthScoreFactor(
        key: "reclaimable_junk",
        title: "可回收冗余空间",
        impact: 0,
        detail: "当前待回收空间仅 0 B，系统保持清爽。"
      ),
      HealthScoreFactor(
        key: "malware_protection",
        title: "恶意软件安全防护",
        impact: 0,
        detail: "本地特征规则库 v20260401 与启发式持久化检查已就绪，当前未检出活跃威胁。"
      ),
    ]
  )

  public static let sampleSmartCareRecommendations: [SmartCareRecommendation] = [  // 预置的智能助手建议列表
    SmartCareRecommendation(
      id: "rec:safe_cleanup",
      priority: .high,
      title: "可安全释放 12.13 GB",
      detail: "已筛出 7 项低风险且可移入废纸篓恢复的缓存与重复副本，可在智能养护中一键安全清理。",
      targetSection: "smart_care"
    ),
    SmartCareRecommendation(
      id: "rec:software_updates",
      priority: .medium,
      title: "3 项软件可升级至最新版本",
      detail: "前往应用管理检查更新队列，及时获取安全补丁与性能优化。",
      targetSection: "software"
    ),
    SmartCareRecommendation(
      id: "rec:declutter_files",
      priority: .medium,
      title: "发现 4 项重复文件与旧安装包",
      detail: "前往杂乱整理按分组复核下载来源、重复副本与大旧文件，每组自动保留唯一主副本。",
      targetSection: "clutter"
    ),
  ]

  public static var sampleSmartCareReport: SmartCareReport {
    let cleanup = Self.sampleCleanupReport
    let actionableItems = cleanup.items.filter { $0.isSelectable && !$0.isGroupPrimary }
    let cleanItems = actionableItems.filter { !$0.category.isDeclutterCategory }
    let declutterItems = actionableItems.filter { $0.category.isDeclutterCategory }
    let cleanSafe = cleanItems.filter(Self.isMockSafeOneClickItem)
    let declutterSafe = declutterItems.filter(Self.isMockSafeOneClickItem)
    let cleanBytes = cleanItems.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let cleanSafeBytes = cleanSafe.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let declutterBytes = declutterItems.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let declutterSafeBytes = declutterSafe.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    let safeIDs = (cleanSafe + declutterSafe).map(\.id)
    let totalReclaimable = cleanBytes &+ declutterBytes
    let safeReclaimable = cleanSafeBytes &+ declutterSafeBytes

    let cards: [SmartCareCard] = [
      SmartCareCard(
        dimension: .clean,
        status: .actionable,
        headline:
          "可释放 \(ByteCountFormatter.string(fromByteCount: Int64(clamping: cleanBytes), countStyle: .file))",
        detail: "共 \(cleanItems.count) 项缓存与开发垃圾，其中 \(cleanSafe.count) 项支持一键安全移入废纸篓。",
        reclaimableBytes: cleanBytes,
        safeReclaimableBytes: cleanSafeBytes,
        issueCount: UInt32(cleanItems.count),
        safeItemCount: UInt32(cleanSafe.count),
        targetSection: "deep_cleanup"
      ),
      SmartCareCard(
        dimension: .protect,
        status: .clean,
        headline: "未发现恶意软件威胁",
        detail: "已查杀 1,428 个文件；规则库 v20260401（7 条规则）；隔离区 2 项。",
        targetSection: "protection"
      ),
      SmartCareCard(
        dimension: .speedUp,
        status: .actionable,
        headline: "4 项推荐安全维护待运行",
        detail: "可用内存 12.88 GB / 34.36 GB（约 38%）；共提供 8 项系统维护例程。",
        issueCount: 4,
        targetSection: "performance"
      ),
      SmartCareCard(
        dimension: .update,
        status: .actionable,
        headline: "3 项可用更新",
        detail: "已盘点 6 项软件资产，其中 3 项可前往应用管理一键更新。",
        issueCount: 3,
        targetSection: "software"
      ),
      SmartCareCard(
        dimension: .declutter,
        status: .actionable,
        headline:
          "可整理 \(ByteCountFormatter.string(fromByteCount: Int64(clamping: declutterBytes), countStyle: .file))",
        detail: "发现 \(declutterItems.count) 项重复副本、旧安装包与休眠项目产物（\(declutterSafe.count) 项可一键移入废纸篓）。",
        reclaimableBytes: declutterBytes,
        safeReclaimableBytes: declutterSafeBytes,
        issueCount: UInt32(declutterItems.count),
        safeItemCount: UInt32(declutterSafe.count),
        targetSection: "clutter"
      ),
    ]
    return SmartCareReport(
      cards: cards,
      healthScore: Self.sampleHealthScore,
      totalReclaimableBytes: totalReclaimable,
      safeReclaimableBytes: safeReclaimable,
      totalIssueCount: UInt32(cleanItems.count + declutterItems.count + 3 + 4),
      safeActionableItemIDs: safeIDs,
      cleanupReport: cleanup,
      recommendations: Self.sampleSmartCareRecommendations,
      scannedAtEpochSecs: 1_766_550_000,
      durationMs: 420
    )
  }

  public static var emptySmartCareReport: SmartCareReport {
    SmartCareReport(
      cards: [
        SmartCareCard(
          dimension: .clean,
          status: .clean,
          headline: "未发现可清理垃圾",
          detail: "系统缓存、开发缓存、Xcode、AI 缓存与应用残留均保持整洁。",
          targetSection: "deep_cleanup"
        ),
        SmartCareCard(
          dimension: .protect,
          status: .clean,
          headline: "未发现恶意软件威胁",
          detail: "已查杀 128 个文件；规则库 v20260401（7 条规则）；隔离区 0 项。",
          targetSection: "protection"
        ),
        SmartCareCard(
          dimension: .speedUp,
          status: .clean,
          headline: "系统维护状态良好",
          detail: "可用内存 12.88 GB / 34.36 GB；近期已执行系统维护例程。",
          targetSection: "performance"
        ),
        SmartCareCard(
          dimension: .update,
          status: .clean,
          headline: "全部软件已是最新",
          detail: "当前未检测到待更新软件包。",
          targetSection: "software"
        ),
        SmartCareCard(
          dimension: .declutter,
          status: .clean,
          headline: "未发现重复与陈旧杂乱文件",
          detail: "重复文件、旧安装包、大文件与休眠项目均未发现冗余。",
          targetSection: "clutter"
        ),
      ],
      healthScore: Self.emptyHealthScore,
      totalReclaimableBytes: 0,
      safeReclaimableBytes: 0,
      totalIssueCount: 0,
      safeActionableItemIDs: [],
      cleanupReport: Self.emptyCleanupReport,
      recommendations: [
        SmartCareRecommendation(
          id: "rec:healthy",
          priority: .low,
          title: "Mac 当前状态良好",
          detail: "磁盘余量充足且未发现急需处理的冗余与更新。",
          targetSection: "my_activity"
        )
      ],
      scannedAtEpochSecs: 1_766_550_000,
      durationMs: 85
    )
  }

  /// 模拟执行智能养护五维编排扫描并分阶段回传统一进度事件。
  public func runSmartCareScan(
    operationID: String?,
    preferences: SmartCarePreferences?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SmartCareReport {
    let (storedPrefs, storedBase) = stateLock.withLock {
      (mockSmartCarePreferences, mockSmartCareReport)
    }
    let prefs = preferences ?? storedPrefs
    let base = storedBase ?? Self.sampleSmartCareReport

    onProgress?(
      ScanProgressEvent(
        stage: "starting",
        message: "正在初始化智能养护五维扫描…",
        completedSteps: 0,
        totalSteps: 5,
        discoveredCount: 0
      )
    )
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(smartCareSimulatedDelayMs))
    }
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }
    onProgress?(
      ScanProgressEvent(
        stage: "clean_and_declutter",
        message: "正在统一扫描系统缓存、开发垃圾与杂乱文件…",
        completedSteps: 2,
        totalSteps: 5,
        discoveredCount: base.totalIssueCount
      )
    )
    onProgress?(
      ScanProgressEvent(
        stage: "scoring",
        message: "正在综合计算 Mac 健康评分与智能建议…",
        completedSteps: 4,
        totalSteps: 5,
        discoveredCount: base.totalIssueCount
      )
    )

    let rebuilt = Self.applySmartCarePreferences(prefs, to: base)
    stateLock.withLock {
      mockSmartCareReport = rebuilt
      mockHealthScore = rebuilt.healthScore
    }

    onProgress?(
      ScanProgressEvent(
        stage: "completed",
        message: "智能养护体检完成，健康评分 \(rebuilt.healthScore.score) 分",
        completedSteps: 5,
        totalSteps: 5,
        discoveredCount: rebuilt.totalIssueCount
      )
    )
    return rebuilt
  }

  /// 按启用的智能养护维度偏好过滤卡片、汇总统计与安全一键清理编号集合。
  private static func applySmartCarePreferences(
    _ prefs: SmartCarePreferences,
    to base: SmartCareReport
  ) -> SmartCareReport {
    let adjustedCards = base.cards.map { card -> SmartCareCard in
      let isEnabled: Bool
      switch card.dimension {
      case .clean: isEnabled = prefs.includeCleanup
      case .protect: isEnabled = prefs.includeProtection
      case .speedUp: isEnabled = prefs.includePerformance
      case .update: isEnabled = prefs.includeUpdates
      case .declutter: isEnabled = prefs.includeClutter
      }
      if isEnabled { return card }
      return SmartCareCard(
        dimension: card.dimension,
        status: .skipped,
        headline: "已跳过",
        detail: "已在 Smart Care 设置中关闭该维度扫描。",
        targetSection: card.targetSection
      )
    }

    let itemsByID = Dictionary(
      uniqueKeysWithValues: (base.cleanupReport?.items ?? []).map { ($0.id, $0) }
    )
    let filteredSafeIDs = base.safeActionableItemIDs.filter { id in
      guard let item = itemsByID[id] else {
        return prefs.includeCleanup && prefs.includeClutter
      }
      return item.category.isDeclutterCategory ? prefs.includeClutter : prefs.includeCleanup
    }

    return SmartCareReport(
      cards: adjustedCards,
      healthScore: base.healthScore,
      totalReclaimableBytes: adjustedCards.reduce(0) { $0 &+ $1.reclaimableBytes },
      safeReclaimableBytes: adjustedCards.reduce(0) { $0 &+ $1.safeReclaimableBytes },
      totalIssueCount: adjustedCards.reduce(0) { $0 &+ $1.issueCount },
      safeActionableItemIDs: filteredSafeIDs,
      cleanupReport: base.cleanupReport,
      recommendations: base.recommendations,
      scannedAtEpochSecs: Int64(Date().timeIntervalSince1970),
      durationMs: base.durationMs
    )
  }

  /// 返回内存模拟引擎中保存的最近一次智能养护报告。
  public func lastSmartCareReport() throws -> SmartCareReport? {
    stateLock.withLock { mockSmartCareReport }
  }

  /// 返回内存模拟引擎当前的 Mac 健康评分。
  public func macHealthScore() throws -> MacHealthScore {
    stateLock.withLock { mockHealthScore }
  }
}
