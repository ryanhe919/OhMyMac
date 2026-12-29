// 回归验证智能养护缓存安全项、合并实时维度刷新、离线裁剪精确指标、跨模块事件与活动模块筛选。

import Foundation
import OhMyMacCore
import Synchronization
import Testing

@testable import FeatureSmartCare

/// 覆盖智能养护 Wave 2-A 业务修复与性能缓存不变量的回归单元测试套件。
@MainActor
@Suite("Unit: FeatureSmartCare Wave 2 Regressions")
struct SmartCareStoreWave2RegressionTests {
  /// 构造单条常规路径清理测试条目。
  private func makeSafeItem(
    id: String,
    category: CleanupCategory,
    path: String,
    sizeBytes: UInt64
  ) -> CleanupItem {
    CleanupItem(
      id: id,
      category: category,
      subcategory: "Test",
      title: "Item \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: sizeBytes,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Test fixture"
    )
  }

  /// 构造单条非安全或命令行清理测试条目。
  private func makeNonSafeItem(
    id: String,
    category: CleanupCategory,
    path: String,
    sizeBytes: UInt64,
    risk: CleanupRiskLevel,
    action: CleanupActionKind
  ) -> CleanupItem {
    CleanupItem(
      id: id,
      category: category,
      subcategory: "Test",
      title: "Item \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: sizeBytes,
      risk: risk,
      action: action,
      recommendedSelected: false,
      reason: "Test non-safe fixture"
    )
  }

  /// 构建包含安全项、待复核项与 CLI 项及多条建议的离线回退裁剪测试报告。
  private func makeFallbackPruneFixtureReport() -> (
    report: SmartCareReport,
    safeClean: CleanupItem,
    reviewClean: CleanupItem,
    cliDocker: CleanupItem,
    safeDeclutter: CleanupItem
  ) {
    let safeClean = makeSafeItem(
      id: "clean:safe",
      category: .systemAndAppCaches,
      path: "/private/tmp/safe-cache",
      sizeBytes: 100_000_000
    )
    let reviewClean = makeNonSafeItem(
      id: "clean:review",
      category: .devToolCaches,
      path: "/private/tmp/review-cache",
      sizeBytes: 500_000_000,
      risk: .reviewRequired,
      action: .moveToTrash
    )
    let cliDocker = makeNonSafeItem(
      id: "clean:docker",
      category: .dockerSlimming,
      path: "docker://image/old",
      sizeBytes: 300_000_000,
      risk: .safe,
      action: .dockerImageRemove
    )
    let safeDeclutter = makeSafeItem(
      id: "declutter:dup",
      category: .duplicateFiles,
      path: "/private/tmp/dup-copy.pdf",
      sizeBytes: 200_000_000
    )
    let cleanupReport = MockOhMyMacEngine.makeReport(
      items: [safeClean, reviewClean, cliDocker, safeDeclutter],
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )
    let cards = [
      SmartCareCard(
        dimension: .clean,
        status: .actionable,
        headline: "900 MB",
        detail: "Stale initial detail for 3 items",
        reclaimableBytes: 900_000_000,
        safeReclaimableBytes: 100_000_000,
        issueCount: 3,
        safeItemCount: 1,
        targetSection: "deep_cleanup"
      ),
      SmartCareCard(
        dimension: .declutter,
        status: .actionable,
        headline: "200 MB",
        detail: "Stale declutter detail",
        reclaimableBytes: 200_000_000,
        safeReclaimableBytes: 200_000_000,
        issueCount: 1,
        safeItemCount: 1,
        targetSection: "clutter"
      ),
      SmartCareCard(
        dimension: .update,
        status: .actionable,
        headline: "2 updates",
        detail: "2 outdated apps",
        issueCount: 2,
        targetSection: "software"
      ),
    ]
    let report = SmartCareReport(
      cards: cards,
      healthScore: MockOhMyMacEngine.sampleHealthScore,
      totalReclaimableBytes: 1_100_000_000,
      safeReclaimableBytes: 300_000_000,
      totalIssueCount: 6,
      safeActionableItemIDs: [safeClean.id, safeDeclutter.id],
      cleanupReport: cleanupReport,
      recommendations: makeFallbackPruneRecommendations()
    )
    return (report, safeClean, reviewClean, cliDocker, safeDeclutter)
  }

  /// 构建离线回退裁剪测试报告使用的初始智能养护建议列表。
  private func makeFallbackPruneRecommendations() -> [SmartCareRecommendation] {
    [
      SmartCareRecommendation(
        id: "rec:safe_cleanup",
        priority: .high,
        title: "Safe clean 300 MB",
        detail: "Safe cleanup hint",
        targetSection: "smart_care"
      ),
      SmartCareRecommendation(
        id: "rec:declutter_files",
        priority: .medium,
        title: "1 declutter item",
        detail: "Declutter hint",
        targetSection: "clutter"
      ),
      SmartCareRecommendation(
        id: "rec:software_updates",
        priority: .medium,
        title: "2 software updates",
        detail: "Update hint",
        targetSection: "software"
      ),
    ]
  }

  /// 构建包含云盘文件、系统清理与杂乱整理项的跨模块总线测试报告。
  private func makeBusSyncFixtureReport() -> (
    report: SmartCareReport,
    cloudItem: CleanupItem,
    cleanItem: CleanupItem,
    clutterItem: CleanupItem
  ) {
    let cloudItem = makeSafeItem(
      id: "clean:cloud",
      category: .systemAndAppCaches,
      path: "/var/tmp/icloud-file.bin",
      sizeBytes: 25_000_000
    )
    let cleanItem = makeSafeItem(
      id: "clean:app",
      category: .devToolCaches,
      path: "/private/tmp/dev-cache",
      sizeBytes: 30_000_000
    )
    let clutterItem = makeSafeItem(
      id: "clutter:dup",
      category: .duplicateFiles,
      path: "/private/tmp/dup.dmg",
      sizeBytes: 40_000_000
    )
    let cleanupReport = MockOhMyMacEngine.makeReport(
      items: [cloudItem, cleanItem, clutterItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let report = SmartCareReport(
      cards: [
        SmartCareCard(
          dimension: .clean,
          status: .actionable,
          headline: "55 MB",
          detail: "2 items",
          reclaimableBytes: 55_000_000,
          safeReclaimableBytes: 55_000_000,
          issueCount: 2,
          safeItemCount: 2,
          targetSection: "deep_cleanup"
        ),
        SmartCareCard(
          dimension: .declutter,
          status: .actionable,
          headline: "40 MB",
          detail: "1 item",
          reclaimableBytes: 40_000_000,
          safeReclaimableBytes: 40_000_000,
          issueCount: 1,
          safeItemCount: 1,
          targetSection: "clutter"
        ),
      ],
      healthScore: MacHealthScore(score: 80, grade: .good),
      totalReclaimableBytes: 95_000_000,
      safeReclaimableBytes: 95_000_000,
      totalIssueCount: 3,
      safeActionableItemIDs: [cloudItem.id, cleanItem.id, clutterItem.id],
      cleanupReport: cleanupReport,
      recommendations: []
    )
    return (report, cloudItem, cleanItem, clutterItem)
  }

  /// 验证安全可执行条目与总字节在报告变更时物化缓存，多次读取和一键执行零重复 FFI 校验。
  @Test(
    "Cached safeExecutableItems avoids synchronous FFI on view reads and redundant execution checks"
  )
  func cachedSafeExecutableItemsEliminatesRepeatedValidation() async {
    let safeA = makeSafeItem(
      id: "safe:a",
      category: .systemAndAppCaches,
      path: "/private/tmp/cache-a",
      sizeBytes: 10_000_000
    )
    let safeB = makeSafeItem(
      id: "safe:b",
      category: .devToolCaches,
      path: "/private/tmp/cache-b",
      sizeBytes: 20_000_000
    )
    let blocked = makeSafeItem(
      id: "safe:blocked",
      category: .systemAndAppCaches,
      path: "/System/Library/Blocked",
      sizeBytes: 5_000_000
    )
    let review = makeNonSafeItem(
      id: "review:large",
      category: .largeOldFiles,
      path: "/private/tmp/large.iso",
      sizeBytes: 500_000_000,
      risk: .reviewRequired,
      action: .moveToTrash
    )
    let cleanupReport = MockOhMyMacEngine.makeReport(
      items: [safeA, safeB, blocked, review],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let initialReport = SmartCareReport(
      cards: MockOhMyMacEngine.sampleSmartCareReport.cards,
      healthScore: MockOhMyMacEngine.sampleHealthScore,
      totalReclaimableBytes: 535_000_000,
      safeReclaimableBytes: 30_000_000,
      totalIssueCount: 4,
      safeActionableItemIDs: [safeA.id, safeB.id, blocked.id, review.id],
      cleanupReport: cleanupReport,
      recommendations: []
    )
    let spy = SpySmartCareEngine(blockedPaths: [blocked.targetPath])
    let validateCountAtExecution = Mutex<[Int]>([])
    let store = SmartCareStore(
      engine: spy,
      initialReport: initialReport,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { path, _ in
        validateCountAtExecution.withLock { $0.append(spy.validateCalls.count) }
        return URL(fileURLWithPath: path)
      }
    )

    #expect(spy.validateCalls.count == 3)
    #expect(store.cachedSafeExecutableItems.map(\.id) == [safeA.id, safeB.id])
    #expect(store.cachedSafeExecutableBytes == 30_000_000)

    for _ in 0..<50 {
      #expect(store.safeExecutableItems.count == 2)
      #expect(store.safeExecutableBytes == 30_000_000)
    }
    #expect(spy.validateCalls.count == 3)

    let summary = await store.executeSafeCleanup()
    #expect(summary.succeededCount == 2)
    #expect(summary.skippedUnsafeCount == 2)
    #expect(validateCountAtExecution.withLock { $0 } == [3, 3])
    #expect(store.safeExecutableItems.isEmpty)
    #expect(store.safeExecutableBytes == 0)

    let countAfterPrune = spy.validateCalls.count
    for _ in 0..<50 {
      #expect(store.safeExecutableItems.isEmpty)
      #expect(store.safeExecutableBytes == 0)
    }
    #expect(spy.validateCalls.count == countAfterPrune)
  }

  /// 验证并发或背靠背实时维度刷新事件合并累积过期缓存失效与已解决更新数，取消任务绝不丢失计数。
  @Test(
    "Coalesced refreshLiveDimensionsInBackground preserves invalidateOutdated and resolvedUpdates across cancellations"
  )
  func coalescedLiveDimensionSyncNeverDropsUpdatesOrInvalidations() async {
    let spy = SpySmartCareEngine(liveSyncDelayMs: 30)
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: spy,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      autoLoadPersisted: false,
      mutationBus: bus
    )

    bus.publish(
      .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 2))
    bus.publish(.maintenanceCompleted(source: .performance))
    try? await Task.sleep(for: .milliseconds(80))

    #expect(
      spy.liveSyncCalls.last
        == SpySmartCareEngine.LiveSyncCall(invalidateOutdatedCache: true, resolvedUpdateCount: 2)
    )

    bus.publish(
      .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 1))
    try? await Task.sleep(for: .milliseconds(10))
    bus.publish(
      .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 3))
    try? await Task.sleep(for: .milliseconds(90))

    #expect(
      spy.liveSyncCalls.last
        == SpySmartCareEngine.LiveSyncCall(invalidateOutdatedCache: true, resolvedUpdateCount: 4)
    )
    _ = store
  }

  /// 验证 applyLocalFallbackPrune 仅从安全指标扣除安全项、重建分类统计并清理过期卡片文案与建议。
  @Test(
    "applyLocalFallbackPrune preserves safe metrics for non-safe removals and rebuilds summaries, details, and recommendations"
  )
  func fallbackPruneSeparatesSafeMetricsAndRebuildsSummariesAndRecs() throws {
    let fixture = makeFallbackPruneFixtureReport()
    let store = SmartCareStore(
      engine: SpySmartCareEngine(),
      initialReport: fixture.report,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus()
    )

    store.applyLocalFallbackPrune(
      current: fixture.report,
      succeededIDs: [fixture.reviewClean.id, fixture.cliDocker.id],
      updatedScore: MockOhMyMacEngine.sampleHealthScore
    )
    let afterNonSafe = try #require(store.report)
    let updatedClean = try #require(afterNonSafe.cards.first { $0.dimension == .clean })
    #expect(updatedClean.reclaimableBytes == 100_000_000)
    #expect(updatedClean.issueCount == 1)
    #expect(updatedClean.safeReclaimableBytes == 100_000_000)
    #expect(updatedClean.safeItemCount == 1)
    #expect(updatedClean.detail != "Stale initial detail for 3 items")

    let dockerSummary = afterNonSafe.cleanupReport?.categorySummaries.first {
      $0.category == .dockerSlimming
    }
    #expect(dockerSummary?.itemCount == 0)
    #expect(dockerSummary?.reclaimableBytes == 0)

    store.applyLocalFallbackPrune(
      current: afterNonSafe,
      succeededIDs: [fixture.safeClean.id, fixture.safeDeclutter.id],
      updatedScore: MockOhMyMacEngine.sampleHealthScore
    )
    let afterAll = try #require(store.report)
    let clearedClean = try #require(afterAll.cards.first { $0.dimension == .clean })
    let clearedDeclutter = try #require(afterAll.cards.first { $0.dimension == .declutter })
    #expect(clearedClean.status == .clean)
    #expect(clearedClean.detail == L10n.tr("smartCare.card.noIssues"))
    #expect(clearedDeclutter.status == .clean)
    #expect(clearedDeclutter.detail == L10n.tr("smartCare.card.noIssues"))
    #expect(afterAll.recommendations.map(\.id) == ["rec:software_updates"])
  }

  /// 验证 cloudFilesEvicted、按作用域过滤的 ignoreRulesUpdated 与 activityRecorded 健康评分刷新。
  @Test(
    "Bus handles cloudFilesEvicted, scoped ignoreRulesUpdated, and activityRecorded healthScore refresh"
  )
  func busHandlesCloudEvictionScopedIgnoresAndActivityHealthScoreRefresh() async {
    let fixture = makeBusSyncFixtureReport()
    let spy = SpySmartCareEngine(
      cachedReport: nil,
      healthScore: MacHealthScore(score: 96, grade: .excellent)
    )
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: spy,
      initialReport: fixture.report,
      autoLoadPersisted: false,
      mutationBus: bus
    )

    bus.publish(.cloudFilesEvicted(paths: ["/private/var/tmp/icloud-file.bin"]))
    let remainingAfterCloud = store.report?.cleanupReport?.items.map(\.id) ?? []
    #expect(!remainingAfterCloud.contains(fixture.cloudItem.id))
    #expect(remainingAfterCloud.contains(fixture.cleanItem.id))

    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .protection,
        addedTargets: [fixture.cleanItem.targetPath],
        removedTargets: []
      )
    )
    #expect(
      store.report?.cleanupReport?.items.contains(where: { $0.id == fixture.cleanItem.id }) == true
    )
    #expect(spy.liveSyncCalls.isEmpty)

    bus.publish(
      .ignoreRulesUpdated(
        source: .clutter,
        scope: .clutter,
        addedTargets: [fixture.cleanItem.targetPath, fixture.clutterItem.targetPath],
        removedTargets: []
      )
    )
    #expect(
      store.report?.cleanupReport?.items.contains(where: { $0.id == fixture.cleanItem.id }) == true
    )
    #expect(
      store.report?.cleanupReport?.items.contains(where: { $0.id == fixture.clutterItem.id })
        == false
    )

    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .applications,
        addedTargets: ["com.example.ignored"],
        removedTargets: []
      )
    )
    try? await Task.sleep(for: .milliseconds(25))
    #expect(
      spy.liveSyncCalls.last
        == SpySmartCareEngine.LiveSyncCall(invalidateOutdatedCache: true, resolvedUpdateCount: 0)
    )

    let callsBeforeSettings = spy.healthScoreCallCount
    bus.publish(.activityRecorded(source: .settings))
    #expect(spy.healthScoreCallCount == callsBeforeSettings)

    for source: WorkspaceMutationSource in [
      .deepCleanup, .clutter, .spaceLens, .shredder, .menuBar, .cloud, .software,
    ] {
      let before = spy.healthScoreCallCount
      bus.publish(.activityRecorded(source: source))
      #expect(spy.healthScoreCallCount == before + 1)
    }
    #expect(store.healthScore.score == 96)
  }

  /// 验证 ActivityModuleFilter 完整覆盖 Space Lens、Cloud 与 Email 及全部模块并可正确筛选历史记录。
  @Test(
    "ActivityModuleFilter includes spaceLens, cloud, and email and filters My Activity accurately")
  func activityModuleFilterCoversSpaceLensCloudAndEmail() {
    let allFilters = ActivityModuleFilter.allCases
    #expect(allFilters.contains(.module(.spaceLens)))
    #expect(allFilters.contains(.module(.cloud)))
    #expect(allFilters.contains(.module(.email)))

    let coveredModules = Set(allFilters.compactMap(\.activityModule))
    #expect(coveredModules == Set(ActivityModule.allCases))
    #expect(
      ActivityModuleFilter.module(.spaceLens).displayName == L10n.tr("activity.module.spaceLens")
    )
    #expect(ActivityModuleFilter.module(.cloud).displayName == L10n.tr("activity.module.cloud"))
    #expect(ActivityModuleFilter.module(.email).displayName == L10n.tr("activity.module.email"))

    let events = [
      ActivityEvent(id: "e:space", module: .spaceLens, action: "delete", title: "Space Lens"),
      ActivityEvent(id: "e:cloud", module: .cloud, action: "evict", title: "Cloud Evict"),
      ActivityEvent(id: "e:email", module: .email, action: "archive", title: "Mail Archive"),
    ]
    let store = SmartCareStore(
      engine: SpySmartCareEngine(),
      initialReport: nil,
      initialActivities: events,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus()
    )

    store.selectedActivityFilter = .module(.spaceLens)
    #expect(store.filteredActivities.map(\.id) == ["e:space"])
    store.selectedActivityFilter = .module(.cloud)
    #expect(store.filteredActivities.map(\.id) == ["e:cloud"])
    store.selectedActivityFilter = .module(.email)
    #expect(store.filteredActivities.map(\.id) == ["e:email"])
  }
}
