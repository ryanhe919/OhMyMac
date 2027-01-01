// 补充覆盖智能养护跨模块总线同步、忙碌期事件延迟补刷、按卷废纸篓裁剪与实时维度重排测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSmartCare

/// 覆盖智能养护跨模块总线同步、忙碌期事件延迟补刷、按卷废纸篓裁剪与实时任务重排的测试套件。
@MainActor
@Suite("Unit: FeatureSmartCare Sync Deep Coverage")
struct SmartCareSyncCoverageTests {
  /// 构造包含普通清理项、杂乱项与双卷废纸篓项的同步测试报告。
  private func makeSyncFixtureReport() -> (
    report: SmartCareReport,
    cleanItem: CleanupItem,
    clutterItem: CleanupItem,
    startupTrash: CleanupItem,
    usbTrash: CleanupItem
  ) {
    let cleanItem = CleanupItem(
      id: "clean:cache",
      category: .devToolCaches,
      subcategory: "Cache",
      title: "Dev Cache",
      targetPath: "/private/tmp/sc-dev-cache",
      resourceID: "/private/tmp/sc-dev-cache",
      sizeBytes: 30_000_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Test cache"
    )
    let clutterItem = CleanupItem(
      id: "clutter:dup",
      category: .duplicateFiles,
      subcategory: "Dup",
      title: "Dup File",
      targetPath: "/private/tmp/sc-dup.zip",
      resourceID: "/private/tmp/sc-dup.zip",
      sizeBytes: 40_000_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Test dup"
    )
    let startupTrash = CleanupItem(
      id: "trash:startup",
      category: .systemAndAppCaches,
      subcategory: "Trash",
      title: "Startup Trash",
      targetPath: "/Users/test/.Trash",
      resourceID: "/Users/test/.Trash",
      sizeBytes: 50_000_000,
      risk: .reviewRequired,
      action: .emptyTrashVolume,
      recommendedSelected: false,
      reason: "Trash volume"
    )
    let usbTrash = CleanupItem(
      id: "trash:usb",
      category: .systemAndAppCaches,
      subcategory: "Trash",
      title: "USB Trash",
      targetPath: "/Volumes/USB/.Trashes/501",
      resourceID: "/Volumes/USB/.Trashes/501",
      sizeBytes: 60_000_000,
      risk: .reviewRequired,
      action: .emptyTrashVolume,
      recommendedSelected: false,
      reason: "USB trash volume"
    )
    let cleanupReport = MockOhMyMacEngine.makeReport(
      items: [cleanItem, clutterItem, startupTrash, usbTrash],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let report = SmartCareReport(
      cards: [
        SmartCareCard(
          dimension: .clean,
          status: .actionable,
          headline: "140 MB",
          detail: "3 items",
          reclaimableBytes: 140_000_000,
          safeReclaimableBytes: 30_000_000,
          issueCount: 3,
          safeItemCount: 1,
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
      healthScore: MacHealthScore(score: 78, grade: .fair),
      totalReclaimableBytes: 180_000_000,
      safeReclaimableBytes: 70_000_000,
      totalIssueCount: 4,
      safeActionableItemIDs: [cleanItem.id, clutterItem.id],
      cleanupReport: cleanupReport,
      recommendations: []
    )
    return (report, cleanItem, clutterItem, startupTrash, usbTrash)
  }

  /// 验证外部按卷与全卷废纸篓清倒事件精确裁剪离线报告，自源事件被忽略，空报告时仍同步健康分。
  @Test(
    "trashEmptied prunes matching volumes, ignores self-source, and updates score on nil report"
  )
  func trashEmptiedSyncPerVolumeAllAndNilReport() {
    let fixture = makeSyncFixtureReport()
    let engine = GatedSmartCareSyncEngine(
      cachedReport: nil,
      healthScore: MacHealthScore(score: 91, grade: .excellent)
    )
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: engine,
      initialReport: fixture.report,
      autoLoadPersisted: false,
      mutationBus: bus
    )

    bus.publish(.trashEmptied(source: .smartCare, volumePaths: []))
    #expect(store.report?.cleanupReport?.items.count == 4)

    bus.publish(.trashEmptied(source: .menuBar, volumePaths: ["/Volumes/NonExistent/.Trashes/501"]))
    #expect(store.report?.cleanupReport?.items.count == 4)
    #expect(store.healthScore.score == 91)

    bus.publish(.trashEmptied(source: .menuBar, volumePaths: [fixture.usbTrash.targetPath]))
    let afterUsb = store.report?.cleanupReport?.items.map(\.id) ?? []
    #expect(!afterUsb.contains(fixture.usbTrash.id))
    #expect(afterUsb.contains(fixture.startupTrash.id))

    bus.publish(.trashEmptied(source: .deepCleanup, volumePaths: []))
    let afterAllTrash = store.report?.cleanupReport?.items.map(\.id) ?? []
    #expect(!afterAllTrash.contains(fixture.startupTrash.id))
    #expect(afterAllTrash == [fixture.cleanItem.id, fixture.clutterItem.id])

    let freshEngineReport = SmartCareReport(
      cards: [],
      healthScore: MacHealthScore(score: 99, grade: .excellent),
      totalReclaimableBytes: 0,
      safeReclaimableBytes: 0,
      totalIssueCount: 0,
      safeActionableItemIDs: [],
      cleanupReport: nil,
      recommendations: []
    )
    engine.setCachedReport(freshEngineReport)
    bus.publish(.trashEmptied(source: .menuBar, volumePaths: []))
    #expect(store.report == freshEngineReport)
    #expect(store.healthScore.score == 99)

    let nilReportEngine = GatedSmartCareSyncEngine(
      cachedReport: nil,
      healthScore: MacHealthScore(score: 94, grade: .excellent)
    )
    let nilBus = WorkspaceMutationBus()
    let nilStore = SmartCareStore(
      engine: nilReportEngine,
      initialReport: nil,
      initialHealthScore: MacHealthScore(score: 70, grade: .fair),
      autoLoadPersisted: false,
      mutationBus: nilBus
    )
    nilBus.publish(.trashEmptied(source: .menuBar, volumePaths: []))
    #expect(nilStore.healthScore.score == 94)
  }

  /// 验证外部删除、旧版 ignoreRulesChanged、softwareChanged 路径删除及后台扫描完成在空闲期的同步链路。
  @Test(
    "Idle bus handles filesRemoved, legacy ignoreRulesChanged, softwareChanged paths, and background scan"
  )
  func idleBusHandlesRemovalLegacyIgnoreSoftwarePathsAndBackgroundScan() async {
    let fixture = makeSyncFixtureReport()
    let engine = GatedSmartCareSyncEngine(
      cachedReport: nil,
      healthScore: MacHealthScore(score: 90, grade: .excellent)
    )
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: engine,
      initialReport: fixture.report,
      autoLoadPersisted: false,
      mutationBus: bus
    )

    bus.publish(
      .filesRemoved(
        source: .smartCare,
        itemIDs: [fixture.cleanItem.id],
        paths: [fixture.cleanItem.targetPath],
        movedToTrash: true
      )
    )
    #expect(store.report?.cleanupReport?.items.count == 4)

    bus.publish(.ignoreRulesChanged(addedTargets: [fixture.clutterItem.targetPath]))
    #expect(
      store.report?.cleanupReport?.items.contains(where: { $0.id == fixture.clutterItem.id })
        == false
    )

    bus.publish(
      .softwareChanged(
        uninstalledBundleIDs: ["com.demo.app"],
        removedPaths: [fixture.cleanItem.targetPath],
        resolvedUpdateCount: 1
      )
    )
    await store.liveDimensionSyncTask?.value
    #expect(
      store.report?.cleanupReport?.items.contains(where: { $0.id == fixture.cleanItem.id }) == false
    )

    let engineSnap = SmartCareReport(
      cards: [],
      healthScore: MacHealthScore(score: 97, grade: .excellent),
      totalReclaimableBytes: 0,
      safeReclaimableBytes: 0,
      totalIssueCount: 0,
      safeActionableItemIDs: [],
      cleanupReport: nil,
      recommendations: []
    )
    engine.setCachedReport(engineSnap)
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(store.report == engineSnap)
    #expect(store.healthScore.score == 97)

    let secondSnap = SmartCareReport(
      cards: [],
      healthScore: MacHealthScore(score: 95, grade: .excellent),
      totalReclaimableBytes: 1_024,
      safeReclaimableBytes: 0,
      totalIssueCount: 1,
      safeActionableItemIDs: [],
      cleanupReport: nil,
      recommendations: []
    )
    engine.setCachedReport(secondSnap)
    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: ["x"],
        paths: ["/private/tmp/x"],
        movedToTrash: true
      )
    )
    #expect(store.report == secondSnap)

    let thirdSnap = SmartCareReport(
      cards: [],
      healthScore: MacHealthScore(score: 93, grade: .excellent),
      totalReclaimableBytes: 2_048,
      safeReclaimableBytes: 0,
      totalIssueCount: 1,
      safeActionableItemIDs: [],
      cleanupReport: nil,
      recommendations: []
    )
    engine.setCachedReport(thirdSnap)
    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .cleanup,
        addedTargets: ["/private/tmp/ignored"],
        removedTargets: []
      )
    )
    #expect(store.report == thirdSnap)
  }

  /// 验证扫描忙碌期到达的外部删除、全局忽略、杂乱忽略、按卷/全卷废纸篓清倒与后台扫描完成全部在补刷时生效。
  @Test(
    "Busy state queues all external mutations and flushPendingExternalMutations applies them cleanly"
  )
  func busyStateQueuesAndFlushesAllExternalMutations() {
    let fixture = makeSyncFixtureReport()
    let engine = GatedSmartCareSyncEngine(
      cachedReport: nil,
      healthScore: MacHealthScore(score: 92, grade: .excellent)
    )
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: engine,
      initialReport: fixture.report,
      initialIsScanning: true,
      autoLoadPersisted: false,
      mutationBus: bus
    )

    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: [],
        paths: [fixture.cleanItem.targetPath],
        movedToTrash: true
      )
    )
    bus.publish(
      .ignoreRulesUpdated(
        source: .clutter,
        scope: .clutter,
        addedTargets: [fixture.clutterItem.targetPath],
        removedTargets: []
      )
    )
    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .cleanup,
        addedTargets: ["/private/tmp/other-ignored"],
        removedTargets: []
      )
    )
    bus.publish(.trashEmptied(source: .menuBar, volumePaths: [fixture.usbTrash.targetPath]))
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(store.report?.cleanupReport?.items.count == 4)

    store.isScanning = false
    store.flushPendingExternalMutations()

    let remainingAfterSpecificTrash = store.report?.cleanupReport?.items.map(\.id) ?? []
    #expect(remainingAfterSpecificTrash == [fixture.startupTrash.id])

    store.isScanning = true
    bus.publish(.trashEmptied(source: .menuBar, volumePaths: []))
    store.isScanning = false
    store.flushPendingExternalMutations()
    #expect(store.report?.cleanupReport?.items.isEmpty == true)
  }

  /// 验证在途实时维度同步遇到 softwareUpdatesSynced 中断重置及扫描忙碌重排时绝不丢失待同步变更。
  @Test("In-flight liveDimensionSync handles softwareUpdatesSynced reset and busy requeue safely")
  func inFlightLiveDimensionSyncResetAndBusyRequeue() async {
    let updatedReport = SmartCareReport(
      cards: [],
      healthScore: MacHealthScore(score: 95, grade: .excellent),
      totalReclaimableBytes: 0,
      safeReclaimableBytes: 0,
      totalIssueCount: 0,
      safeActionableItemIDs: [],
      cleanupReport: nil,
      recommendations: []
    )
    let engine = GatedSmartCareSyncEngine(
      cachedReport: updatedReport,
      healthScore: updatedReport.healthScore,
      liveSyncDelayMs: 60
    )
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      autoLoadPersisted: false,
      mutationBus: bus
    )

    bus.publish(.maintenanceCompleted(source: .performance))
    #expect(store.liveDimensionSyncTask != nil)
    bus.publish(.softwareUpdatesSynced(installedCount: 100, outdatedCount: 0))
    await store.liveDimensionSyncTask?.value
    #expect(store.report == updatedReport)

    let requeueEngine = GatedSmartCareSyncEngine(
      cachedReport: nil,
      healthScore: MacHealthScore(score: 90, grade: .excellent),
      liveSyncDelayMs: 40
    )
    let requeueBus = WorkspaceMutationBus()
    let requeueStore = SmartCareStore(
      engine: requeueEngine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      autoLoadPersisted: false,
      mutationBus: requeueBus
    )

    requeueBus.publish(
      .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 2)
    )
    requeueStore.isScanning = true
    await requeueStore.liveDimensionSyncTask?.value
    #expect(requeueStore.hasPendingLiveDimensionSync)
    #expect(requeueStore.pendingResolvedUpdates == 2)

    requeueEngine.setLiveSyncDelayMs(0)
    requeueEngine.setCachedReport(updatedReport)
    requeueStore.isScanning = false
    requeueStore.flushPendingExternalMutations()
    await requeueStore.liveDimensionSyncTask?.value
    #expect(
      requeueEngine.liveCalls.last
        == GatedSmartCareSyncEngine.LiveCall(invalidateOutdatedCache: true, resolvedUpdateCount: 2)
    )
    #expect(requeueStore.report == updatedReport)
  }

  /// 验证实时维度同步中途引擎返回前切入忙碌态会触发二次重排，以及活动清空成功与错误上报路径。
  @Test("Live sync mid-flight busy transition requeues and clearActivityHistory reports errors")
  func midFlightBusyRequeueAndClearActivityHistory() async {
    let engine = GatedSmartCareSyncEngine(
      cachedReport: nil,
      healthScore: MacHealthScore(score: 88, grade: .good),
      activities: [
        ActivityEvent(id: "a1", module: .smartCare, action: "clean", title: "Clean 1")
      ],
      liveSyncDelayMs: 30
    )
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleSmartCareReport,
      autoLoadPersisted: true,
      mutationBus: bus
    )
    #expect(store.activities.count == 1)

    engine.setOnLiveSyncStart {
      Task { @MainActor in
        store.isExecutingSafeCleanup = true
      }
    }
    bus.publish(.malwareStateChanged(source: .malware, removedPaths: []))
    await store.liveDimensionSyncTask?.value
    #expect(store.hasPendingLiveDimensionSync)

    engine.setOnLiveSyncStart(nil)
    engine.setLiveSyncDelayMs(0)
    store.isExecutingSafeCleanup = false
    store.flushPendingExternalMutations()
    await store.liveDimensionSyncTask?.value
    #expect(!store.hasPendingLiveDimensionSync)

    store.clearActivityHistory()
    #expect(store.activities.isEmpty)
    #expect(store.lastError == nil)

    let failingEngine = GatedSmartCareSyncEngine(clearActivitiesError: "SQLite locked")
    let failingStore = SmartCareStore(
      engine: failingEngine,
      initialReport: nil,
      autoLoadPersisted: false,
      mutationBus: WorkspaceMutationBus()
    )
    failingStore.clearActivityHistory()
    #expect(failingStore.lastError == "SQLite locked")
  }
}
