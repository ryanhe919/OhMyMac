// 回归验证深度清理忽略规则同步、云盘驱逐、按卷清倒、并发补刷、勾选保护与确认弹窗文案。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureCleanup

/// 覆盖深度清理忽略同步、总线事件与勾选护栏的 Wave 2-A 回归单元测试套件。
@MainActor
@Suite("Unit: FeatureCleanup Wave 2 Sync & Selection Regressions")
struct CleanupStoreWave2RegressionTests {
  /// 构造单条常规路径清理测试条目。
  private func makeCacheItem(
    id: String,
    path: String,
    category: CleanupCategory = .devToolCaches,
    risk: CleanupRiskLevel = .safe,
    recommendedSelected: Bool = true
  ) -> CleanupItem {
    CleanupItem(
      id: id,
      category: category,
      subcategory: "Test",
      title: "Item \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: 1_000_000,
      risk: risk,
      action: .moveToTrash,
      recommendedSelected: recommendedSelected,
      reason: "Test fixture"
    )
  }

  /// 构造单卷废纸篓清倒测试条目。
  private func makeTrashVolumeItem(id: String, path: String) -> CleanupItem {
    CleanupItem(
      id: id,
      category: .systemAndAppCaches,
      subcategory: "Trash",
      title: "Trash \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: 1_000_000,
      risk: .reviewRequired,
      action: .emptyTrashVolume,
      recommendedSelected: false,
      reason: "Test trash"
    )
  }

  /// 构造属于指定旧安装包分组的测试条目。
  private func makeInstallerItem(
    id: String,
    path: String,
    groupID: String,
    isPrimary: Bool
  ) -> CleanupItem {
    CleanupItem(
      id: id,
      category: .oldInstallers,
      subcategory: "Installer",
      title: "Item \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: 1_000_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: !isPrimary,
      reason: "Test installer",
      groupID: groupID,
      isGroupPrimary: isPrimary
    )
  }

  /// 验证 saveConfig 与 resetDefaultConfig 精准计算忽略差异、裁剪本地报告并广播 ignoreRulesUpdated。
  @Test("saveConfig and resetDefaultConfig prune added ignores and publish ignoreRulesUpdated diff")
  func saveConfigAndResetPublishIgnoreDiffAndPruneLocalReport() {
    let addedItem = makeCacheItem(id: "cache:added", path: "/Users/test/.cache/added")
    let keptItem = makeCacheItem(id: "cache:kept", path: "/Users/test/.cache/kept")
    let report = MockOhMyMacEngine.makeReport(
      items: [addedItem, keptItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    var initialConfig = CleanupConfig()
    initialConfig.ignoredPaths = ["/Users/test/.cache/existing"]
    let engine = StubCleanupEngine(config: initialConfig)
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(engine: engine, initialReport: report, mutationBus: bus)

    var receivedEvents: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { event in
      receivedEvents.append(event)
    }

    var nextConfig = store.config
    nextConfig.ignoredPaths = ["/Users/test/.cache/added"]
    store.saveConfig(nextConfig)

    #expect(store.allItems.map(\.id) == [keptItem.id])
    #expect(receivedEvents.count == 1)
    #expect(
      receivedEvents[0]
        == .ignoreRulesUpdated(
          source: .deepCleanup,
          scope: .cleanup,
          addedTargets: ["/Users/test/.cache/added"],
          removedTargets: ["/Users/test/.cache/existing"]
        )
    )

    var thresholdOnly = store.config
    thresholdOnly.staleProjectDays = 90
    store.saveConfig(thresholdOnly)
    #expect(receivedEvents.count == 1)

    store.resetDefaultConfig()
    #expect(receivedEvents.count == 2)
    #expect(
      receivedEvents[1]
        == .ignoreRulesUpdated(
          source: .deepCleanup,
          scope: .cleanup,
          addedTargets: [],
          removedTargets: ["/Users/test/.cache/added"]
        )
    )
  }

  /// 验证 ignoreItem 广播带来源与作用域的 ignoreRulesUpdated 且不发生自我重入刷新。
  @Test("ignoreItem publishes ignoreRulesUpdated without self-reentry config reload")
  func ignoreItemPublishesScopedEventWithoutSelfReentry() {
    let target = makeCacheItem(id: "cache:target", path: "/Users/test/.cache/target")
    let report = MockOhMyMacEngine.makeReport(
      items: [target],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let engine = StubCleanupEngine()
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(engine: engine, initialReport: report, mutationBus: bus)
    engine.resetCallCounters()

    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    store.ignoreItem(target)

    #expect(store.allItems.isEmpty)
    #expect(engine.cleanupConfigCallCount == 0)
    #expect(
      events == [
        .ignoreRulesUpdated(
          source: .deepCleanup,
          scope: .cleanup,
          addedTargets: [target.targetPath],
          removedTargets: []
        )
      ]
    )
  }

  /// 验证外部删除、按作用域忽略更新与规则删除均能保持 config 与报告同步且不误裁剪无关作用域。
  @Test("Bus subscriber syncs config on rule removal and respects ignore scope")
  func busSubscriberSyncsConfigOnRuleDeletionAndRespectsScope() {
    let globalTarget = makeCacheItem(id: "cache:global", path: "/Users/test/.cache/global")
    let appTarget = makeCacheItem(id: "cache:app", path: "/Users/test/.cache/app")
    let report = MockOhMyMacEngine.makeReport(
      items: [globalTarget, appTarget],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    var cfg = CleanupConfig()
    cfg.ignoredPaths = ["/Users/test/.cache/deleted-rule"]
    let engine = StubCleanupEngine(config: cfg)
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(engine: engine, initialReport: report, mutationBus: bus)
    engine.resetCallCounters()

    engine.setExternalConfig(CleanupConfig())
    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .cleanup,
        addedTargets: [],
        removedTargets: ["/Users/test/.cache/deleted-rule"]
      )
    )
    #expect(store.config.ignoredPaths.isEmpty)
    #expect(engine.cleanupConfigCallCount == 1)

    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .applications,
        addedTargets: [appTarget.targetPath],
        removedTargets: []
      )
    )
    #expect(engine.cleanupConfigCallCount == 1)
    #expect(store.allItems.count == 2)

    var updatedGlobal = CleanupConfig()
    updatedGlobal.ignoredPaths = [globalTarget.targetPath]
    engine.setExternalConfig(updatedGlobal)
    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .global,
        addedTargets: [globalTarget.targetPath],
        removedTargets: []
      )
    )
    #expect(store.config.ignoredPaths == [globalTarget.targetPath])
    #expect(store.allItems.map(\.id) == [appTarget.id])
  }

  /// 验证 cloudFilesEvicted 与按卷 trashEmptied 精确裁剪匹配条目而不误清其他卷废纸篓。
  @Test("cloudFilesEvicted and per-volume trashEmptied prune only matching entries")
  func cloudEvictionAndPerVolumeTrashEmptyPruneAccurately() {
    let cloudItem = makeCacheItem(id: "cloud:doc", path: "/var/tmp/icloud-doc.pdf")
    let localItem = makeCacheItem(id: "local:doc", path: "/Users/test/Documents/local.pdf")
    let startupTrash = makeTrashVolumeItem(id: "trash:startup", path: "/Users/test/.Trash")
    let usbTrash = makeTrashVolumeItem(id: "trash:usb", path: "/Volumes/USB/.Trashes/501")
    let report = MockOhMyMacEngine.makeReport(
      items: [cloudItem, localItem, startupTrash, usbTrash],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(engine: StubCleanupEngine(), initialReport: report, mutationBus: bus)

    bus.publish(.cloudFilesEvicted(paths: ["/private/var/tmp/icloud-doc.pdf"]))
    #expect(!store.allItems.contains(where: { $0.id == cloudItem.id }))
    #expect(store.allItems.contains(where: { $0.id == localItem.id }))

    bus.publish(.trashEmptied(source: .menuBar, volumePaths: ["/Volumes/USB/.Trashes/501"]))
    #expect(!store.allItems.contains(where: { $0.id == usbTrash.id }))
    #expect(store.allItems.contains(where: { $0.id == startupTrash.id }))

    bus.publish(.trashEmptied(source: .menuBar, volumePaths: []))
    #expect(!store.allItems.contains(where: { $0.id == startupTrash.id }))
    #expect(store.allItems.map(\.id) == [localItem.id])
  }

  /// 验证扫描忙碌期间到达的忽略、删除、云驱逐与按卷清倒事件不会静默丢失并在扫描完成后立即补刷。
  @Test("Events arriving during active scan are retained and flushed once scan completes")
  func busyStateDoesNotDropExternalEvents() async {
    let midRemoved = makeCacheItem(id: "mid:removed", path: "/Users/test/.cache/mid-removed")
    let midCloud = makeCacheItem(id: "mid:cloud", path: "/var/tmp/mid-cloud.bin")
    let midIgnored = makeCacheItem(id: "mid:ignored", path: "/Users/test/.cache/mid-ignored")
    let usbTrash = makeTrashVolumeItem(id: "mid:usb-trash", path: "/Volumes/USB/.Trashes/501")
    let survivor = makeCacheItem(id: "mid:survivor", path: "/Users/test/.cache/survivor")
    let nextReport = MockOhMyMacEngine.makeReport(
      items: [midRemoved, midCloud, midIgnored, usbTrash, survivor],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let bus = WorkspaceMutationBus()
    let engine = StubCleanupEngine(nextScanReport: nextReport, scanDelayMs: 50)
    let store = CleanupStore(engine: engine, initialReport: nil, mutationBus: bus)

    let scanTask = Task { await store.scan() }
    try? await Task.sleep(for: .milliseconds(15))
    #expect(store.isScanning)

    var updatedConfig = CleanupConfig()
    updatedConfig.ignoredPaths = [midIgnored.targetPath]
    engine.setExternalConfig(updatedConfig)
    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .cleanup,
        addedTargets: [midIgnored.targetPath],
        removedTargets: []
      )
    )
    #expect(store.config.ignoredPaths == [midIgnored.targetPath])

    bus.publish(
      .filesRemoved(
        source: .clutter,
        itemIDs: [],
        paths: [midRemoved.targetPath],
        movedToTrash: true
      )
    )
    bus.publish(.cloudFilesEvicted(paths: ["/private/var/tmp/mid-cloud.bin"]))
    bus.publish(.trashEmptied(source: .menuBar, volumePaths: [usbTrash.targetPath]))

    await scanTask.value
    #expect(!store.isScanning)
    #expect(store.allItems.map(\.id) == [survivor.id])
  }

  /// 验证旧安装包留一守卫、批量自定义选择标记、手动扫描复位与保留勾选重载报告。
  @Test(
    "Old installer keep-one guard, custom selection flags, scan reset, and selection-preserving reload"
  )
  func selectionGuardsCustomFlagsAndRespectingReload() async {
    let installerNew = makeInstallerItem(
      id: "inst:new",
      path: "/Users/test/Downloads/Tool-2.0.dmg",
      groupID: "inst:tool",
      isPrimary: true
    )
    let installerOld = makeInstallerItem(
      id: "inst:old",
      path: "/Users/test/Downloads/Tool-1.0.dmg",
      groupID: "inst:tool",
      isPrimary: false
    )
    let cacheA = makeCacheItem(id: "cache:a", path: "/Users/test/.cache/a")
    let cacheB = makeCacheItem(
      id: "cache:b",
      path: "/Users/test/.cache/b",
      risk: .reviewRequired,
      recommendedSelected: false
    )
    let report = MockOhMyMacEngine.makeReport(
      items: [installerNew, installerOld, cacheA, cacheB],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let nextReport = MockOhMyMacEngine.makeReport(
      items: [installerNew, installerOld, cacheA, cacheB],
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )

    let engine = StubCleanupEngine(cachedReport: nextReport, nextScanReport: nextReport)
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(engine: engine, initialReport: report, mutationBus: bus)

    #expect(!store.canSelect(installerNew))
    store.toggleSelection(for: installerNew)
    #expect(!store.selectedIDs.contains(installerNew.id))
    #expect(store.selectionGuardNotice != nil)

    store.clearSelectionInCurrentFilter()
    #expect(store.selectedIDs.isEmpty)
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(store.hasPendingBackgroundScan)

    await store.scan()
    #expect(!store.hasPendingBackgroundScan)
    #expect(store.selectedIDs == [installerOld.id, cacheA.id])

    let freshReport = MockOhMyMacEngine.makeReport(
      items: [cacheA, cacheB],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    engine.setCachedReport(freshReport)
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(!store.hasPendingBackgroundScan)
    #expect(store.allItems.map(\.id) == [cacheA.id, cacheB.id])

    store.selectAllSafeInCurrentFilter()
    engine.setCachedReport(nextReport)
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(store.hasPendingBackgroundScan)

    store.applyPendingBackgroundScan()
    #expect(!store.hasPendingBackgroundScan)

    let added = store.applyAISafeSelection(safeIDs: [cacheB.id])
    #expect(added == 1)
    #expect(store.selectedIDs.contains(cacheB.id))

    let survivingReport = MockOhMyMacEngine.makeReport(
      items: [cacheB],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    engine.setCachedReport(survivingReport)
    store.reloadCachedReportRespectingSelection()
    #expect(store.selectedIDs == [cacheB.id])
  }

  /// 验证清理确认弹窗针对全已移除同步、混合已移除与常规终态输出准确文案。
  @Test("CleanupConfirmSheet handles all-alreadyGone, mixed-alreadyGone, and standard summaries")
  func confirmSheetPresentationHandlesAlreadyGoneSummaries() {
    let allGone = CleanupExecutionSummary(
      succeededCount: 0,
      failedCount: 0,
      alreadyGoneCount: 3,
      freedBytes: 0,
      outcomes: []
    )
    let allGonePresentation = CleanupConfirmSheet.resultPresentation(for: allGone)
    #expect(allGonePresentation.isOnlyAlreadyGone)
    #expect(allGonePresentation.cardSymbol == "info.circle.fill")
    #expect(allGonePresentation.cardDetail == nil)
    #expect(allGonePresentation.headerSubtitle == L10n.tr("sync.alreadyGone.only", Int64(3)))

    let mixed = CleanupExecutionSummary(
      succeededCount: 2,
      failedCount: 0,
      alreadyGoneCount: 1,
      freedBytes: 4_096,
      outcomes: []
    )
    let mixedPresentation = CleanupConfirmSheet.resultPresentation(for: mixed)
    #expect(!mixedPresentation.isOnlyAlreadyGone)
    #expect(mixedPresentation.cardSymbol == "checkmark.circle.fill")
    #expect(
      mixedPresentation.headerSubtitle.contains(L10n.tr("sync.alreadyGone.suffix", Int64(1)))
    )
    #expect(
      mixedPresentation.cardDetail?.contains(L10n.tr("sync.alreadyGone.suffix", Int64(1))) == true
    )

    let normalFailed = CleanupExecutionSummary(
      succeededCount: 1,
      failedCount: 2,
      alreadyGoneCount: 0,
      freedBytes: 1_024,
      outcomes: []
    )
    let normalPresentation = CleanupConfirmSheet.resultPresentation(for: normalFailed)
    #expect(!normalPresentation.isOnlyAlreadyGone)
    #expect(normalPresentation.cardSymbol == "exclamationmark.circle.fill")
    #expect(
      normalPresentation.cardDetail == L10n.tr("cleanup.confirm.resultCounts", 1, 2)
    )
  }
}
