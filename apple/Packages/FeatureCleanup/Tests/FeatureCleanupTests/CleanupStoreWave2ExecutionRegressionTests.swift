// 回归验证深度清理执行顺序、选择性引擎对账、精确广播语义与真实 Rust 引擎健康评分同步。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCleanup

/// 覆盖深度清理执行顺序与跨层对账契约的 Wave 2-A 回归测试套件。
@MainActor
@Suite("Unit: FeatureCleanup Wave 2 Execution Regressions")
struct CleanupStoreWave2ExecutionRegressionTests {
  /// 构造混合移入废纸篓、Docker CLI 与双卷废纸篓清倒的测试条目集合。
  private func makeMixedExecutionItems(trashFilePath: String) -> (
    moveItem: CleanupItem,
    dockerItem: CleanupItem,
    okVol: CleanupItem,
    failVol: CleanupItem
  ) {
    let moveItem = CleanupItem(
      id: "move:1",
      category: .devToolCaches,
      subcategory: "Cache",
      title: "Temp Cache",
      targetPath: trashFilePath,
      resourceID: trashFilePath,
      sizeBytes: 2_048,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Test move"
    )
    let dockerItem = CleanupItem(
      id: "cli:docker",
      category: .dockerSlimming,
      subcategory: "Docker",
      title: "demo:1.0",
      targetPath: "docker://image/demo",
      resourceID: "docker://image/demo",
      sizeBytes: 4_096,
      risk: .safe,
      action: .dockerImageRemove,
      recommendedSelected: true,
      reason: "Test CLI"
    )
    let okVol = CleanupItem(
      id: "trash:ok-vol",
      category: .systemAndAppCaches,
      subcategory: "Trash",
      title: "Startup Trash",
      targetPath: "/Users/test/.Trash",
      resourceID: "/Users/test/.Trash",
      sizeBytes: 8_192,
      risk: .reviewRequired,
      action: .emptyTrashVolume,
      recommendedSelected: false,
      reason: "Test trash"
    )
    let failVol = CleanupItem(
      id: "trash:fail-vol",
      category: .systemAndAppCaches,
      subcategory: "Trash",
      title: "Locked Volume Trash",
      targetPath: "/Volumes/Locked/.Trashes/501",
      resourceID: "/Volumes/Locked/.Trashes/501",
      sizeBytes: 8_192,
      risk: .reviewRequired,
      action: .emptyTrashVolume,
      recommendedSelected: false,
      reason: "Test locked trash"
    )
    return (moveItem, dockerItem, okVol, failVol)
  }

  /// 验证混合清理严格遵守先写活动、再对账移入废纸篓子集、最后广播事件且仅发布成功卷路径。
  @Test(
    "Mixed cleanup orders recordActivity before reconcile before bus and filters succeeded volumes")
  func mixedCleanupOrderingAndSelectiveReconcile() async throws {
    let tempDir = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-w2-order-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    let file = tempDir.appendingPathComponent("cache-\(UUID().uuidString).bin")
    try Data(repeating: 0xAA, count: 2_048).write(to: file)
    let trashed = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(".Trash")
      .appendingPathComponent(file.lastPathComponent)
    defer {
      try? FileManager.default.removeItem(at: tempDir)
      try? FileManager.default.removeItem(at: trashed)
    }

    let items = makeMixedExecutionItems(trashFilePath: file.path)
    let report = MockOhMyMacEngine.makeReport(
      items: [items.moveItem, items.dockerItem, items.okVol, items.failVol],
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )
    let engine = StubCleanupEngine(
      failedCLIItemIDs: [items.failVol.id],
      reclaimedBytesByItemID: [items.dockerItem.id: 4_096, items.okVol.id: 8_192]
    )
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(engine: engine, initialReport: report, mutationBus: bus)
    store.toggleSelection(for: items.okVol)
    store.toggleSelection(for: items.failVol)

    var publishedEvents: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { event in
      publishedEvents.append(event)
      switch event {
      case .filesRemoved:
        engine.appendTimelineEvent("bus:filesRemoved")
      case .trashEmptied:
        engine.appendTimelineEvent("bus:trashEmptied")
      case .activityRecorded:
        engine.appendTimelineEvent("bus:activityRecorded")
      default:
        break
      }
    }

    let summary = await store.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(summary.succeededCount == 3)
    #expect(summary.failedCount == 1)
    #expect(
      engine.callTimeline == [
        "recordActivity",
        "reconcileRemovedPaths",
        "bus:filesRemoved",
        "bus:trashEmptied",
        "bus:activityRecorded",
      ]
    )
    #expect(engine.reconcileCalls.count == 1)
    #expect(engine.reconcileCalls[0].removedIDs == [items.moveItem.id])
    #expect(engine.reconcileCalls[0].removedPaths == [file.path])
    #expect(!engine.reconcileCalls[0].trashEmptied)
    #expect(
      publishedEvents.contains(
        .filesRemoved(
          source: .deepCleanup,
          itemIDs: [items.moveItem.id, items.dockerItem.id],
          paths: WorkspacePathMatcher.normalizeSet([file.path]),
          movedToTrash: true
        )
      )
    )
    #expect(
      publishedEvents.contains(
        .trashEmptied(
          source: .deepCleanup,
          volumePaths: WorkspacePathMatcher.normalizeSet([items.okVol.targetPath])
        )
      )
    )
  }

  /// 验证纯命令行清理批次不重复调用 reconcileRemovedPaths 且 movedToTrash 严格为 false。
  @Test("CLI-only cleanup skips redundant reconcileRemovedPaths and publishes movedToTrash false")
  func cliOnlyCleanupSkipsRedundantReconcileAndSetsMovedToTrashFalse() async {
    let dockerItem = makeMixedExecutionItems(trashFilePath: "/tmp/unused").dockerItem
    let report = MockOhMyMacEngine.makeReport(
      items: [dockerItem],
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )
    let engine = StubCleanupEngine(reclaimedBytesByItemID: [dockerItem.id: 4_096])
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(engine: engine, initialReport: report, mutationBus: bus)

    var events: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { events.append($0) }

    let summary = await store.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(summary.succeededCount == 1)
    #expect(engine.reconcileCalls.isEmpty)
    #expect(
      events.contains(
        .filesRemoved(
          source: .deepCleanup,
          itemIDs: [dockerItem.id],
          paths: [],
          movedToTrash: false
        )
      )
    )
  }

  /// 验证真实 Rust 引擎下深度清理先写活动再对账，使智能养护快照健康评分立即反映最新养护间隔。
  @Test(
    "Rust engine SmartCare healthScore reflects newly recorded cleanup activity during reconcile")
  func rustReconcileSeesNewlyRecordedCleanupActivityInHealthScore() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let sandboxDir = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-w2-recency-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandboxDir, withIntermediateDirectories: true)
    let canonicalDir = sandboxDir.resolvingSymlinksInPath()
    let dupA = canonicalDir.appendingPathComponent("alpha.bin")
    let dupB = canonicalDir.appendingPathComponent("beta.bin")
    let payload = Data(repeating: 0x42, count: 8_192)
    try payload.write(to: dupA)
    try payload.write(to: dupB)
    let trashDir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".Trash")
    defer {
      try? FileManager.default.removeItem(at: canonicalDir)
      try? FileManager.default.removeItem(
        at: trashDir.appendingPathComponent(dupA.lastPathComponent))
      try? FileManager.default.removeItem(
        at: trashDir.appendingPathComponent(dupB.lastPathComponent))
    }

    let cfg = CleanupConfig(
      staleProjectDays: 30,
      projectRoots: [],
      autoDetectProjectRoots: false,
      scanDirectories: [canonicalDir.path],
      duplicateMinBytes: 1_024,
      largeFileMinBytes: 1_073_741_824,
      largeFileInactiveDays: 365,
      dockerUnusedDays: 365,
      xcodeDerivedDataDays: 365,
      enabledCategories: [.duplicateFiles],
      ignoredPaths: []
    )
    _ = try engine.saveCleanupConfig(cfg)

    let prefs = SmartCarePreferences(
      includeCleanup: false,
      includeProtection: false,
      includePerformance: false,
      includeUpdates: false,
      includeClutter: true,
      deepScanEnabled: false
    )
    let initialSmartCare = try await engine.runSmartCareScan(
      operationID: nil,
      preferences: prefs,
      onProgress: nil
    )
    let beforeFactor = initialSmartCare.healthScore.factors.first { $0.key == "cleanup_recency" }
    #expect(beforeFactor?.impact == -10)

    let cleanupReport = try #require(initialSmartCare.cleanupReport)
    let store = CleanupStore(
      engine: engine,
      initialReport: cleanupReport,
      mutationBus: WorkspaceMutationBus()
    )
    let summary = await store.executeSelectedCleanup()
    #expect(summary.succeededCount == 1)

    let updatedSmartCare = try #require(try engine.lastSmartCareReport())
    let afterFactor = updatedSmartCare.healthScore.factors.first { $0.key == "cleanup_recency" }
    #expect(afterFactor?.impact == 0)
  }
}
