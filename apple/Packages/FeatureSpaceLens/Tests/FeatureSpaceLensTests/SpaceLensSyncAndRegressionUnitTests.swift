// 验证空间透镜与文件粉碎机的对账竞态修复、取消同步、摘要刷新、路径规范化、卷弹出、废纸篓与 AI 作用域隔离。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSpaceLens

/// 覆盖空间透镜与文件粉碎机跨模块同步、取消对账、路径标准化、卷弹出与 AI 作用域隔离的回归单元测试套件。
@MainActor
@Suite("Unit: FeatureSpaceLens Sync, Shredder & Scope Isolation Regressions")
struct SpaceLensSyncAndRegressionUnitTests {
  /// 验证 ShredderStore 在等待 reconcileRemovedPaths 完成后再广播 .filesRemoved，且 SpaceLens 立即更新 summary。
  @Test(
    "Issue #76: ShredderStore awaits reconcileRemovedPaths before publishing .filesRemoved and SpaceLens refreshes summary"
  )
  func shredderAwaitsReconcileBeforeBusAndSpaceLensRefreshesSummary() async throws {
    let bus = WorkspaceMutationBus()
    let spy = RecordingSpaceLensEngine(
      inner: MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    )
    spy.setReconcileDelayMs(30)

    let spaceLens = SpaceLensStore(
      engine: spy,
      initialRootPath: "/Users/demo",
      mutationBus: bus
    )
    await spaceLens.performScan()
    let initialBytes = try #require(spaceLens.summary?.totalScannedBytes)
    let backupNode = try #require(
      spaceLens.currentLevel?.nodes.first { $0.name == "2025-Raw-Backup.tar.zst" }
    )

    let observer = NSObject()
    bus.subscribe(owner: observer) { event in
      switch event {
      case .filesRemoved(let source, _, _, _):
        spy.appendEvent("bus:filesRemoved:\(source.rawValue)")
      case .activityRecorded(let source):
        spy.appendEvent("bus:activityRecorded:\(source.rawValue)")
      default:
        break
      }
    }

    let shredTarget = ShredTargetInspection(
      path: backupNode.path,
      canonicalPath: backupNode.path,
      name: backupNode.name,
      kind: .file,
      sizeBytes: backupNode.sizeBytes,
      itemCount: 1,
      safety: .allowed
    )
    let shredder = ShredderStore(
      engine: spy,
      initialTargets: [shredTarget],
      mutationBus: bus
    )
    shredder.requestShredConfirmation()
    shredder.apfsDisclaimerAcknowledged = true
    shredder.confirmationInput = "SHRED"
    await shredder.executeConfirmedShred()

    let events = spy.recordedEvents()
    let reconcileIdx = try #require(events.firstIndex(of: "reconcileRemovedPaths:1"))
    let filesBusIdx = try #require(events.firstIndex(of: "bus:filesRemoved:shredder"))
    #expect(reconcileIdx < filesBusIdx)
    #expect(spaceLens.summary?.totalScannedBytes == initialBytes - backupNode.sizeBytes)
    #expect(
      !(spaceLens.currentLevel?.nodes.contains { $0.path == backupNode.path } ?? true)
    )
  }

  /// 验证粉碎中途取消且已有文件被部分销毁时，resyncTargetsAfterCancel 执行对账并广播 .filesRemoved 与 .activityRecorded。
  @Test(
    "Issue #76 & #78: Cancelled partial shred reconciles missing targets and publishes filesRemoved + activityRecorded"
  )
  func cancelledPartialShredReconcilesAndPublishesEvents() async throws {
    let bus = WorkspaceMutationBus()
    let spy = RecordingSpaceLensEngine(
      inner: MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    )
    let targetA = MockOhMyMacEngine.sampleShredTargets[0]
    let targetB = MockOhMyMacEngine.sampleShredTargets[2]
    spy.configureCancelWithPartialShred(missingPaths: [targetA.path])

    var removedEventPaths: Set<String> = []
    var sawActivityRecorded = false
    let observer = NSObject()
    bus.subscribe(owner: observer) { event in
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        if source == .shredder {
          removedEventPaths = paths
          spy.appendEvent("bus:filesRemoved:shredder")
        }
      case .activityRecorded(let source):
        if source == .shredder {
          sawActivityRecorded = true
          spy.appendEvent("bus:activityRecorded:shredder")
        }
      default:
        break
      }
    }

    let shredder = ShredderStore(
      engine: spy,
      initialTargets: [targetA, targetB],
      mutationBus: bus
    )
    shredder.requestShredConfirmation()
    shredder.apfsDisclaimerAcknowledged = true
    shredder.confirmationInput = "SHRED"
    await shredder.executeConfirmedShred()

    #expect(shredder.targets.map(\.path) == [targetB.path])
    #expect(removedEventPaths == [WorkspacePathMatcher.normalize(targetA.path)])
    #expect(sawActivityRecorded)
    let events = spy.recordedEvents()
    let reconcileIdx = try #require(events.firstIndex(of: "reconcileRemovedPaths:1"))
    let filesBusIdx = try #require(events.firstIndex(of: "bus:filesRemoved:shredder"))
    let activityBusIdx = try #require(events.firstIndex(of: "bus:activityRecorded:shredder"))
    #expect(reconcileIdx < filesBusIdx)
    #expect(reconcileIdx < activityBusIdx)
  }

  /// 验证 ShredderStore 处理 .cloudFilesEvicted、裁剪确认快照与粉碎期间暂存的外部删除事件，并统一路径规范化。
  @Test(
    "Issue #76 & #87: Shredder handles cloudFilesEvicted, prunes confirmedTargetsSnapshot, drains deferred events, and normalizes /private/tmp"
  )
  func shredderCloudEvictSnapshotPruneAndDeferredDrain() async {
    let bus = WorkspaceMutationBus()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let t1 = MockOhMyMacEngine.sampleShredTargets[0]
    let t2 = MockOhMyMacEngine.sampleShredTargets[2]

    let store = ShredderStore(
      engine: engine,
      initialTargets: [t1, t2],
      mutationBus: bus
    )
    store.requestShredConfirmation()
    #expect(store.isConfirmSheetPresented)
    #expect(store.confirmedTargetsSnapshot.count == 2)

    bus.publish(.cloudFilesEvicted(paths: [t1.path]))
    #expect(store.targets.map(\.path) == [t2.path])
    #expect(store.confirmedTargetsSnapshot.map(\.path) == [t2.path])
    #expect(store.isConfirmSheetPresented)

    bus.publish(.filesRemoved(source: .clutter, itemIDs: [], paths: [t2.path], movedToTrash: true))
    #expect(store.targets.isEmpty)
    #expect(store.confirmedTargetsSnapshot.isEmpty)
    #expect(!store.isConfirmSheetPresented)

    await store.addPaths(["/private/tmp/secret.bin", "/tmp/secret.bin/"])
    #expect(store.targets.count == 1)

    let failingPath = "/Users/demo/Desktop/legacy-api-keys.env"
    engine.shredderMock.setForcedFailure(path: failingPath, reason: "EPERM")
    let deferredStore = ShredderStore(
      engine: engine,
      initialTargets: [t2],
      mutationBus: bus
    )
    deferredStore.isShredding = true
    bus.publish(.cloudFilesEvicted(paths: [failingPath]))
    #expect(deferredStore.targets.count == 1)
    deferredStore.isShredding = false
    deferredStore.requestShredConfirmation()
    deferredStore.apfsDisclaimerAcknowledged = true
    deferredStore.confirmationInput = "SHRED"
    await deferredStore.executeConfirmedShred()
    #expect(deferredStore.targets.isEmpty)
    #expect(deferredStore.lastItemErrorsByPath.isEmpty)
  }

  /// 验证 SpaceLensStore 在 /private/var 路径下回退存活祖先、alreadyGone 批次仅单次对账、并响应废纸篓清空与外置卷弹出。
  @Test(
    "Issue #76 & #87: SpaceLens /private/var fallback, single reconcile on alreadyGone, trashEmptied, volumeEjected, and confirm reset"
  )
  func spaceLensPathNormalizationSingleReconcileTrashAndEject() async throws {
    let bus = WorkspaceMutationBus()
    let spy = RecordingSpaceLensEngine(
      inner: MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    )
    spy.setSimulateCanonicalPrivatePrefix(true)
    let privateRoot = "/private/var/folders/test/SpaceRoot"
    let store = SpaceLensStore(
      engine: spy,
      initialRootPath: "/var/folders/test/SpaceRoot",
      mutationBus: bus,
      trashMover: { _, _ in
        throw CocoaError(.fileNoSuchFile)
      }
    )
    await store.performScan(rootPath: "/var/folders/test/SpaceRoot")
    #expect(store.summary?.rootPath == privateRoot)
    let projectsNode = try #require(
      store.currentLevel?.nodes.first { $0.name == "Projects" }
    )
    store.drillDown(into: projectsNode)
    #expect(store.currentLevel?.currentPath == "\(privateRoot)/Projects")

    bus.publish(
      .filesRemoved(
        source: .shredder,
        itemIDs: [],
        paths: ["/var/folders/test/SpaceRoot/Projects"],
        movedToTrash: false
      )
    )
    #expect(store.currentLevel?.currentPath == privateRoot)

    let backupNode = try #require(
      store.currentLevel?.nodes.first { $0.name == "2025-Raw-Backup.tar.zst" }
    )
    store.toggleQueueItem(for: backupNode)
    store.requestTrashConfirmation()
    #expect(store.isConfirmingTrash)
    await store.executeMoveQueueToTrash()
    #expect(spy.recordedReconcileCount() == 1)
    #expect(store.cleanQueue.isEmpty)
    #expect(!store.isConfirmingTrash)

    let refreshedSummary = SpaceLensSessionSummary(
      sessionID: try #require(store.summary?.sessionID),
      rootPath: privateRoot,
      totalScannedBytes: 123_456,
      totalFiles: 10,
      totalDirectories: 2
    )
    spy.setCustomSummaryOverride(refreshedSummary)
    let queriesBeforeTrash = spy.recordedLevelQueries().count
    bus.publish(.trashEmptied(source: .deepCleanup, volumePaths: ["/"]))
    #expect(store.summary?.totalScannedBytes == 123_456)
    #expect(spy.recordedLevelQueries().count == queriesBeforeTrash + 1)

    let extStore = SpaceLensStore(
      engine: spy,
      initialRootPath: "/Volumes/StudioSSD",
      mutationBus: bus
    )
    spy.setSimulateCanonicalPrivatePrefix(false)
    spy.setCustomSummaryOverride(nil)
    await extStore.performScan(rootPath: "/Volumes/StudioSSD")
    let extBackup = try #require(
      extStore.currentLevel?.nodes.first { $0.name == "2025-Raw-Backup.tar.zst" }
    )
    extStore.addToQueue(extBackup)
    extStore.requestTrashConfirmation()
    #expect(extStore.isConfirmingTrash)

    bus.publish(.volumeEjected(source: .settings, mountPaths: ["/Volumes/StudioSSD"]))
    #expect(extStore.summary == nil)
    #expect(extStore.currentLevel == nil)
    #expect(extStore.cleanQueue.isEmpty)
    #expect(!extStore.isConfirmingTrash)
    #expect(
      extStore.selectedRootPath
        == WorkspacePathMatcher.normalize(FileManager.default.homeDirectoryForCurrentUser.path)
    )
  }

  /// 验证外部删除清空队列与完成重扫均自动关闭废纸篓确认弹窗，且 /private/tmp 与 /tmp 一致。
  @Test(
    "Issue #76 & #87: External removal and rescan reset isConfirmingTrash and /private/tmp matches /tmp"
  )
  func externalRemovalResetsConfirmingTrashAndPrivateTmpMatches() async {
    let bus = WorkspaceMutationBus()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let node = SpaceLensNode(
      id: "node:tmp-file",
      name: "dump.bin",
      path: "/private/tmp/dump.bin",
      parentPath: "/private/tmp",
      kind: .file,
      sizeBytes: 4_096
    )
    let store = SpaceLensStore(engine: engine, initialRootPath: "/tmp", mutationBus: bus)
    store.toggleQueueItem(for: node)
    #expect(store.isDirectlyQueued("/tmp/dump.bin"))
    #expect(
      SpaceLensAIReviewSupport.nodeItemID(forPath: "/private/tmp/dump.bin")
        == SpaceLensAIReviewSupport.nodeItemID(forPath: "/tmp/dump.bin")
    )

    store.requestTrashConfirmation()
    #expect(store.isConfirmingTrash)

    bus.publish(
      .filesRemoved(source: .clutter, itemIDs: [], paths: ["/tmp/dump.bin"], movedToTrash: true)
    )
    #expect(store.cleanQueue.isEmpty)
    #expect(!store.isConfirmingTrash)

    store.addToQueue(node)
    store.requestTrashConfirmation()
    #expect(store.isConfirmingTrash)
    await store.performScan(rootPath: "/Users/demo")
    #expect(store.cleanQueue.isEmpty)
    #expect(!store.isConfirmingTrash)
  }

  /// 验证 SpaceLens 浏览器、待清理队列与文件粉碎机三类子作用域在结论、摘要、错误与清空上完全隔离。
  @Test("Issue #80: SpaceLens explorer, queue, and shredder isolate AI review scopes cleanly")
  func spaceLensExplorerQueueAndShredderScopeIsolation() async {
    let coordinator = AIReviewCoordinator.makeMock(
      configured: true,
      mutationBus: WorkspaceMutationBus()
    )
    let node = SpaceLensNode(
      id: "n1",
      name: "DerivedData",
      path: "/Users/alice/Library/Developer/Xcode/DerivedData",
      kind: .directory,
      sizeBytes: 500_000_000
    )
    let queueItem = SpaceLensQueueItem(node: node)
    let shredTarget = ShredTargetInspection(
      path: "/Users/alice/Documents/Secret.pdf",
      name: "Secret.pdf",
      kind: .file,
      sizeBytes: 12_000,
      safety: .allowed
    )

    _ = await coordinator.review(
      domain: .spaceLens,
      items: [SpaceLensAIReviewSupport.makeNodeInput(node)],
      scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
    )
    _ = await coordinator.review(
      domain: .spaceLens,
      items: [SpaceLensAIReviewSupport.makeQueueItemInput(queueItem)],
      scopeKey: SpaceLensAIReviewSupport.queueScopeKey
    )
    _ = await coordinator.review(
      domain: .spaceLens,
      items: [SpaceLensAIReviewSupport.makeShredTargetInput(shredTarget)],
      scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
    )

    coordinator.clearVerdicts(
      in: .spaceLens,
      scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
    )
    #expect(
      coordinator.verdict(
        for: SpaceLensAIReviewSupport.shredTargetItemID(for: shredTarget),
        in: .spaceLens,
        scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
      ) == nil
    )
    #expect(
      coordinator.verdict(
        for: SpaceLensAIReviewSupport.nodeItemID(for: node),
        in: .spaceLens,
        scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
      ) != nil
    )
    #expect(
      coordinator.verdict(
        for: SpaceLensAIReviewSupport.queueItemID(for: queueItem),
        in: .spaceLens,
        scopeKey: SpaceLensAIReviewSupport.queueScopeKey
      ) != nil
    )

    let unconfigured = AIReviewCoordinator.makeMock(
      configured: false,
      mutationBus: WorkspaceMutationBus()
    )
    _ = await unconfigured.review(
      domain: .spaceLens,
      items: [SpaceLensAIReviewSupport.makeNodeInput(node)],
      scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
    )
    #expect(
      unconfigured.domainError(
        for: .spaceLens,
        scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
      ) != nil
    )
    #expect(
      unconfigured.domainError(
        for: .spaceLens,
        scopeKey: SpaceLensAIReviewSupport.queueScopeKey
      ) == nil
    )
    #expect(
      unconfigured.domainError(
        for: .spaceLens,
        scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
      ) == nil
    )
  }
}
