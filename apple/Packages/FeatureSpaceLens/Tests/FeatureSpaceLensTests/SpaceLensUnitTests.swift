// 验证空间透镜几何布局、懒加载下钻、面包屑导航、受保护项入队拒绝、跨层级去重与废纸篓剪枝流程。

import CoreGraphics
import FeatureSpaceLens
import Foundation
import OhMyMacCore
import Testing

/// 空间透镜布局引擎与状态容器核心单元测试套件。
@MainActor
@Suite("Unit: FeatureSpaceLens Layout & Store")
struct SpaceLensUnitTests {
  /// 验证 Circle Packing 气泡布局严格位于画布内、任意两圆零重叠且命中检测准确。
  @Test("Circle packing keeps all bubbles inside bounds with zero overlap and accurate hit-testing")
  func circlePackingBoundsOverlapAndHitTesting() {
    let nodes = MockOhMyMacEngine.sampleSpaceLensRootLevel().nodes
    let bounds = CGRect(x: 0, y: 0, width: 680, height: 460)
    let bubbles = SpaceLensLayoutEngine.packCircles(nodes: nodes, in: bounds, padding: 14)

    #expect(bubbles.count == nodes.count)
    for bubble in bubbles {
      #expect(bubble.radius > 0)
      #expect(bubble.center.x - bubble.radius >= bounds.minX - 0.5)
      #expect(bubble.center.x + bubble.radius <= bounds.maxX + 0.5)
      #expect(bubble.center.y - bubble.radius >= bounds.minY - 0.5)
      #expect(bubble.center.y + bubble.radius <= bounds.maxY + 0.5)
      let hit = SpaceLensLayoutEngine.hitTestBubble(at: bubble.center, in: bubbles)
      #expect(hit?.id == bubble.id)
    }

    for i in 0..<bubbles.count {
      for j in (i + 1)..<bubbles.count {
        let a = bubbles[i]
        let b = bubbles[j]
        let dist = hypot(a.center.x - b.center.x, a.center.y - b.center.y)
        #expect(dist >= (a.radius + b.radius) - 0.25)
      }
    }

    let repeatBubbles = SpaceLensLayoutEngine.packCircles(nodes: nodes, in: bounds, padding: 14)
    #expect(bubbles == repeatBubbles)
  }

  /// 验证 Squarified Treemap 矩形树图所有图块均在边界内、面积为正且互不重叠。
  @Test("Squarified treemap produces non-overlapping positive-area tiles within bounds")
  func squarifiedTreemapBoundsAndNonOverlap() {
    let nodes = MockOhMyMacEngine.sampleSpaceLensRootLevel().nodes
    let bounds = CGRect(x: 0, y: 0, width: 680, height: 460)
    let tiles = SpaceLensLayoutEngine.squarifiedTreemap(nodes: nodes, in: bounds, spacing: 4)

    #expect(tiles.count == nodes.count)
    for tile in tiles {
      #expect(tile.rect.width > 0)
      #expect(tile.rect.height > 0)
      #expect(tile.rect.minX >= bounds.minX - 0.5)
      #expect(tile.rect.maxX <= bounds.maxX + 0.5)
      #expect(tile.rect.minY >= bounds.minY - 0.5)
      #expect(tile.rect.maxY <= bounds.maxY + 0.5)
      let center = CGPoint(x: tile.rect.midX, y: tile.rect.midY)
      #expect(SpaceLensLayoutEngine.hitTestTile(at: center, in: tiles)?.id == tile.id)
    }

    for i in 0..<tiles.count {
      for j in (i + 1)..<tiles.count {
        let intersection = tiles[i].rect.intersection(tiles[j].rect)
        let overlapArea = intersection.isNull ? 0 : intersection.width * intersection.height
        #expect(overlapArea < 0.5)
      }
    }
  }

  /// 验证扫描、目录懒加载下钻、面包屑导航以及返回上一级状态流转准确。
  @Test("Store scan, drill-down, breadcrumb jump, and navigate-up flow")
  func scanDrillDownAndBreadcrumbs() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = SpaceLensStore(
      engine: engine, initialRootPath: "/Users/demo", mutationBus: WorkspaceMutationBus())

    await store.performScan()
    #expect(store.summary?.rootPath == "/Users/demo")
    #expect(store.currentLevel?.breadcrumbs.count == 1)

    let projectsNode = try #require(
      store.currentLevel?.nodes.first { $0.name == "Projects" }
    )
    store.handlePrimaryNodeActivation(projectsNode)
    #expect(store.currentLevel?.currentPath == "/Users/demo/Projects")
    #expect(store.currentLevel?.breadcrumbs.count == 2)
    #expect(store.currentLevel?.parentPath == "/Users/demo")

    let repoNode = try #require(
      store.currentLevel?.nodes.first { $0.name == "OhMyMac" }
    )
    store.drillDown(into: repoNode)
    #expect(store.currentLevel?.breadcrumbs.count == 3)

    store.navigateUp()
    #expect(store.currentLevel?.currentPath == "/Users/demo/Projects")

    store.navigate(to: "/Users/demo")
    #expect(store.currentLevel?.currentPath == "/Users/demo")
    #expect(store.currentLevel?.parentPath == nil)
  }

  /// 验证受保护系统节点与尾部聚合节点均被拒绝加入待清理清单并给出用户提示。
  @Test("Protected nodes and OtherAggregated bucket are strictly refused from Clean Queue")
  func protectedAndAggregatedNodesRefusedFromQueue() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = SpaceLensStore(
      engine: engine, initialRootPath: "/Users/demo", mutationBus: WorkspaceMutationBus())
    await store.performScan()

    let sshNode = try #require(store.currentLevel?.nodes.first { $0.name == ".ssh" })
    #expect(sshNode.isProtected)
    store.addToQueue(sshNode)
    #expect(store.cleanQueue.isEmpty)
    #expect(store.noticeMessage != nil)

    store.noticeMessage = nil
    let otherNode = try #require(
      store.currentLevel?.nodes.first { $0.kind == .otherAggregated }
    )
    store.toggleQueueItem(for: otherNode)
    #expect(store.cleanQueue.isEmpty)
    #expect(store.noticeMessage != nil)
  }

  /// 验证跨目录层级多选入队时的去重、父目录覆盖子项折叠及快速查看回调触发。
  @Test("Cross-level clean queue deduplicates nested paths and delegates Quick Look")
  func crossLevelQueueDedupAndQuickLook() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    var previewedPaths: [String] = []
    var revealedPaths: [String] = []
    let store = SpaceLensStore(
      engine: engine,
      initialRootPath: "/Users/demo",
      mutationBus: WorkspaceMutationBus(),
      quickLookHandler: { path in
        previewedPaths.append(path)
        return true
      },
      revealInFinderHandler: { path in
        revealedPaths.append(path)
      }
    )
    await store.performScan()

    let projectsNode = try #require(store.currentLevel?.nodes.first { $0.name == "Projects" })
    store.drillDown(into: projectsNode)

    let archiveNode = try #require(
      store.currentLevel?.nodes.first { $0.name == "DerivedCache.xcarchive" }
    )
    store.toggleQueueItem(for: archiveNode)
    #expect(store.cleanQueue.count == 1)
    #expect(store.isPathQueued(archiveNode.path))

    store.selectedNodeID = archiveNode.id
    #expect(store.previewFocusedNodeInQuickLook())
    #expect(previewedPaths == [archiveNode.path])

    store.revealInFinder(path: archiveNode.path)
    #expect(revealedPaths == [archiveNode.path])

    store.navigate(to: "/Users/demo")
    let rootProjects = try #require(store.currentLevel?.nodes.first { $0.name == "Projects" })
    store.addToQueue(rootProjects)
    #expect(store.cleanQueue.count == 1)
    #expect(store.cleanQueue.first?.path == rootProjects.path)
    #expect(store.isPathQueued(archiveNode.path))

    store.addToQueue(archiveNode)
    #expect(store.cleanQueue.count == 1)
  }

  /// 验证可逆移入废纸篓执行后立即剪枝目录树、刷新汇总容量并持久化空间透镜活动记录。
  @Test("Trash execution prunes session tree, refreshes level, and records SpaceLens activity")
  func trashExecutionPrunesTreeAndRecordsActivity() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let beforeEvents = try engine.listActivities(limit: 50, module: .spaceLens).count
    let store = SpaceLensStore(
      engine: engine,
      initialRootPath: "/Users/demo",
      mutationBus: WorkspaceMutationBus(),
      trashMover: { path, coreEngine in
        _ = try coreEngine.validateRemovablePath(path)
        return URL(
          fileURLWithPath: "/Users/demo/.Trash/" + URL(fileURLWithPath: path).lastPathComponent)
      }
    )
    await store.performScan()
    let initialBytes = try #require(store.summary?.totalScannedBytes)

    let backupNode = try #require(
      store.currentLevel?.nodes.first { $0.name == "2025-Raw-Backup.tar.zst" }
    )
    store.toggleQueueItem(for: backupNode)
    #expect(store.queuedTotalBytes == backupNode.sizeBytes)

    await store.executeMoveQueueToTrash()
    #expect(store.cleanQueue.isEmpty)
    #expect(store.errorMessage == nil)
    #expect(store.noticeMessage != nil)
    #expect(
      (store.summary?.totalScannedBytes ?? initialBytes) == initialBytes - backupNode.sizeBytes)
    #expect(
      !(store.currentLevel?.nodes.contains { $0.path == backupNode.path } ?? true)
    )

    let afterActivities = try engine.listActivities(limit: 50, module: .spaceLens)
    #expect(afterActivities.count == beforeEvents + 1)
    #expect(afterActivities.first?.reclaimedBytes == backupNode.sizeBytes)
  }

  /// 验证气泡/树图单击保持目录选中、二次或双击下钻，且受限未读目录与父目录已覆盖子项均正确反馈。
  @Test(
    "Canvas single-click selects directory stickily, double-click opens, and restricted/covered notices work"
  )
  func canvasInteractionRestrictedRefusalAndCoveredAncestorNotice() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = SpaceLensStore(
      engine: engine, initialRootPath: "/Users/demo", mutationBus: WorkspaceMutationBus())
    await store.performScan()

    let projectsNode = try #require(store.currentLevel?.nodes.first { $0.name == "Projects" })
    store.handleCanvasSingleClick(projectsNode)
    #expect(store.selectedNodeID == projectsNode.id)
    #expect(store.currentLevel?.currentPath == "/Users/demo")

    store.handleCanvasDoubleClick(projectsNode)
    #expect(store.currentLevel?.currentPath == "/Users/demo/Projects")

    let archiveNode = try #require(
      store.currentLevel?.nodes.first { $0.name == "DerivedCache.xcarchive" }
    )
    store.navigate(to: "/Users/demo")
    let rootProjects = try #require(store.currentLevel?.nodes.first { $0.name == "Projects" })
    store.addToQueue(rootProjects)
    store.noticeMessage = nil
    store.toggleQueueItem(for: archiveNode)
    #expect(store.noticeMessage != nil)
    #expect(store.coveringQueuedAncestor(of: archiveNode.path)?.path == rootProjects.path)
    #expect(!store.isDirectlyQueued(archiveNode.path))

    let restrictedDir = SpaceLensNode(
      id: "node:/Users/demo/Locked",
      name: "Locked",
      path: "/Users/demo/Locked",
      parentPath: "/Users/demo",
      kind: .directory,
      sizeBytes: 0,
      isProtected: false,
      isRestricted: true,
      hasChildren: false
    )
    store.noticeMessage = nil
    store.addToQueue(restrictedDir)
    #expect(!store.isDirectlyQueued(restrictedDir.path))
    #expect(store.noticeMessage != nil)
  }

  /// 验证高频连续触发扫描时的代际竞态防护、主动取消扫描以及非真实聚合队列项的纵深过滤。
  @Test("Rapid startScan generation race, cancelScan, and OtherAggregated defense-in-depth")
  func rapidStartScanRaceCancelAndDefenseInDepth() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 50)
    let forgedOther = SpaceLensQueueItem(
      name: "Other (18 items)",
      path: "/Users/demo",
      parentPath: "/Users/demo",
      kind: .otherAggregated,
      sizeBytes: 1_000_000_000
    )
    let store = SpaceLensStore(
      engine: engine,
      initialRootPath: "/Users/demo///",
      initialQueue: [forgedOther], mutationBus: WorkspaceMutationBus()
    )
    #expect(store.selectedRootPath == "/Users/demo")
    #expect(store.cleanQueue.isEmpty)

    store.startScan(rootPath: "/Users/demo/First")
    store.startScan(rootPath: "/Users/demo/Second")
    let settled = await waitUntil(timeoutMs: 5_000) {
      !store.isScanning && store.summary?.rootPath == "/Users/demo/Second"
    }
    #expect(settled)
    #expect(!store.isScanning)
    #expect(store.summary?.rootPath == "/Users/demo/Second")

    store.startScan(rootPath: "/Users/demo/ToCancel")
    store.cancelScan()
    #expect(!store.isScanning)
    let cancelSettled = await waitUntil(timeoutMs: 5_000) {
      !store.isScanning && store.summary?.rootPath == "/Users/demo/Second"
    }
    #expect(cancelSettled)
    try await Task.sleep(for: .milliseconds(100))
    #expect(!store.isScanning)
    #expect(store.summary?.rootPath == "/Users/demo/Second")
  }

  /// 在有界超时窗口内按固定间隔轮询直至条件满足，避免并行覆盖率负载下固定休眠导致脆弱失败。
  private func waitUntil(
    timeoutMs: Int,
    pollIntervalMs: Int = 15,
    condition: @MainActor () -> Bool
  ) async -> Bool {
    let deadline = ContinuousClock.now + .milliseconds(timeoutMs)
    while !condition() {
      if ContinuousClock.now >= deadline {
        return false
      }
      try? await Task.sleep(for: .milliseconds(pollIntervalMs))
    }
    return true
  }

  /// 验证废纸篓执行期间拒绝队列与扫描变更，且移除当前浏览目录后自动回退至存活祖先目录。
  @Test(
    "Trash execution locks mutations and falls back to surviving ancestor when current dir is trashed"
  )
  func trashLocksMutationsAndReloadsSurvivingAncestor() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = SpaceLensStore(
      engine: engine,
      initialRootPath: "/Users/demo",
      mutationBus: WorkspaceMutationBus(),
      trashMover: { path, coreEngine in
        _ = try coreEngine.validateRemovablePath(path)
        return URL(
          fileURLWithPath: "/Users/demo/.Trash/" + URL(fileURLWithPath: path).lastPathComponent)
      }
    )
    await store.performScan()

    let projectsNode = try #require(store.currentLevel?.nodes.first { $0.name == "Projects" })
    store.addToQueue(projectsNode)
    store.drillDown(into: projectsNode)
    #expect(store.currentLevel?.currentPath == "/Users/demo/Projects")

    store.isMovingToTrash = true
    let countBefore = store.cleanQueue.count
    store.clearQueue()
    store.removeFromQueue(path: projectsNode.path)
    store.startScan(rootPath: "/Users/demo/Blocked")
    #expect(store.cleanQueue.count == countBefore)
    #expect(store.selectedRootPath == "/Users/demo")
    store.isMovingToTrash = false

    await store.executeMoveQueueToTrash()
    #expect(store.cleanQueue.isEmpty)
    #expect(store.currentLevel?.currentPath == "/Users/demo")
    #expect(!(store.currentLevel?.nodes.contains { $0.path == projectsNode.path } ?? true))
  }
}
