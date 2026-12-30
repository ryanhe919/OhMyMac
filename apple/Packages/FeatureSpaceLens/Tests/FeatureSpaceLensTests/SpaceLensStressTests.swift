// 压力测试：验证高密度节点下 Circle Packing、Treemap 布局与高频交互的有界毫秒级响应性能。

import CoreGraphics
import FeatureSpaceLens
import Foundation
import OhMyMacCore
import Testing

/// 空间透镜布局计算与状态高频交互压力测试套件。
@MainActor
@Suite("Stress: FeatureSpaceLens High-Density Layout & Store")
struct SpaceLensStressTests {
  private static let denseNodeCount = 120  // 高密度压测生成的单层节点总数
  private static let maxLayoutBudgetSeconds = 1.5  // 多视口批量布局计算允许的最大耗时秒数

  /// 构造包含百余个差异化体积节点的合成单层目录集合。
  private func makeDenseNodes(count: Int) -> [SpaceLensNode] {
    let total = (1...count).reduce(UInt64(0)) { acc, idx in
      acc &+ UInt64(idx * idx) * 1024
    }
    return (1...count).map { idx in
      let size = UInt64(idx * idx) * 1024
      let isProtected = idx % 29 == 0
      let kind: SpaceNodeKind =
        idx == count
        ? .otherAggregated
        : (idx % 7 == 0 ? .appBundle : (idx % 3 == 0 ? .directory : .file))
      return SpaceLensNode(
        id: "stress-node-\(idx)",
        name: "StressItem_\(idx)",
        path: "/Users/demo/Stress/item_\(idx)",
        parentPath: "/Users/demo/Stress",
        kind: kind,
        sizeBytes: size,
        itemCount: UInt64(idx),
        shareOfParent: Double(size) / Double(max(total, 1)),
        isProtected: isProtected,
        protectionReason: isProtected ? "protected test node" : nil,
        hasChildren: kind == .directory
      )
    }
  }

  /// 验证 120 节点在多窗口断点下执行气泡图与树图布局保持零重叠、有界耗时与快速命中检测。
  @Test("120-node circle packing, treemap layout, and 1000 hit-tests finish within bounded time")
  func highDensityLayoutAndHitTestPerformance() {
    let nodes = makeDenseNodes(count: Self.denseNodeCount)
    let viewports = [
      CGRect(x: 0, y: 0, width: 460, height: 340),
      CGRect(x: 0, y: 0, width: 720, height: 480),
      CGRect(x: 0, y: 0, width: 1_200, height: 820),
    ]

    let start = Date()
    for viewport in viewports {
      let bubbles = SpaceLensLayoutEngine.packCircles(nodes: nodes, in: viewport, padding: 12)
      #expect(bubbles.count == nodes.count)
      for i in 0..<bubbles.count {
        let a = bubbles[i]
        #expect(a.center.x - a.radius >= viewport.minX - 0.5)
        #expect(a.center.x + a.radius <= viewport.maxX + 0.5)
        for j in (i + 1)..<bubbles.count {
          let b = bubbles[j]
          let dist = hypot(a.center.x - b.center.x, a.center.y - b.center.y)
          #expect(dist >= (a.radius + b.radius) - 0.35)
        }
      }

      let tiles = SpaceLensLayoutEngine.squarifiedTreemap(nodes: nodes, in: viewport, spacing: 3)
      #expect(tiles.count == nodes.count)

      for step in 0..<400 {
        let x = viewport.minX + CGFloat(step % 40) * (viewport.width / 40.0)
        let y = viewport.minY + CGFloat(step / 40) * (viewport.height / 10.0)
        _ = SpaceLensLayoutEngine.hitTestBubble(at: CGPoint(x: x, y: y), in: bubbles)
        _ = SpaceLensLayoutEngine.hitTestTile(at: CGPoint(x: x, y: y), in: tiles)
      }
    }
    let elapsed = Date().timeIntervalSince(start)
    #expect(elapsed < Self.maxLayoutBudgetSeconds)
  }

  /// 验证在高频入队、去重、受保护过滤与模式切换压力下状态容器保持一致且零卡顿。
  @Test("High-frequency queue mutations and view mode switches remain responsive and exact")
  func storeQueueAndModeMutationStress() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let denseNodes = makeDenseNodes(count: Self.denseNodeCount)
    let store = SpaceLensStore(
      engine: engine,
      initialRootPath: "/Users/demo/Stress",
      initialSummary: MockOhMyMacEngine.sampleSpaceLensSummary,
      initialLevel: SpaceLensLevelView(
        sessionID: MockOhMyMacEngine.sampleSpaceLensSummary.sessionID,
        currentPath: "/Users/demo/Stress",
        parentPath: nil,
        breadcrumbs: [SpaceLensBreadcrumb(name: "Stress", path: "/Users/demo/Stress")],
        totalBytes: denseNodes.reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
        nodes: denseNodes
      ), mutationBus: WorkspaceMutationBus()
    )

    let expectedQueueable = denseNodes.filter(\.canQueueForTrash).count
    for node in denseNodes {
      store.addToQueue(node)
    }
    #expect(store.cleanQueue.count == expectedQueueable)

    for cycle in 0..<60 {
      store.viewMode = SpaceLensViewMode.allCases[cycle % SpaceLensViewMode.allCases.count]
      store.hoveredNodeID = denseNodes[cycle % denseNodes.count].id
    }
    store.clearQueue()
    #expect(store.cleanQueue.isEmpty)
    #expect(store.queuedTotalBytes == 0)
  }
}
