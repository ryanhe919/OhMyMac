// 验证不可用 Xcode 模拟器命令行清理动作、系统垃圾子分类筛选及扫描警告横幅状态流转。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCleanup

extension CleanupStoreUnitTests {
  /// 验证不可用模拟器清理项归属不可逆 CLI 确认队列并可通过引擎执行且汇总释放空间。
  @Test("Xcode unavailable simulator prune executes via CLI path and aggregates reclaimed bytes")
  func xcodeUnavailableSimulatorPruneFlow() async {
    let simPruneItem = CleanupItem(
      id: "xcode:simctl_unavailable",
      category: .xcodeAppleDev,
      subcategory: "CoreSimulator 模拟器",
      title: "清理 3 个不可用的旧版 iOS 模拟器",
      targetPath: "/Users/test/Library/Developer/CoreSimulator/Devices",
      resourceID: "xcode:simctl_unavailable",
      sizeBytes: 640_000_000,
      risk: .safe,
      action: .xcodeUnavailableSimulatorsPrune,
      recommendedSelected: true,
      reason: "可通过 xcrun simctl delete unavailable 一键清理"
    )
    let fdaAdvisoryItem = CleanupItem(
      id: "ios_backup:fda_required",
      category: .systemAndAppCaches,
      subcategory: "iOS 设备备份",
      title: "iOS 设备备份目录受完全磁盘访问权限保护",
      targetPath: "/Users/test/Library/Application Support/MobileSync/Backup",
      resourceID: "ios_backup:fda_required",
      sizeBytes: 0,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "缺少完全磁盘访问权限",
      protectionReason: "缺少「完全磁盘访问权限」，已自动跳过 iOS 备份目录"
    )
    let brokenPrefItem = CleanupItem(
      id: "broken_pref:/Users/test/Library/Preferences/com.example.broken.plist",
      category: .systemAndAppCaches,
      subcategory: "损坏的偏好设置",
      title: "com.example.broken.plist",
      targetPath: "/Users/test/Library/Preferences/com.example.broken.plist",
      resourceID: "/Users/test/Library/Preferences/com.example.broken.plist",
      sizeBytes: 4_096,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "无法解析为有效 Plist"
    )
    let baseReport = MockOhMyMacEngine.makeReport(
      items: [simPruneItem, fdaAdvisoryItem, brokenPrefItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let reportWithWarnings = CleanupScanReport(
      items: baseReport.items,
      categorySummaries: baseReport.categorySummaries,
      totalReclaimableBytes: baseReport.totalReclaimableBytes,
      safeReclaimableBytes: baseReport.safeReclaimableBytes,
      warnings: ["无权读取 iOS 设备备份目录，授予「完全磁盘访问权限」后可扫描旧设备备份"]
    )

    let engine = StubCleanupEngine(nextScanReport: reportWithWarnings)
    let store = CleanupStore(
      engine: engine, initialReport: reportWithWarnings, mutationBus: WorkspaceMutationBus())

    #expect(CleanupActionKind.xcodeUnavailableSimulatorsPrune.isIrreversibleCLI)
    #expect(!CleanupActionKind.xcodeUnavailableSimulatorsPrune.displayName.isEmpty)
    #expect(store.selectedIDs == [simPruneItem.id])
    #expect(store.selectedIrreversibleCLIItems.map(\.id) == [simPruneItem.id])
    #expect(store.selectedTrashItems.isEmpty)
    #expect(!store.canSelect(fdaAdvisoryItem))
    #expect(store.canSelect(brokenPrefItem))

    #expect(store.visibleWarnings.count == 1)
    store.dismissWarnings()
    #expect(store.visibleWarnings.isEmpty)

    let summary = await store.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(summary.succeededCount == 1)
    #expect(summary.failedCount == 0)
    #expect(summary.freedBytes == simPruneItem.sizeBytes)
    #expect(engine.executedCLIRequests.count == 1)
    #expect(engine.executedCLIRequests.first?.action == .xcodeUnavailableSimulatorsPrune)
    #expect(engine.executedCLIRequests.first?.resourceID == "xcode:simctl_unavailable")
    #expect(!store.allItems.contains(where: { $0.id == simPruneItem.id }))

    await store.scan()
    #expect(store.visibleWarnings.count == 1)

    store.ignoreItem(fdaAdvisoryItem)
    #expect(engine.ignoredKeys == [fdaAdvisoryItem.resourceID])
    #expect(!engine.ignoredKeys.contains(fdaAdvisoryItem.targetPath))
  }
}
