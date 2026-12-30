// 端到端闭环验证：智能养护真实扫描 -> 安全移入废纸篓 -> Rust 快照裁剪 -> SQLite 落盘与重启恢复。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSmartCare

/// 覆盖智能养护经由真实 Rust UniFFI 引擎与 SQLite 持久化闭环的端到端测试套件。
@MainActor
@Suite("E2E: FeatureSmartCare Closed Loop", .serialized)
struct SmartCareE2ETests {
  /// 验证真实引擎扫描重复文件、安全移入废纸篓、裁剪快照并由新状态容器恢复最新评分与活动记录。
  @Test("Smart Care scan -> safe Trash -> Rust prune -> SQLite reload reflected in My Activity")
  func smartCareScanExecutePruneAndReloadClosedLoop() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let sandboxDir = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sc-e2e-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandboxDir, withIntermediateDirectories: true)
    let canonicalSandbox = sandboxDir.resolvingSymlinksInPath()
    let dupA = canonicalSandbox.appendingPathComponent("dup-alpha.bin")
    let dupB = canonicalSandbox.appendingPathComponent("dup-beta.bin")
    let payload = Data(repeating: 0x5A, count: 16_384)
    try payload.write(to: dupA)
    try payload.write(to: dupB)
    let trashDir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".Trash")
    defer {
      try? FileManager.default.removeItem(at: canonicalSandbox)
      try? FileManager.default.removeItem(
        at: trashDir.appendingPathComponent(dupA.lastPathComponent)
      )
      try? FileManager.default.removeItem(
        at: trashDir.appendingPathComponent(dupB.lastPathComponent)
      )
    }

    let isolatedConfig = CleanupConfig(
      staleProjectDays: 30,
      projectRoots: [],
      autoDetectProjectRoots: false,
      scanDirectories: [canonicalSandbox.path],
      duplicateMinBytes: 1_024,
      largeFileMinBytes: 1_073_741_824,
      largeFileInactiveDays: 365,
      dockerUnusedDays: 365,
      xcodeDerivedDataDays: 365,
      enabledCategories: [.duplicateFiles],
      ignoredPaths: []
    )
    _ = try engine.saveCleanupConfig(isolatedConfig)

    let store = SmartCareStore(
      engine: engine, autoLoadPersisted: true, mutationBus: WorkspaceMutationBus())
    #expect(store.activities.isEmpty)
    #expect(store.activitySummary.totalEvents == 0)

    let scanPrefs = SmartCarePreferences(
      includeCleanup: false,
      includeProtection: true,
      includePerformance: true,
      includeUpdates: false,
      includeClutter: true,
      deepScanEnabled: false
    )
    await store.runScan(preferencesOverride: scanPrefs)
    let scannedReport = try #require(store.report)
    #expect(scannedReport.cards.count == 5)
    #expect(store.safeExecutableItems.count == 1)
    let safeTargetPath = try #require(store.safeExecutableItems.first?.targetPath)

    let summary = await store.executeSafeCleanup()
    #expect(summary.succeededCount == 1)
    #expect(summary.failedCount == 0)
    #expect(summary.freedBytes == UInt64(payload.count))
    #expect(!FileManager.default.fileExists(atPath: safeTargetPath))
    #expect(store.safeExecutableItems.isEmpty)

    let enginePruned = try #require(try engine.lastSmartCareReport())
    #expect(enginePruned.safeActionableItemIDs.isEmpty)
    let declutterCard = try #require(enginePruned.cards.first { $0.dimension == .declutter })
    #expect(declutterCard.issueCount == 0)
    #expect(declutterCard.reclaimableBytes == 0)

    let reloadedStore = SmartCareStore(
      engine: engine, autoLoadPersisted: true, mutationBus: WorkspaceMutationBus())
    #expect(reloadedStore.safeExecutableItems.isEmpty)
    #expect(reloadedStore.report?.safeActionableItemIDs.isEmpty == true)
    #expect(reloadedStore.healthScore == (try engine.macHealthScore()))
    #expect(reloadedStore.activities.count == 1)
    #expect(reloadedStore.activities[0].module == .smartCare)
    #expect(reloadedStore.activities[0].action == "smart_care_safe_clean")
    #expect(reloadedStore.activities[0].reclaimedBytes == UInt64(payload.count))
    #expect(reloadedStore.activities[0].status == .succeeded)
    #expect(reloadedStore.activitySummary.totalEvents == 1)
    #expect(reloadedStore.activitySummary.totalReclaimedBytes == UInt64(payload.count))
    #expect(reloadedStore.activityTrendPoints.count == 1)
    #expect(reloadedStore.activityTrendPoints[0].reclaimedBytes == UInt64(payload.count))
  }
}
