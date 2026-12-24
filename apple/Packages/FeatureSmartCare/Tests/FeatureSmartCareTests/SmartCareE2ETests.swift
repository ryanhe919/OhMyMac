// 端到端闭环验证：智能养护扫描 -> 安全移入废纸篓 -> SQLite 活动持久化写入 -> 我的活动实时呈现。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSmartCare

/// 覆盖智能养护经由真实 Rust UniFFI 引擎与 SQLite 持久化闭环的端到端测试套件。
@MainActor
@Suite("E2E: FeatureSmartCare Closed Loop", .serialized)
struct SmartCareE2ETests {
  /// 验证真实引擎扫描、安全文件移入废纸篓、SQLite 活动落盘并在我的活动与趋势图中完整呈现。
  @Test("Smart Care scan -> safe Trash execution -> SQLite ActivityEvent reflected in My Activity")
  func smartCareScanExecuteAndPersistActivityClosedLoop() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let sandboxDir = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sc-e2e-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandboxDir, withIntermediateDirectories: true)
    let safeTempFile = sandboxDir.appendingPathComponent("safe-cache-\(UUID().uuidString).bin")
    let payload = Data(repeating: 0x5A, count: 8_192)
    try payload.write(to: safeTempFile)
    let trashedCandidate = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(".Trash")
      .appendingPathComponent(safeTempFile.lastPathComponent)
    defer {
      try? FileManager.default.removeItem(at: sandboxDir)
      try? FileManager.default.removeItem(at: trashedCandidate)
    }

    let store = SmartCareStore(engine: engine, autoLoadPersisted: true)
    #expect(store.activities.isEmpty)
    #expect(store.activitySummary.totalEvents == 0)

    let scanPrefs = SmartCarePreferences(
      includeCleanup: false,
      includeProtection: true,
      includePerformance: true,
      includeUpdates: false,
      includeClutter: false,
      deepScanEnabled: false
    )
    await store.runScan(preferencesOverride: scanPrefs)
    let scannedReport = try #require(store.report)
    #expect(scannedReport.cards.count == 5)

    let safeItem = CleanupItem(
      id: "e2e:safe:trash",
      category: .systemAndAppCaches,
      subcategory: "User Cache",
      title: safeTempFile.lastPathComponent,
      targetPath: safeTempFile.path,
      resourceID: safeTempFile.path,
      sizeBytes: UInt64(payload.count),
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "E2E safe cache fixture"
    )
    let unsafeDestructiveItem = CleanupItem(
      id: "e2e:unsafe:trash-empty",
      category: .systemAndAppCaches,
      subcategory: "Trash",
      title: "Empty Volume Trash",
      targetPath: "/Users/e2e/.Trash",
      resourceID: "trash:vol",
      sizeBytes: 99_999,
      risk: .safe,
      action: .emptyTrashVolume,
      recommendedSelected: true,
      reason: "Must never be auto-executed"
    )

    let enrichedReport = SmartCareReport(
      cards: scannedReport.cards,
      healthScore: scannedReport.healthScore,
      totalReclaimableBytes: safeItem.sizeBytes + unsafeDestructiveItem.sizeBytes,
      safeReclaimableBytes: safeItem.sizeBytes,
      totalIssueCount: 2,
      safeActionableItemIDs: [safeItem.id, unsafeDestructiveItem.id],
      cleanupReport: CleanupScanReport(
        items: [safeItem, unsafeDestructiveItem],
        categorySummaries: [],
        totalReclaimableBytes: safeItem.sizeBytes + unsafeDestructiveItem.sizeBytes,
        safeReclaimableBytes: safeItem.sizeBytes
      ),
      recommendations: scannedReport.recommendations,
      scannedAtEpochSecs: scannedReport.scannedAtEpochSecs,
      durationMs: scannedReport.durationMs
    )
    store.report = enrichedReport

    let summary = await store.executeSafeCleanup()
    #expect(summary.succeededCount == 1)
    #expect(summary.failedCount == 0)
    #expect(summary.skippedUnsafeCount == 1)
    #expect(summary.freedBytes == UInt64(payload.count))
    #expect(!FileManager.default.fileExists(atPath: safeTempFile.path))

    let persistedEvents = try engine.listActivities(limit: 20, module: .smartCare)
    #expect(persistedEvents.count == 1)
    #expect(persistedEvents[0].module == .smartCare)
    #expect(persistedEvents[0].action == "smart_care_safe_clean")
    #expect(persistedEvents[0].reclaimedBytes == UInt64(payload.count))
    #expect(persistedEvents[0].itemCount == 1)
    #expect(persistedEvents[0].status == .succeeded)

    #expect(store.activities.count == 1)
    #expect(store.activitySummary.totalEvents == 1)
    #expect(store.activitySummary.totalReclaimedBytes == UInt64(payload.count))
    #expect(store.activityTrendPoints.count == 1)
    #expect(store.activityTrendPoints[0].reclaimedBytes == UInt64(payload.count))
  }
}
