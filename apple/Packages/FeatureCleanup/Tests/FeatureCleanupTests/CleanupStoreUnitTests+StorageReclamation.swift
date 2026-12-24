// 验证 Apple Mail 附件、全卷废纸篓清倒与 Time Machine 快照瘦身的二次确认门禁及活动历史持久化。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCleanup

extension CleanupStoreUnitTests {
  /// 验证清倒废纸篓与 Time Machine 快照瘦身默认不预选且在未完成二次确认时无法绕过执行门禁。
  @Test("Empty Trash and Time Machine actions cannot bypass double-confirmation gate")
  func destructiveActionsCannotBypassConfirmationGate() async {
    let trashBin = makeEmptyTrashItem(sizeBytes: 42_000_000)
    let tmThin = makeTimeMachineItem()
    let mailDownload = makeMailDownloadItem(
      path: "/private/tmp/mail-nonexistent-guard-test.pdf",
      sizeBytes: 2_048_000
    )
    let report = MockOhMyMacEngine.makeReport(
      items: [trashBin, tmThin, mailDownload],
      dockerRuntime: nil,
      dockerAvailable: false
    )

    let engine = StubCleanupEngine()
    let store = CleanupStore(engine: engine, initialReport: report)

    #expect(!store.selectedIDs.contains(trashBin.id))
    #expect(!store.selectedIDs.contains(tmThin.id))
    #expect(store.selectedIDs.contains(mailDownload.id))
    #expect(!store.requiresIrreversibleConfirmation)

    store.toggleSelection(for: trashBin)
    store.toggleSelection(for: tmThin)
    #expect(store.requiresIrreversibleConfirmation)
    #expect(store.hasSelectedDestructiveSystemActions)
    #expect(!store.canExecute(items: store.selectedItems, confirmedIrreversible: false))
    #expect(store.canExecute(items: store.selectedItems, confirmedIrreversible: true))

    let blockedDefault = await store.executeSelectedCleanup()
    #expect(blockedDefault.succeededCount == 0)
    #expect(blockedDefault.failedCount == 2)
    #expect(blockedDefault.freedBytes == 0)
    #expect(engine.executedCLIRequests.isEmpty)
    #expect(engine.validatedPaths.isEmpty)
    #expect(engine.recordedActivities.isEmpty)
    #expect(store.selectionGuardNotice != nil)

    let blockedExplicitFalse = await store.executeSelectedCleanup(confirmedIrreversible: false)
    #expect(blockedExplicitFalse.succeededCount == 0)
    #expect(blockedExplicitFalse.failedCount == 2)
    #expect(engine.executedCLIRequests.isEmpty)
    #expect(engine.recordedActivities.isEmpty)
  }

  /// 验证完成二次确认后全卷废纸篓清倒与 Time Machine 快照瘦身均正常执行并写入清理活动历史。
  @Test("Confirmed Empty Trash and Time Machine executions record cleanup activities")
  func confirmedDestructiveExecutionsRecordActivityEvents() async {
    let trashBin = makeEmptyTrashItem(sizeBytes: 50_000_000)
    let trashReport = MockOhMyMacEngine.makeReport(
      items: [trashBin],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let trashEngine = StubCleanupEngine(reclaimedBytesByItemID: [trashBin.id: 48_123_456])
    let trashStore = CleanupStore(engine: trashEngine, initialReport: trashReport)
    trashStore.toggleSelection(for: trashBin)

    let trashSummary = await trashStore.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(trashSummary.succeededCount == 1)
    #expect(trashSummary.failedCount == 0)
    #expect(trashSummary.freedBytes == 48_123_456)
    #expect(trashEngine.executedCLIRequests.count == 1)
    #expect(trashEngine.executedCLIRequests[0].action == .emptyTrashVolume)
    #expect(trashEngine.recordedActivities.count == 1)
    #expect(trashEngine.recordedActivities[0].module == .cleanup)
    #expect(trashEngine.recordedActivities[0].action == "empty_trash_volume")
    #expect(trashEngine.recordedActivities[0].reclaimedBytes == 48_123_456)
    #expect(trashEngine.recordedActivities[0].status == .succeeded)

    let tmItem = makeTimeMachineItem()
    let tmReport = MockOhMyMacEngine.makeReport(
      items: [tmItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let tmEngine = StubCleanupEngine()
    let tmStore = CleanupStore(engine: tmEngine, initialReport: tmReport)
    tmStore.toggleSelection(for: tmItem)

    let tmSummary = await tmStore.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(tmSummary.succeededCount == 1)
    #expect(tmSummary.failedCount == 0)
    #expect(tmEngine.executedCLIRequests.count == 1)
    #expect(tmEngine.executedCLIRequests[0].action == .timeMachineThinSnapshots)
    #expect(tmEngine.recordedActivities.count == 1)
    #expect(tmEngine.recordedActivities[0].module == .cleanup)
    #expect(tmEngine.recordedActivities[0].action == "timemachine_thin")
    #expect(tmEngine.recordedActivities[0].status == .succeeded)
  }

  /// 验证 Apple Mail 附件清理执行后会经由真实隔离 SQLite 持久化记录清理活动历史。
  @Test("Mail attachment cleanup persists ActivityEvent to SQLite via RustOhMyMacEngine")
  func mailAttachmentCleanupPersistsActivityToSqlite() async throws {
    let tempDir = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-mail-act-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    let attachmentFile = tempDir.appendingPathComponent("mail-att-\(UUID().uuidString).pdf")
    try Data(repeating: 0x3C, count: 4_096).write(to: attachmentFile)
    let trashedCandidate = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(".Trash")
      .appendingPathComponent(attachmentFile.lastPathComponent)
    defer {
      try? FileManager.default.removeItem(at: tempDir)
      try? FileManager.default.removeItem(at: trashedCandidate)
    }

    let mailItem = makeMailDownloadItem(path: attachmentFile.path, sizeBytes: 4_096)
    let report = MockOhMyMacEngine.makeReport(
      items: [mailItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let engine = try RustOhMyMacEngine(inMemory: true)
    let store = CleanupStore(engine: engine, initialReport: report)

    #expect(store.selectedIDs == [mailItem.id])
    #expect(!store.requiresIrreversibleConfirmation)

    let summary = await store.executeSelectedCleanup()
    #expect(summary.succeededCount == 1)
    #expect(summary.failedCount == 0)
    #expect(summary.freedBytes == 4_096)

    let persisted = try engine.listActivities(limit: 10, module: .cleanup)
    #expect(persisted.count == 1)
    #expect(persisted[0].module == .cleanup)
    #expect(persisted[0].action == "mail_attachments_cleanup")
    #expect(persisted[0].reclaimedBytes == 4_096)
    #expect(persisted[0].itemCount == 1)
    #expect(persisted[0].status == .succeeded)
  }

  /// 构造单卷废纸篓清倒测试候选项。
  private func makeEmptyTrashItem(sizeBytes: UInt64) -> CleanupItem {
    CleanupItem(
      id: "trash:volume:startup",
      category: .systemAndAppCaches,
      subcategory: "废纸篓清理",
      title: "系统盘废纸篓（3 项）",
      targetPath: "/Users/test/.Trash",
      resourceID: "/Users/test/.Trash",
      sizeBytes: sizeBytes,
      risk: .reviewRequired,
      action: .emptyTrashVolume,
      recommendedSelected: false,
      reason: "Test trash bin"
    )
  }

  /// 构造 Time Machine 本地快照瘦身测试候选项。
  private func makeTimeMachineItem() -> CleanupItem {
    CleanupItem(
      id: "tm:thin:default",
      category: .systemAndAppCaches,
      subcategory: "Time Machine 本地快照",
      title: "瘦身全部本地 Time Machine 快照（共 2 个）",
      targetPath: "timemachine://thin/default",
      resourceID: "tm:thin:default",
      sizeBytes: 0,
      risk: .reviewRequired,
      action: .timeMachineThinSnapshots,
      recommendedSelected: false,
      reason: "Test Time Machine thinning"
    )
  }

  /// 构造 Apple Mail 下载缓存附件测试候选项。
  private func makeMailDownloadItem(path: String, sizeBytes: UInt64) -> CleanupItem {
    CleanupItem(
      id: "mail:download:\(path)",
      category: .systemAndAppCaches,
      subcategory: "Apple Mail 下载缓存",
      title: "Mail 附件缓存 · report.pdf",
      targetPath: path,
      resourceID: path,
      sizeBytes: sizeBytes,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Safe mail download cache"
    )
  }
}
