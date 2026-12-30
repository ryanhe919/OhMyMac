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
    let store = CleanupStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())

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
    let trashStore = CleanupStore(
      engine: trashEngine, initialReport: trashReport, mutationBus: WorkspaceMutationBus())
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
    let tmStore = CleanupStore(
      engine: tmEngine, initialReport: tmReport, mutationBus: WorkspaceMutationBus())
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
    let store = CleanupStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())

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

  /// 验证已为空的废纸篓返回零释放字节且绝不回退至过期的扫描估算体积，局部受阻释放时活动状态记为部分完成。
  @Test(
    "EmptyTrashVolume preserves exact zero reclaimed bytes and marks partial reclaim as partial")
  func emptyTrashExactBytesAndPartialActivityStatus() async {
    let alreadyEmptyTrash = makeEmptyTrashItem(sizeBytes: 99_000_000)
    let emptyReport = MockOhMyMacEngine.makeReport(
      items: [alreadyEmptyTrash],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let zeroEngine = StubCleanupEngine(reclaimedBytesByItemID: [alreadyEmptyTrash.id: 0])
    let zeroStore = CleanupStore(
      engine: zeroEngine, initialReport: emptyReport, mutationBus: WorkspaceMutationBus())
    zeroStore.toggleSelection(for: alreadyEmptyTrash)

    let zeroSummary = await zeroStore.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(zeroSummary.succeededCount == 1)
    #expect(zeroSummary.failedCount == 0)
    #expect(zeroSummary.freedBytes == 0)
    #expect(zeroEngine.recordedActivities.count == 1)
    #expect(zeroEngine.recordedActivities[0].reclaimedBytes == 0)
    #expect(zeroEngine.recordedActivities[0].status == .succeeded)

    let partialTrash = makeEmptyTrashItem(sizeBytes: 50_000_000)
    let partialReport = MockOhMyMacEngine.makeReport(
      items: [partialTrash],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let partialEngine = StubCleanupEngine(
      failedCLIItemIDs: [partialTrash.id],
      reclaimedBytesByItemID: [partialTrash.id: 12_345]
    )
    let partialStore = CleanupStore(
      engine: partialEngine, initialReport: partialReport, mutationBus: WorkspaceMutationBus())
    partialStore.toggleSelection(for: partialTrash)

    let partialSummary = await partialStore.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(partialSummary.succeededCount == 0)
    #expect(partialSummary.failedCount == 1)
    #expect(partialSummary.freedBytes == 12_345)
    #expect(partialEngine.recordedActivities.count == 1)
    #expect(partialEngine.recordedActivities[0].reclaimedBytes == 12_345)
    #expect(partialEngine.recordedActivities[0].status == .partial)
  }

  /// 验证纵深防御阻止畸形报告将不可逆系统清理动作自动预选或纳入安全全选，且忽略只读提示不会前缀屏蔽真实目录。
  @Test(
    "Malformed reports never auto-select destructive actions, advisory ignores use resourceID, and zero-byte TM renders purgeable"
  )
  func defenseInDepthSelectionAdvisoryIgnoreAndZeroByteFormatting() {
    let malformedTrash = CleanupItem(
      id: "trash:malformed",
      category: .systemAndAppCaches,
      subcategory: "废纸篓清理",
      title: "Malformed Safe Trash",
      targetPath: "/Users/test/.Trash",
      resourceID: "/Users/test/.Trash",
      sizeBytes: 10_000,
      risk: .safe,
      action: .emptyTrashVolume,
      recommendedSelected: true,
      reason: "Malformed report probe"
    )
    let malformedTM = CleanupItem(
      id: "tm:malformed",
      category: .systemAndAppCaches,
      subcategory: "Time Machine 本地快照",
      title: "Malformed Safe TM",
      targetPath: "timemachine://thin/default",
      resourceID: "tm:thin:default",
      sizeBytes: 0,
      risk: .safe,
      action: .timeMachineThinSnapshots,
      recommendedSelected: true,
      reason: "Malformed report probe"
    )
    let fdaAdvisory = CleanupItem(
      id: "advisory:mail_fda_restricted",
      category: .systemAndAppCaches,
      subcategory: "Apple Mail 附件",
      title: "Apple Mail 附件目录访问受限",
      targetPath: "/Users/test/Library/Mail",
      resourceID: "advisory:mail_fda_restricted",
      sizeBytes: 0,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "FDA required"
    )
    let report = MockOhMyMacEngine.makeReport(
      items: [malformedTrash, malformedTM, fdaAdvisory],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let engine = StubCleanupEngine()
    let store = CleanupStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())

    #expect(store.selectedIDs.isEmpty)
    store.selectAllSafeInCurrentFilter()
    #expect(store.selectedIDs.isEmpty)

    store.ignoreItem(fdaAdvisory)
    #expect(engine.ignoredKeys == ["advisory:mail_fda_restricted"])
    #expect(!store.config.ignoredPaths.contains("/Users/test/Library/Mail"))

    let tmDisplay = formattedItemSize(malformedTM, zeroByteFallbackKey: "cleanup.row.advisory")
    #expect(tmDisplay == L10n.tr("cleanup.row.purgeable"))
    #expect(tmDisplay != formatBytes(0))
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
