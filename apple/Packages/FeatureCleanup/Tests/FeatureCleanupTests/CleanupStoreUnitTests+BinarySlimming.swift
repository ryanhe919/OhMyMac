// 验证应用语言包与通用二进制瘦身的默认关闭、永不自动勾选、不可绕过确认门禁与 SQLite 活动持久化。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCleanup

extension CleanupStoreUnitTests {
  /// 验证清理配置默认关闭二进制瘦身且设置面板的保留语言解析能正确去重并忽略空白。
  @Test("Binary slimming defaults OFF and preserved language parser normalizes user input")
  func binarySlimmingConfigDefaultsAndLanguageParsing() {
    let defaultConfig = CleanupConfig()
    #expect(!defaultConfig.enableBinarySlimming)
    #expect(defaultConfig.preservedLanguages.isEmpty)

    let parsed = CleanupSettingsSheet.parsePreservedLanguages(" ja, zh-Hant，ko ; JA \n fr ")
    #expect(parsed == ["ja", "zh-Hant", "ko", "fr"])
    #expect(CleanupSettingsSheet.parsePreservedLanguages("  , ; \n ").isEmpty)

    let engine = StubCleanupEngine()
    let store = CleanupStore(engine: engine, mutationBus: WorkspaceMutationBus())
    #expect(!store.config.enableBinarySlimming)
    var updated = store.config
    updated.enableBinarySlimming = true
    updated.preservedLanguages = parsed
    store.saveConfig(updated)
    #expect(store.config.enableBinarySlimming)
    #expect(store.config.preservedLanguages == ["ja", "zh-Hant", "ko", "fr"])
    store.resetDefaultConfig()
    #expect(!store.config.enableBinarySlimming)
    #expect(store.config.preservedLanguages.isEmpty)
  }

  /// 验证即便报告异常标记为安全与推荐勾选，语言包与通用二进制瘦身也绝不会被默认勾选或安全全选。
  @Test("Binary slimming actions are never auto-selected by defaults or selectAllSafe")
  func binarySlimmingActionsNeverAutoSelected() {
    let malformedLang = CleanupItem(
      id: "slimming:lproj:/Applications/Demo.app",
      category: .systemAndAppCaches,
      subcategory: "应用冗余语言包",
      title: "Demo · 冗余语言包（3 项）",
      targetPath: "/Applications/Demo.app",
      resourceID: "lproj:fr.lproj,de.lproj",
      sizeBytes: 12_000_000,
      risk: .safe,
      action: .removeAppLanguages,
      recommendedSelected: true,
      reason: "Malformed probe"
    )
    let malformedThin = CleanupItem(
      id: "slimming:binary:/Applications/Demo.app",
      category: .systemAndAppCaches,
      subcategory: "通用二进制架构瘦身",
      title: "Demo · 通用二进制瘦身（移除 x86_64）",
      targetPath: "/Applications/Demo.app",
      resourceID: "thin:arm64:Contents/MacOS/Demo",
      sizeBytes: 34_000_000,
      risk: .safe,
      action: .thinUniversalBinary,
      recommendedSelected: true,
      reason: "Malformed probe"
    )
    let protectedApp = CleanupItem(
      id: "slimming:binary:/Applications/Signed.app",
      category: .systemAndAppCaches,
      subcategory: "通用二进制架构瘦身",
      title: "Signed · 通用二进制瘦身（移除 x86_64）",
      targetPath: "/Applications/Signed.app",
      resourceID: "advisory:slimming:binary:/Applications/Signed.app",
      sizeBytes: 45_000_000,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "Hardened Runtime protected",
      protectionReason: "已启用 Hardened Runtime（0x10000）"
    )
    let report = MockOhMyMacEngine.makeReport(
      items: [malformedLang, malformedThin, protectedApp],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let engine = StubCleanupEngine()
    let store = CleanupStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())

    #expect(store.selectedIDs.isEmpty)
    store.selectAllSafeInCurrentFilter()
    #expect(store.selectedIDs.isEmpty)

    store.toggleSelection(for: protectedApp)
    #expect(!store.selectedIDs.contains(protectedApp.id))
    #expect(!protectedApp.isSelectable)
  }

  /// 验证应用语言包与通用二进制瘦身受不可绕过二次确认门禁保护并保留精确回收字节数。
  @Test("Binary slimming requires double confirmation and preserves exact reclaimed bytes")
  func binarySlimmingConfirmationGateAndExactReclaimedBytes() async {
    let langItem = makeSlimmingLanguageItem(sizeBytes: 18_000_000)
    let thinItem = makeSlimmingBinaryItem(sizeBytes: 40_000_000)
    let report = MockOhMyMacEngine.makeReport(
      items: [langItem, thinItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let engine = StubCleanupEngine(
      reclaimedBytesByItemID: [
        langItem.id: 17_654_321,
        thinItem.id: 38_111_222,
      ]
    )
    let store = CleanupStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())

    #expect(store.selectedIDs.isEmpty)
    store.toggleSelection(for: langItem)
    store.toggleSelection(for: thinItem)
    #expect(store.requiresIrreversibleConfirmation)
    #expect(store.hasSelectedDestructiveSystemActions)
    #expect(store.hasSelectedBinarySlimmingActions)
    #expect(!store.hasSelectedTrashOrSnapshotActions)
    #expect(!store.canExecute(items: store.selectedItems, confirmedIrreversible: false))

    let blocked = await store.executeSelectedCleanup()
    #expect(blocked.succeededCount == 0)
    #expect(blocked.failedCount == 2)
    #expect(blocked.freedBytes == 0)
    #expect(engine.executedCLIRequests.isEmpty)
    #expect(engine.recordedActivities.isEmpty)
    #expect(store.selectionGuardNotice != nil)

    let confirmed = await store.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(confirmed.succeededCount == 2)
    #expect(confirmed.failedCount == 0)
    #expect(confirmed.freedBytes == 17_654_321 + 38_111_222)
    #expect(engine.executedCLIRequests.count == 2)
    #expect(engine.recordedActivities.count == 1)
    #expect(engine.recordedActivities[0].module == .cleanup)
    #expect(engine.recordedActivities[0].action == "app_binary_slimming")
    #expect(engine.recordedActivities[0].reclaimedBytes == 17_654_321 + 38_111_222)
    #expect(engine.recordedActivities[0].status == .succeeded)

    let zeroEngine = StubCleanupEngine(reclaimedBytesByItemID: [langItem.id: 0])
    let zeroReport = MockOhMyMacEngine.makeReport(
      items: [langItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let zeroStore = CleanupStore(
      engine: zeroEngine, initialReport: zeroReport, mutationBus: WorkspaceMutationBus())
    zeroStore.toggleSelection(for: langItem)
    let zeroSummary = await zeroStore.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(zeroSummary.succeededCount == 1)
    #expect(zeroSummary.freedBytes == 0)
    #expect(zeroEngine.recordedActivities[0].reclaimedBytes == 0)
  }

  /// 验证通过真实隔离内存 SQLite 引擎执行受保护应用拒绝与瘦身失败时准确记录失败活动历史。
  @Test("Binary slimming execution logs ActivityEvent to SQLite via RustOhMyMacEngine")
  func binarySlimmingLogsActivityEventToSqlite() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let blockedItem = CleanupItem(
      id: "slimming:lproj:/System/Applications/Safari.app",
      category: .systemAndAppCaches,
      subcategory: "应用冗余语言包",
      title: "Safari · 冗余语言包",
      targetPath: "/System/Applications/Safari.app",
      resourceID: "lproj:fr.lproj",
      sizeBytes: 10_000_000,
      risk: .reviewRequired,
      action: .removeAppLanguages,
      recommendedSelected: false,
      reason: "Protected system app probe"
    )
    let report = MockOhMyMacEngine.makeReport(
      items: [blockedItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let store = CleanupStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())
    store.toggleSelection(for: blockedItem)

    let summary = await store.executeSelectedCleanup(confirmedIrreversible: true)
    #expect(summary.succeededCount == 0)
    #expect(summary.failedCount == 1)
    #expect(summary.freedBytes == 0)

    let persisted = try engine.listActivities(limit: 10, module: .cleanup)
    #expect(persisted.count == 1)
    #expect(persisted[0].module == .cleanup)
    #expect(persisted[0].action == "app_binary_slimming")
    #expect(persisted[0].reclaimedBytes == 0)
    #expect(persisted[0].status == .failed)
  }

  /// 验证单条瘦身项忽略按条目唯一标识持久化且受保护标签准确区分代码签名保护与运行中或权限保护。
  @Test("Slimming ignore uses item ID granularity and badge helper distinguishes protection kinds")
  func slimmingIgnoreGranularityAndProtectionClassification() {
    let langItem = makeSlimmingLanguageItem(sizeBytes: 12_000_000)
    let binItem = makeSlimmingBinaryItem(sizeBytes: 24_000_000)
    let report = MockOhMyMacEngine.makeReport(
      items: [langItem, binItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let engine = StubCleanupEngine()
    let store = CleanupStore(
      engine: engine, initialReport: report, mutationBus: WorkspaceMutationBus())

    store.ignoreItem(langItem)
    #expect(engine.ignoredKeys == [langItem.id])
    #expect(!engine.ignoredKeys.contains(langItem.targetPath))
    #expect(store.allItems.map(\.id) == [binItem.id])

    let signedLocked = CleanupItem(
      id: "slimming:binary:/Applications/Signed.app",
      category: .systemAndAppCaches,
      subcategory: "通用二进制架构瘦身",
      title: "Signed",
      targetPath: "/Applications/Signed.app",
      resourceID: "advisory:slimming:binary:/Applications/Signed.app",
      sizeBytes: 10_000,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "Signed",
      protectionReason: "已启用 Hardened Runtime（0x10000）"
    )
    let runningLocked = CleanupItem(
      id: "slimming:binary:/Applications/Running.app",
      category: .systemAndAppCaches,
      subcategory: "通用二进制架构瘦身",
      title: "Running",
      targetPath: "/Applications/Running.app",
      resourceID: "advisory:slimming:binary:/Applications/Running.app",
      sizeBytes: 10_000,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "Running",
      protectionReason: "应用正在运行（Running），请先完全退出后再执行瘦身"
    )
    let readonlyLocked = CleanupItem(
      id: "slimming:binary:/Applications/RootOwned.app",
      category: .systemAndAppCaches,
      subcategory: "通用二进制架构瘦身",
      title: "RootOwned",
      targetPath: "/Applications/RootOwned.app",
      resourceID: "advisory:slimming:binary:/Applications/RootOwned.app",
      sizeBytes: 10_000,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "ReadOnly",
      protectionReason: "应用由 root 管理员拥有，当前用户无权直接修改包内容"
    )
    #expect(isCodeSignProtectionItem(signedLocked))
    #expect(!isCodeSignProtectionItem(runningLocked))
    #expect(!isCodeSignProtectionItem(readonlyLocked))
  }

  /// 构造应用冗余语言包瘦身测试候选项。
  private func makeSlimmingLanguageItem(sizeBytes: UInt64) -> CleanupItem {
    CleanupItem(
      id: "slimming:lproj:/Applications/OpenTool.app",
      category: .systemAndAppCaches,
      subcategory: "应用冗余语言包",
      title: "OpenTool · 冗余语言包（4 项）",
      targetPath: "/Applications/OpenTool.app",
      resourceID: "lproj:de.lproj,es.lproj,fr.lproj,it.lproj",
      sizeBytes: sizeBytes,
      risk: .reviewRequired,
      action: .removeAppLanguages,
      recommendedSelected: false,
      reason: "Test language pack slimming"
    )
  }

  /// 构造应用通用二进制架构瘦身测试候选项。
  private func makeSlimmingBinaryItem(sizeBytes: UInt64) -> CleanupItem {
    CleanupItem(
      id: "slimming:binary:/Applications/OpenTool.app",
      category: .systemAndAppCaches,
      subcategory: "通用二进制架构瘦身",
      title: "OpenTool · 通用二进制瘦身（移除 x86_64）",
      targetPath: "/Applications/OpenTool.app",
      resourceID: "thin:arm64:Contents/MacOS/OpenTool",
      sizeBytes: sizeBytes,
      risk: .reviewRequired,
      action: .thinUniversalBinary,
      recommendedSelected: false,
      reason: "Test universal binary slimming"
    )
  }
}
