// 补充覆盖深度清理模型元数据、格式化守卫、已消失文件同步、主副本自动补位与忙碌期事件补刷测试。

import AppKit
import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCleanup

/// 覆盖深度清理类型元数据、格式化规则、已消失条目对账与跨模块同步边界的测试套件。
@MainActor
@Suite("Unit: FeatureCleanup Deep Coverage")
struct CleanupStoreCoverageTests {
  /// 构造单条常规或命令行清理测试条目。
  private func makeItem(
    id: String,
    category: CleanupCategory,
    path: String,
    sizeBytes: UInt64 = 1_000_000,
    action: CleanupActionKind = .moveToTrash,
    risk: CleanupRiskLevel = .safe
  ) -> CleanupItem {
    CleanupItem(
      id: id,
      category: category,
      subcategory: "Test",
      title: "Item \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: sizeBytes,
      risk: risk,
      action: action,
      recommendedSelected: risk == .safe,
      reason: "Test reason"
    )
  }

  /// 构造重复文件分组测试条目。
  private func makeDuplicateItem(
    id: String,
    path: String,
    groupID: String,
    isGroupPrimary: Bool
  ) -> CleanupItem {
    CleanupItem(
      id: id,
      category: .duplicateFiles,
      subcategory: "Dup",
      title: "Item \(id)",
      targetPath: path,
      resourceID: path,
      sizeBytes: 1_000_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: !isGroupPrimary,
      reason: "Duplicate copy",
      groupID: groupID,
      isGroupPrimary: isGroupPrimary
    )
  }

  /// 构造带保护原因说明的应用瘦身测试条目。
  private func makeSlimmingProtectedItem(id: String, reason: String?) -> CleanupItem {
    CleanupItem(
      id: id,
      category: .systemAndAppCaches,
      subcategory: "Slimming",
      title: "App \(id)",
      targetPath: "/Applications/Test.app",
      resourceID: "/Applications/Test.app",
      sizeBytes: 1_000_000,
      risk: .protected,
      action: .thinUniversalBinary,
      recommendedSelected: false,
      reason: "Binary slimming",
      protectionReason: reason
    )
  }

  /// 验证 CleanupFilter 与 CleanupSortOrder 全部枚举值的唯一标识、本地化标题及有效系统符号。
  @Test("CleanupFilter and CleanupSortOrder expose valid ids, localized titles, and SF Symbols")
  func filterAndSortOrderMetadataCoverage() {
    let allFilters = CleanupFilter.allCases
    #expect(allFilters.count == CleanupCategory.allCases.count + 1)
    #expect(Set(allFilters.map(\.id)).count == allFilters.count)
    #expect(CleanupFilter.all.id == "all")
    #expect(CleanupFilter.all.title == L10n.tr("cleanup.filter.all"))
    #expect(CleanupFilter.all.systemImage == "sparkles")

    for filter in allFilters {
      #expect(!filter.id.isEmpty)
      #expect(!filter.title.isEmpty)
      #expect(!filter.systemImage.isEmpty)
      #expect(NSImage(systemSymbolName: filter.systemImage, accessibilityDescription: nil) != nil)
    }

    let allSorts = CleanupSortOrder.allCases
    #expect(allSorts == [.sizeDescending, .inactiveDaysDescending, .riskThenSize, .nameAscending])
    for order in allSorts {
      #expect(order.id == order.rawValue)
      #expect(!order.displayName.isEmpty)
    }
  }

  /// 验证容量格式化零字节回退、时间机器可清除标签与代码签名保护判定正负例。
  @Test(
    "CleanupFormatting handles positive/zero bytes, Time Machine purgeable, and code-sign checks"
  )
  func formattingAndCodeSignProtectionRules() {
    let positiveItem = makeItem(
      id: "cache:pos",
      category: .devToolCaches,
      path: "/private/tmp/pos",
      sizeBytes: 2_097_152
    )
    #expect(formattedItemSize(positiveItem, zeroByteFallbackText: "0 B") == formatBytes(2_097_152))

    let zeroNormal = makeItem(
      id: "cache:zero",
      category: .devToolCaches,
      path: "/private/tmp/zero",
      sizeBytes: 0
    )
    #expect(formattedItemSize(zeroNormal, zeroByteFallbackText: "Unknown") == "Unknown")
    #expect(
      formattedItemSize(zeroNormal, zeroByteFallbackKey: "cleanup.row.purgeable")
        == L10n.tr("cleanup.row.purgeable")
    )

    let zeroTimeMachine = makeItem(
      id: "tm:local",
      category: .systemAndAppCaches,
      path: "tm://local",
      sizeBytes: 0,
      action: .timeMachineThinSnapshots
    )
    #expect(
      formattedItemSize(zeroTimeMachine, zeroByteFallbackText: "Fallback")
        == L10n.tr("cleanup.row.purgeable")
    )

    #expect(!isCodeSignProtectionItem(positiveItem))
    #expect(!isCodeSignProtectionItem(makeSlimmingProtectedItem(id: "slimming:app1", reason: nil)))

    for nonCodeSignReason in [
      "应用正在运行中", "App is currently running", "目录不可写", "当前用户无权修改",
      "Owned by root", "Read-only volume", "Target not writable",
    ] {
      let item = makeSlimmingProtectedItem(id: "slimming:blocked", reason: nonCodeSignReason)
      #expect(!isCodeSignProtectionItem(item))
    }

    let codeSigned = makeSlimmingProtectedItem(
      id: "slimming:signed",
      reason: "Apple App Store 代码签名保护"
    )
    #expect(isCodeSignProtectionItem(codeSigned))
  }

  /// 验证待清理文件已被外部删除时触发 alreadyGone 同步对账且不写入空活动流水。
  @Test(
    "executeSelectedCleanup reconciles alreadyGone filesystem items cleanly without empty activity"
  )
  func executeSelectedCleanupAlreadyGonePath() async {
    let missingPath = "/private/tmp/omm-nonexistent-\(UUID().uuidString).cache"
    let goneItem = makeItem(
      id: "trash:already-gone",
      category: .devToolCaches,
      path: missingPath,
      sizeBytes: 4_096
    )
    let report = MockOhMyMacEngine.makeReport(
      items: [goneItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let engine = StubCleanupEngine()
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(engine: engine, initialReport: report, mutationBus: bus)

    var published: [WorkspaceMutationEvent] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { published.append($0) }

    let summary = await store.executeSelectedCleanup()
    #expect(summary.succeededCount == 0)
    #expect(summary.failedCount == 0)
    #expect(summary.alreadyGoneCount == 1)
    #expect(summary.freedBytes == 0)
    #expect(store.allItems.isEmpty)
    #expect(engine.recordedActivities.isEmpty)
    #expect(engine.reconcileCalls.count == 1)
    #expect(engine.reconcileCalls[0].removedIDs == [goneItem.id])
    #expect(
      published.contains(
        .filesRemoved(
          source: .deepCleanup,
          itemIDs: [goneItem.id],
          paths: WorkspacePathMatcher.normalizeSet([missingPath]),
          movedToTrash: false
        )
      )
    )
  }

  /// 验证重复文件主副本被外部删除后自动提升剩余项为主副本，并在保留自定义勾选重载时强制留一。
  @Test(
    "Removing duplicate primary promotes survivor and reloadCachedReportRespectingSelection enforces keep-one"
  )
  func duplicatePrimaryPromotionAndKeepOneEnforcement() throws {
    let dupPrimary = makeDuplicateItem(
      id: "dup:primary",
      path: "/private/tmp/dup-primary.pdf",
      groupID: "g-dup",
      isGroupPrimary: true
    )
    let dupCopyA = makeDuplicateItem(
      id: "dup:copy-a",
      path: "/private/tmp/dup-copy-a.pdf",
      groupID: "g-dup",
      isGroupPrimary: false
    )
    let dupCopyB = makeDuplicateItem(
      id: "dup:copy-b",
      path: "/private/tmp/dup-copy-b.pdf",
      groupID: "g-dup",
      isGroupPrimary: false
    )
    let initialReport = MockOhMyMacEngine.makeReport(
      items: [dupPrimary, dupCopyA, dupCopyB],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let engine = StubCleanupEngine()
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(
      engine: engine,
      initialReport: initialReport,
      initialSelection: dupPrimary.id,
      mutationBus: bus
    )
    #expect(store.selectedItem?.id == dupPrimary.id)

    bus.publish(
      .filesRemoved(
        source: .clutter,
        itemIDs: [dupPrimary.id],
        paths: [dupPrimary.targetPath],
        movedToTrash: true
      )
    )
    #expect(store.selectedItem == nil)
    let promoted = try #require(store.allItems.first { $0.id == dupCopyA.id })
    #expect(promoted.isGroupPrimary)
    #expect(!promoted.recommendedSelected)
    #expect(!store.selectedIDs.contains(dupCopyA.id))
    #expect(store.selectedIDs.contains(dupCopyB.id))

    let reloadReport = MockOhMyMacEngine.makeReport(
      items: [dupCopyA, dupCopyB],
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )
    store.selectedIDs = [dupCopyA.id, dupCopyB.id]
    store.hasCustomSelection = true
    store.selectedItemID = "stale-id"
    engine.setCachedReport(reloadReport)
    store.reloadCachedReportRespectingSelection()
    #expect(store.selectedItemID == nil)
    #expect(store.selectedIDs.count == 1)
  }

  /// 验证旧版 ignoreRulesChanged、忙碌期全卷废纸篓清倒与后台静默扫描补刷及非路径忽略键差异计算。
  @Test(
    "Legacy ignoreRulesChanged, busy trash-all/background flush, dismissPendingBackgroundScan, and non-path diff"
  )
  func syncBusyEdgeCasesAndNonPathIgnoreDiff() async {
    let startupTrash = makeItem(
      id: "trash:startup",
      category: .systemAndAppCaches,
      path: "/Users/test/.Trash",
      action: .emptyTrashVolume,
      risk: .reviewRequired
    )
    let slimmingItem = makeItem(
      id: "slimming:demo",
      category: .systemAndAppCaches,
      path: "/Applications/Demo.app",
      action: .thinUniversalBinary,
      risk: .reviewRequired
    )
    let initialReport = MockOhMyMacEngine.makeReport(
      items: [startupTrash, slimmingItem],
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let bgReport = MockOhMyMacEngine.makeReport(
      items: [startupTrash],
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )
    let engine = StubCleanupEngine(cachedReport: bgReport)
    let bus = WorkspaceMutationBus()
    let store = CleanupStore(
      engine: engine,
      initialReport: initialReport,
      initialIsScanning: false,
      mutationBus: bus
    )

    bus.publish(.ignoreRulesChanged(addedTargets: [slimmingItem.id]))
    #expect(!store.allItems.contains { $0.id == slimmingItem.id })

    let diff = CleanupStore.diffIgnoredTargets(
      previous: ["slimming:old", "  ", "/private/tmp/a/"],
      updated: ["slimming:new", "/tmp/a"]
    )
    #expect(diff.added == ["slimming:new"])
    #expect(diff.removed == ["slimming:old"])

    store.isExecutingCleanup = true
    bus.publish(.trashEmptied(source: .menuBar, volumePaths: []))
    bus.publish(.backgroundSmartCareScanCompleted)
    store.isExecutingCleanup = false
    store.flushPendingExternalMutations()
    #expect(store.allItems.isEmpty)

    store.isExecutingCleanup = true
    store.hasCustomSelection = true
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(store.hasPendingBackgroundScan)
    store.dismissPendingBackgroundScan()
    #expect(!store.hasPendingBackgroundScan)
    store.isExecutingCleanup = false

    let scanClearStore = CleanupStore(
      engine: StubCleanupEngine(nextScanReport: bgReport),
      initialReport: initialReport,
      initialSelection: slimmingItem.id,
      mutationBus: WorkspaceMutationBus()
    )
    await scanClearStore.scan()
    #expect(scanClearStore.selectedItemID == nil)
  }
}
