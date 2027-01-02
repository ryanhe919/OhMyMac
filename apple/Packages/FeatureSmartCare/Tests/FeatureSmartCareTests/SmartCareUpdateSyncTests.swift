// 验证应用管理权威更新同步后，智能养护卡片、健康评分因子、建议及并发扫描合并状态实时一致。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSmartCare

/// 覆盖应用管理更新状态向智能养护、我的活动与智能助手同步闭环的回归测试套件。
@MainActor
@Suite("Unit: FeatureSmartCare Software Update Sync")
struct SmartCareUpdateSyncTests {
  /// 验证经由真实 Rust 引擎同步 3 项待更新后，智能养护卡片、评分因子、摘要与建议立即刷新且不重复扣减。
  @Test(
    "Rust engine software update sync updates SmartCare cards, score factors, and prevents double subtraction"
  )
  func rustEngineSoftwareUpdateSyncUpdatesSmartCareAndAvoidsDoubleDecrement() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let prefs = SmartCarePreferences(
      includeCleanup: false,
      includeProtection: false,
      includePerformance: false,
      includeUpdates: true,
      includeClutter: false,
      deepScanEnabled: false
    )
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: engine,
      initialReport: nil,
      autoLoadPersisted: false,
      mutationBus: bus
    )

    _ = try await engine.syncSmartCareSoftwareUpdates(installedCount: 208, outdatedIDs: [])
    await store.runScan(preferencesOverride: prefs)
    let initialUpdateCard = try #require(
      store.report?.cards.first { $0.dimension == .update }
    )
    #expect(initialUpdateCard.issueCount == 0)
    #expect(initialUpdateCard.detail.contains("已盘点 208 项软件资产"))

    _ = try await engine.syncSmartCareSoftwareUpdates(
      installedCount: 143,
      outdatedIDs: [
        "brew:cask:orbstack",
        "app:/Applications/Cursor.app",
        "app:/Applications/Raycast.app",
      ]
    )
    bus.publish(.softwareUpdatesSynced(installedCount: 143, outdatedCount: 3))

    let syncedCard = try #require(store.report?.cards.first { $0.dimension == .update })
    #expect(syncedCard.status == .actionable)
    #expect(syncedCard.issueCount == 3)
    #expect(syncedCard.headline == "3 项可用更新")
    #expect(syncedCard.detail.contains("已盘点 143 项软件资产"))
    let outdatedFactor = try #require(
      store.healthScore.factors.first { $0.key == "outdated_software" }
    )
    #expect(outdatedFactor.impact == -4)
    #expect(outdatedFactor.detail.contains("3 项"))
    #expect(store.recommendations.contains { $0.id == "rec:software_updates" })

    _ = try await engine.syncSmartCareSoftwareUpdates(
      installedCount: 143,
      outdatedIDs: [
        "brew:cask:orbstack",
        "app:/Applications/Cursor.app",
      ]
    )
    bus.publish(.softwareUpdatesSynced(installedCount: 143, outdatedCount: 2))
    bus.publish(
      .softwareChanged(uninstalledBundleIDs: [], removedPaths: [], resolvedUpdateCount: 1)
    )
    bus.publish(
      .ignoreRulesUpdated(
        source: .software,
        scope: .applications,
        addedTargets: ["app:/Applications/Raycast.app"],
        removedTargets: []
      )
    )
    await store.waitForPendingLiveDimensionSync()
    await store.waitForPendingLiveDimensionSync()

    let afterFollowUpCard = try #require(store.report?.cards.first { $0.dimension == .update })
    #expect(afterFollowUpCard.issueCount == 2)

    _ = try await engine.syncSmartCareSoftwareUpdates(installedCount: 143, outdatedIDs: [])
    bus.publish(.softwareUpdatesSynced(installedCount: 143, outdatedCount: 0))

    let cleanCard = try #require(store.report?.cards.first { $0.dimension == .update })
    #expect(cleanCard.status == .clean)
    #expect(cleanCard.issueCount == 0)
    #expect(!store.healthScore.summary.contains("0 项"))
    #expect(!store.recommendations.contains { $0.id == "rec:software_updates" })
  }

  /// 验证未执行智能养护扫描时收到软件更新同步事件仍能即时更新健康评分因子，供我的活动与智能助手展示。
  @Test("Pre-scan softwareUpdatesSynced refreshes healthScore for My Activity and Assistant")
  func preScanSoftwareUpdateSyncRefreshesHealthScore() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: engine,
      initialReport: nil,
      autoLoadPersisted: false,
      mutationBus: bus
    )

    _ = try await engine.syncSmartCareSoftwareUpdates(
      installedCount: 143,
      outdatedIDs: ["brew:cask:orbstack", "app:/Applications/Cursor.app", "mas:497799835"]
    )
    bus.publish(.softwareUpdatesSynced(installedCount: 143, outdatedCount: 3))

    #expect(store.report == nil)
    let outdatedFactor = try #require(
      store.healthScore.factors.first { $0.key == "outdated_software" }
    )
    #expect(outdatedFactor.impact == -4)
    #expect(outdatedFactor.detail.contains("3 项"))
  }

  /// 验证扫描进行中到达的软件更新同步事件会延后至扫描结束后自动合并刷新，不产生竞争覆盖。
  @Test("softwareUpdatesSynced arriving during active scan defers and reconciles after completion")
  func softwareUpdateSyncDefersDuringScanAndReconcilesOnFlush() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let prefs = SmartCarePreferences(
      includeCleanup: false,
      includeProtection: false,
      includePerformance: false,
      includeUpdates: true,
      includeClutter: false,
      deepScanEnabled: false
    )
    let bus = WorkspaceMutationBus()
    let store = SmartCareStore(
      engine: engine,
      initialReport: nil,
      autoLoadPersisted: false,
      mutationBus: bus
    )

    _ = try await engine.syncSmartCareSoftwareUpdates(installedCount: 208, outdatedIDs: [])
    await store.runScan(preferencesOverride: prefs)
    store.isScanning = true

    _ = try await engine.syncSmartCareSoftwareUpdates(
      installedCount: 143,
      outdatedIDs: ["brew:cask:orbstack", "app:/Applications/Cursor.app"]
    )
    bus.publish(.softwareUpdatesSynced(installedCount: 143, outdatedCount: 2))

    #expect(store.report?.cards.first(where: { $0.dimension == .update })?.issueCount == 0)

    store.isScanning = false
    store.flushPendingExternalMutations()
    await store.waitForPendingLiveDimensionSync()
    await store.waitForPendingLiveDimensionSync()

    let reconciledCard = try #require(store.report?.cards.first { $0.dimension == .update })
    #expect(reconciledCard.issueCount == 2)
    #expect(reconciledCard.detail.contains("已盘点 143 项软件资产"))
  }
}
