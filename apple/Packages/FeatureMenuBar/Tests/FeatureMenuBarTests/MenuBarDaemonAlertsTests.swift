// 验证菜单栏伴侣对后台健康告警横幅、废纸篓卸载残留清理弹窗、无响应应用强退与状态栏警示圆点的联动逻辑（零 Task.sleep）。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureMenuBar

/// 菜单栏后台告警与废纸篓残留联动单元测试套件。
@Suite("MenuBarDaemonAlertsTests")
struct MenuBarDaemonAlertsTests {
  /// 验证活跃健康告警与废纸篓残留提议同步驱动状态栏警示圆点、强退反馈与忽略状态更新。
  @MainActor
  @Test("MenuBarStore reflects daemon alerts in status indicator and handles dismiss/force-quit")
  func reflectsDaemonAlertsAndHandlesActions() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let metrics = SystemMetricsCoordinator(engine: engine)
    let mutationBus = WorkspaceMutationBus()
    let daemon = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      mutationBus: mutationBus
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      daemonCoordinator: daemon,
      mutationBus: mutationBus
    )

    await daemon.refreshState()
    #expect(store.statusBarIndicator.hasWarning)
    #expect(daemon.activeHealthAlerts.count == 2)
    #expect(daemon.trashLeftoverOffers.count == 1)

    if let hung = daemon.activeHealthAlerts.first(where: { $0.kind == .hungApplication }) {
      await store.forceQuitHungAlert(hung)
      #expect(store.feedbackBanner?.tone == .success)
      #expect(!daemon.activeHealthAlerts.contains { $0.id == hung.id })
    }

    for remaining in daemon.activeHealthAlerts {
      await store.dismissHealthAlert(remaining)
    }
    for offer in daemon.trashLeftoverOffers {
      await store.dismissLeftoverOffer(offer)
    }
    #expect(daemon.totalActiveAttentionCount == 0)
    #expect(!store.statusBarIndicator.hasWarning)
  }

  /// 验证菜单栏打开废纸篓残留确认弹窗并确认移入废纸篓后关闭弹窗、展示成功横幅并移除提议。
  @MainActor
  @Test("MenuBarStore opens and confirms Trash .app leftover cleanup sheet safely")
  func opensAndConfirmsTrashLeftoverSheet() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-menubar-offer-\(UUID().uuidString)", isDirectory: true)
    let cacheDir = tempRoot.appendingPathComponent("com.menubar.demo", isDirectory: true)
    try FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
    try Data(repeating: 0x44, count: 2048).write(to: cacheDir.appendingPathComponent("blob.cache"))
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let offer = TrashAppLeftoverOffer(
      id: "trashoffer:menubar-1",
      appName: "MenuBarDemo",
      bundleID: "com.menubar.demo",
      trashedAppPath: "/Users/demo/.Trash/MenuBarDemo.app",
      leftoverPaths: [
        AssociatedArtifact(
          id: "art:mb:cache",
          path: cacheDir.path,
          displayName: "com.menubar.demo",
          sizeBytes: 2048,
          confidence: .exact,
          category: .cache,
          reason: "exact cache",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        )
      ],
      totalLeftoverBytes: 2048,
      detectedAtEpochSecs: 1_770_800_000
    )

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(offers: [offer])
    let mutationBus = WorkspaceMutationBus()
    let daemon = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { url in
        try FileManager.default.removeItem(at: url)
        return nil
      },
      mutationBus: mutationBus
    )
    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: SystemMetricsCoordinator(engine: engine),
      daemonCoordinator: daemon,
      mutationBus: mutationBus
    )

    store.openLeftoverConfirmSheet(for: offer)
    #expect(store.pendingLeftoverOfferForSheet?.id == offer.id)

    let result = await store.confirmCleanLeftovers(
      offer: offer, selectedArtifactIDs: ["art:mb:cache"])
    #expect(result?.removedCount == 1)
    #expect(store.pendingLeftoverOfferForSheet == nil)
    #expect(store.feedbackBanner?.tone == .success)
    #expect(daemon.trashLeftoverOffers.isEmpty)
  }

  /// 验证配对 `.trashAppLeftovers` 告警与提议绝不双计数，且残留全部移入失败时弹窗保持开启并展示内联错误。
  @MainActor
  @Test("Deduplicates paired trash offer alerts and keeps sheet open on failed leftover trashing")
  func deduplicatesTrashOfferAlertsAndShowsInlineSheetErrorOnFailure() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-menubar-fail-\(UUID().uuidString)", isDirectory: true)
    let cacheDir = tempRoot.appendingPathComponent("com.menubar.fail", isDirectory: true)
    try FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let trashedPath = "/Users/demo/.Trash/FailApp.app"
    let offer = TrashAppLeftoverOffer(
      id: "trashoffer:fail-1",
      appName: "FailApp",
      bundleID: "com.menubar.fail",
      trashedAppPath: trashedPath,
      leftoverPaths: [
        AssociatedArtifact(
          id: "art:fail:cache",
          path: cacheDir.path,
          displayName: "com.menubar.fail",
          sizeBytes: 1024,
          confidence: .exact,
          category: .cache,
          reason: "exact",
          isProtected: false,
          requiresAdmin: false,
          safeToClean: true
        )
      ],
      totalLeftoverBytes: 1024,
      detectedAtEpochSecs: 1_770_850_000
    )
    let pairedAlert = HealthAlertEvent(
      id: "halert:trashapp:1",
      kind: .trashAppLeftovers,
      severity: .info,
      title: "FailApp Leftovers Found",
      detail: "1 removable leftover item(s) found.",
      subjectKey: "trash_app:\(trashedPath)",
      reclaimableBytes: 1024,
      actionLabel: "Clean Leftovers",
      targetSection: "applications",
      createdAtEpochSecs: 1_770_850_000
    )

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(alerts: [pairedAlert], offers: [offer])
    let mutationBus = WorkspaceMutationBus()
    let daemon = BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      trashItemHandler: { _ in
        throw NSError(
          domain: "TrashFail", code: 13, userInfo: [NSLocalizedDescriptionKey: "EACCES"])
      },
      mutationBus: mutationBus
    )
    await daemon.refreshState()
    #expect(daemon.displayedHealthAlerts.isEmpty)
    #expect(daemon.totalActiveAttentionCount == 1)

    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: SystemMetricsCoordinator(engine: engine),
      daemonCoordinator: daemon,
      mutationBus: mutationBus
    )
    store.openLeftoverConfirmSheet(for: offer)
    let outcome = await store.confirmCleanLeftovers(
      offer: offer,
      selectedArtifactIDs: ["art:fail:cache"]
    )
    #expect(outcome?.removedCount == 0)
    #expect(outcome?.skippedOrFailedCount == 1)
    #expect(store.pendingLeftoverOfferForSheet?.id == offer.id)
    #expect(store.leftoverSheetError?.contains("EACCES") == true)
    #expect(daemon.trashLeftoverOffers.count == 1)
  }

  /// 验证在菜单栏点击刷新或清倒废纸篓后，已解决的废纸篓超限与低磁盘告警会立即自动清除而非滞留。
  @MainActor
  @Test(
    "MenuBarStore refreshAll and confirmAndEmptyTrash reconcile resolved daemon alerts immediately")
  func refreshAllAndEmptyTrashReconcileResolvedDaemonAlerts() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    engine.daemonMock.configure(
      config: HealthAlertConfig(
        enabled: true,
        lowDiskFreePercentThreshold: 10,
        lowDiskFreeGBThreshold: 15,
        trashOverflowGBThreshold: 5,
        hungAppAlertsEnabled: true,
        malwareAlertsEnabled: true,
        trashAppWatcherEnabled: false,
        cooldownMinutes: 60
      ),
      alerts: [],
      offers: []
    )
    let strained = SystemMetricsSnapshot(
      mode: .activePopover,
      sampledAtEpochSecs: 1_798_242_501,
      disk: DiskMetricsSnapshot(
        volumeName: "Macintosh HD",
        totalBytes: 500_000_000_000,
        usedBytes: 488_000_000_000,
        availableBytes: 12_000_000_000
      ),
      memory: MemoryMetricsSnapshot(
        totalBytes: 16_000_000_000,
        usedBytes: 6_000_000_000,
        wiredBytes: 2_000_000_000,
        pressure: .normal
      ),
      trashTotalBytes: 7_000_000_000
    )
    engine.metricsMock.setSnapshot(strained)

    let metrics = SystemMetricsCoordinator(engine: engine)
    _ = await metrics.refreshNow()
    let mutationBus = WorkspaceMutationBus()
    let daemon = BackgroundDaemonCoordinator(
      engine: engine,
      metricsCoordinator: metrics,
      notificationPoster: InMemoryUserNotificationPoster(),
      clock: { 1_798_242_501 },
      mutationBus: mutationBus
    )
    _ = await daemon.evaluateNow(metricsSnapshot: strained, nowEpochSecs: 1_798_242_501)
    #expect(daemon.activeHealthAlerts.count == 2)

    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      daemonCoordinator: daemon,
      mutationBus: mutationBus,
      trashTargetsResolver: { _ in
        [MenuBarTrashTarget(volumeLabel: "Macintosh HD", path: "/Users/demo/.Trash")]
      }
    )

    store.requestEmptyTrashConfirmation()
    let emptied = await store.confirmAndEmptyTrash()
    #expect(emptied)
    #expect(!daemon.activeHealthAlerts.contains { $0.kind == .trashOverflow })

    let recovered = SystemMetricsSnapshot(
      mode: .activePopover,
      sampledAtEpochSecs: 1_798_242_561,
      disk: DiskMetricsSnapshot(
        volumeName: "Macintosh HD",
        totalBytes: 500_000_000_000,
        usedBytes: 300_000_000_000,
        availableBytes: 200_000_000_000
      ),
      memory: MemoryMetricsSnapshot(
        totalBytes: 16_000_000_000,
        usedBytes: 6_000_000_000,
        wiredBytes: 2_000_000_000,
        pressure: .normal
      ),
      trashTotalBytes: 0
    )
    engine.metricsMock.setSnapshot(recovered)
    await store.refreshAll()
    #expect(daemon.activeHealthAlerts.isEmpty)
    #expect(!store.statusBarIndicator.hasWarning)
  }
}
