// 验证 FeatureProtection 实时监控开关、增量扫描、活跃告警一键隔离、加白忽略及受保护路径错误隔离逻辑。

import FeatureProtection
import Foundation
import OhMyMacCore
import Testing

/// FeatureProtection 实时防护状态容器与告警处置单元测试套件。
@Suite("Unit: FeatureProtection Real-Time Monitor & Alert Store")
@MainActor
struct RealtimeProtectionStoreTests {
  /// 验证加载实时配置状态、切换监控开关与执行增量扫描后未改跳过计数及状态同步正确。
  @Test("MalwareStore loads realtime state, toggles monitor, and runs incremental scan")
  func loadToggleAndIncrementalScan() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = MalwareStore(
      engine: engine, autoLoadOnAppear: true, mutationBus: WorkspaceMutationBus())

    await store.loadIfNeeded()
    #expect(store.realtimeConfig.enabled)
    #expect(store.realtimeStatus.isRunning)
    #expect(store.activeRealtimeAlerts.count == 2)

    await store.setRealtimeMonitoringEnabled(false)
    #expect(!store.realtimeConfig.enabled)
    #expect(!store.realtimeStatus.isRunning)
    #expect(store.lastNotice != nil)

    await store.setRealtimeMonitoringEnabled(true)
    #expect(store.realtimeConfig.enabled)
    #expect(store.realtimeStatus.isRunning)

    await store.runIncrementalScan()
    #expect(store.lastIncrementalReport != nil)
    #expect(store.lastIncrementalReport?.skippedUnmodifiedCount == 1_842)
    #expect(engine.realtimeProtectionMock.recordedIncrementalScanCalls() == 1)
  }

  /// 验证实时威胁告警一键隔离刷新 0700 隔离区、加白忽略写入持久化白名单、忽略移除活跃告警且保护路径被拒绝。
  @Test("One-click alert quarantine, whitelist-dismiss, dismiss, and protected path refusal")
  func alertQuarantineWhitelistDismissAndProtectedGuard() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = MalwareStore(
      engine: engine, autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus())
    await store.refreshFromEngine(refreshRuleStatus: true)
    await store.refreshRealtimeProtectionState()

    let initialVaultCount = store.quarantineEntries.count
    let initialWhitelistCount = store.whitelistEntries.count
    #expect(store.activeRealtimeAlerts.count == 2)

    let firstAlert = store.activeRealtimeAlerts[0]
    store.openRealtimeAlertDetail(firstAlert)
    #expect(store.inspectingRealtimeAlert?.id == firstAlert.id)

    await store.quarantineRealtimeAlert(firstAlert)
    #expect(store.inspectingRealtimeAlert == nil)
    #expect(store.activeRealtimeAlerts.count == 1)
    #expect(store.quarantineEntries.count == initialVaultCount + 1)

    let secondAlert = store.activeRealtimeAlerts[0]
    await store.whitelistAndDismissRealtimeAlert(secondAlert)
    #expect(store.activeRealtimeAlerts.isEmpty)
    #expect(store.whitelistEntries.count == initialWhitelistCount + 1)

    let protectedAlert = RealtimeMalwareAlert(
      id: "rta-protected-ui",
      threat: MalwareThreat(
        id: "thr-protected-ui",
        ruleID: "PROT_TEST",
        ruleName: "Protected Alert",
        family: "Test",
        severity: .critical,
        layer: .yaraRule,
        filePath: "/System/Library/LaunchDaemons/com.apple.example.plist",
        sha256Hex: String(repeating: "f", count: 64),
        description: "Protected system path",
        canQuarantine: false,
        protectionReason: "SIP protected path"
      ),
      source: .fsEventsRealtime,
      detectedAtEpochSecs: 1_766_550_000
    )
    engine.realtimeProtectionMock.configure(alerts: [protectedAlert])
    await store.refreshRealtimeProtectionState()
    store.openRealtimeAlertDetail(protectedAlert)
    await store.quarantineRealtimeAlert(protectedAlert)
    #expect(store.sheetError != nil)
    #expect(store.activeRealtimeAlerts.count == 1)

    await store.dismissRealtimeAlert(protectedAlert)
    #expect(store.activeRealtimeAlerts.isEmpty)
    #expect(store.inspectingRealtimeAlert == nil)
  }

  /// 验证 ProtectionStore 侧边栏综合告警徽章计入活跃实时恶意软件告警数量。
  @Test("ProtectionStore badge count includes active realtime alerts")
  func protectionStoreBadgeReflectsActiveRealtimeAlerts() {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let alerts = MockOhMyMacEngine.makeSampleRealtimeAlerts()
    let malwareStore = MalwareStore(
      engine: engine,
      initialRealtimeConfig: RealtimeProtectionConfig(enabled: true),
      initialRealtimeStatus: MockOhMyMacEngine.makeSampleRealtimeStatus(),
      initialRealtimeAlerts: alerts,
      autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    let protectionStore = ProtectionStore(
      engine: engine,
      initialMode: .malware,
      malwareStore: malwareStore,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    #expect(protectionStore.totalProtectionBadgeCount == alerts.count)
    #expect(malwareStore.threatCount == alerts.count)
    #expect(malwareStore.quarantinableThreatCount == alerts.count)
  }

  /// 验证设置页与恶意软件工作台共享同一协调器时，跨视图修改频率/自动通知与实时开关绝不相互覆盖配置。
  @Test("Shared RealtimeProtectionCoordinator prevents Settings and MalwareStore config clobbering")
  func sharedCoordinatorPreventsConfigClobberingAndSyncsAlerts() async {
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let sharedCoordinator = RealtimeProtectionCoordinator(
      engine: engine,
      sleep: { _ in throw CancellationError() }, mutationBus: WorkspaceMutationBus()
    )
    let store = MalwareStore(
      engine: engine,
      realtimeCoordinator: sharedCoordinator,
      autoLoadOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    await sharedCoordinator.setPeriodicFrequency(.weekly)
    await sharedCoordinator.setAutoNotify(false)
    #expect(store.realtimeConfig.periodicFrequency == .weekly)
    #expect(!store.realtimeConfig.autoNotify)

    await store.setRealtimeMonitoringEnabled(true)
    #expect(sharedCoordinator.config.enabled)
    #expect(sharedCoordinator.status.isRunning)
    #expect(sharedCoordinator.config.periodicFrequency == .weekly)
    #expect(!sharedCoordinator.config.autoNotify)
    #expect(store.realtimeConfig == sharedCoordinator.config)

    let alerts = MockOhMyMacEngine.makeSampleRealtimeAlerts()
    engine.realtimeProtectionMock.configure(alerts: alerts)
    await sharedCoordinator.pollAlertsOnce()
    #expect(store.activeRealtimeAlerts.count == 2)
    #expect(store.threatCount == 2)
    #expect(store.quarantinableThreatCount == 2)

    await sharedCoordinator.stop()
  }
}
