// 后台健康告警设置分区、只读定时计划任务分区、菜单栏告警与残留横幅及废纸篓残留清理弹窗的浅深色双语视觉回归测试（reg_230..reg_237）。

import CoreGraphics
import FeatureMenuBar
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

/// 供守护视觉回归测试使用的确定性硬件增量采集桩，避免读取宿主机真实硬件造成像素漂移。
private struct VisualDaemonHardwareStub: HardwareMetricsOverlayCollecting {
  /// 返回固定且稳定的硬件覆盖快照。
  func collect(mode: MetricsSamplingMode) -> MacOSHardwareOverlay {
    MacOSHardwareOverlay(
      wifi: WifiTelemetryOverlay(
        interfaceName: "en0",
        ssid: nil,
        ssidHiddenNoLocationPermission: true,
        rssiDbm: -49,
        linkUp: true
      ),
      externalDisks: [],
      bluetoothDevices: [],
      hasAuthoritativeDiskList: true
    )
  }
}

extension VisualRegressionTests {
  private static let daemonHealthSettingsSize = CGSize(width: 500, height: 600)  // 健康告警设置分区回归尺寸
  private static let daemonScheduleSettingsSize = CGSize(width: 500, height: 470)  // 定时计划任务分区回归尺寸
  private static let daemonMenuBarSize = CGSize(  // 菜单栏告警与残留横幅回归尺寸
    width: MenuBarPopoverView.popoverWidth,
    height: MenuBarPopoverView.popoverHeight
  )
  private static let daemonTrashSheetSize = CGSize(  // 废纸篓残留确认清理弹窗回归尺寸
    width: TrashAppLeftoversConfirmSheet.sheetWidth,
    height: TrashAppLeftoversConfirmSheet.sheetHeight
  )

  /// 校验偏好设置页健康告警阈值分区与只读定时计划任务分区的浅深色双语视觉回归（reg_230..reg_233）。
  @Test(
    "SettingsHealthAlertsSection and SettingsScheduledTasksSection light/dark bilingual (reg_230..reg_233)"
  )
  func daemonSettingsSectionsVisualRegression() throws {
    let outDir = try prepareOutputDirectory()
    let coordinator = makeDeterministicDaemonCoordinator()

    try verifyLightDarkPair(
      pairID: "contrast_settings_health_alerts",
      lightSpec: VisualCaptureSpec(
        id: "settings_health_alerts_light_zh",
        category: "integrity",
        filename: "reg_230_settings_health_alerts_light_zh.png",
        size: Self.daemonHealthSettingsSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "settings_health_alerts_dark_en",
        category: "integrity",
        filename: "reg_231_settings_health_alerts_dark_en.png",
        size: Self.daemonHealthSettingsSize,
        dark: true,
        language: .english
      ),
      in: outDir
    ) {
      VStack(alignment: .leading, spacing: 0) {
        SettingsHealthAlertsSection(coordinator: coordinator)
        Spacer(minLength: 0)
      }
      .padding(.horizontal, 22)
      .padding(.vertical, 16)
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
      .foregroundStyle(OhMyMacTheme.ink)
      .font(.system(size: 13))
      .background(OhMyMacTheme.panel)
    }

    try verifyLightDarkPair(
      pairID: "contrast_settings_scheduled_tasks",
      lightSpec: VisualCaptureSpec(
        id: "settings_scheduled_tasks_light_zh",
        category: "integrity",
        filename: "reg_232_settings_scheduled_tasks_light_zh.png",
        size: Self.daemonScheduleSettingsSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "settings_scheduled_tasks_dark_en",
        category: "integrity",
        filename: "reg_233_settings_scheduled_tasks_dark_en.png",
        size: Self.daemonScheduleSettingsSize,
        dark: true,
        language: .english
      ),
      in: outDir
    ) {
      VStack(alignment: .leading, spacing: 0) {
        SettingsScheduledTasksSection(
          coordinator: coordinator,
          timeZone: TimeZone(secondsFromGMT: 0) ?? .current
        )
        Spacer(minLength: 0)
      }
      .padding(.horizontal, 22)
      .padding(.vertical, 16)
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
      .foregroundStyle(OhMyMacTheme.ink)
      .font(.system(size: 13))
      .background(OhMyMacTheme.panel)
    }
  }

  /// 校验含健康告警与废纸篓残留横幅的菜单栏伴侣以及废纸篓残留确认清理弹窗的浅深色双语视觉回归（reg_234..reg_237）。
  @Test(
    "MenuBar daemon alerts banner and Trash leftover confirm sheet light/dark bilingual (reg_234..reg_237)"
  )
  func daemonMenuBarBannerAndTrashConfirmSheetVisualRegression() async throws {
    let outDir = try prepareOutputDirectory()
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let daemon = makeDeterministicDaemonCoordinator(engine: engine)
    let metrics = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: VisualDaemonHardwareStub()
    )
    engine.metricsMock.setSnapshot(
      MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(
        mode: .activePopover,
        battery: MockOhMyMacEngine.sampleLaptopBattery,
        sampledAtEpochSecs: 1_766_550_000
      )
    )
    _ = await metrics.refreshNow()

    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: metrics,
      daemonCoordinator: daemon,
      initialProtectionSummary: MenuBarProtectionSummary(
        totalAllowedGrants: 14,
        highRiskAppCount: 1,
        orphanGrantCount: 0,
        isPartiallyRestricted: false,
        privacyTraceCount: 4,
        privacyTraceBytes: 24_000_000,
        isThreatDatabaseConfigured: true,
        isLoaded: true
      )
    )

    try verifyLightDarkPair(
      pairID: "contrast_menubar_daemon_alerts",
      lightSpec: VisualCaptureSpec(
        id: "menubar_daemon_alerts_light_zh",
        category: "integrity",
        filename: "reg_234_menubar_daemon_alerts_light_zh.png",
        size: Self.daemonMenuBarSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "menubar_daemon_alerts_dark_en",
        category: "integrity",
        filename: "reg_235_menubar_daemon_alerts_dark_en.png",
        size: Self.daemonMenuBarSize,
        dark: true,
        language: .english
      ),
      in: outDir
    ) {
      MenuBarPopoverView(store: store)
    }

    let sampleOffer = MockOhMyMacEngine.makeSampleTrashLeftoverOffers()[0]
    try verifyLightDarkPair(
      pairID: "contrast_trash_app_leftovers_sheet",
      lightSpec: VisualCaptureSpec(
        id: "trash_app_leftovers_sheet_light_zh",
        category: "integrity",
        filename: "reg_236_trash_app_leftovers_sheet_light_zh.png",
        size: Self.daemonTrashSheetSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "trash_app_leftovers_sheet_dark_en",
        category: "integrity",
        filename: "reg_237_trash_app_leftovers_sheet_dark_en.png",
        size: Self.daemonTrashSheetSize,
        dark: true,
        language: .english
      ),
      in: outDir
    ) {
      TrashAppLeftoversConfirmSheet(
        offer: sampleOffer,
        isCleaning: false,
        onConfirm: { _ in },
        onCancel: {}
      )
    }
  }

  /// 构造包含确定性健康告警、废纸篓应用残留提议与只读定时任务规则的守护协调器实例。
  private func makeDeterministicDaemonCoordinator(
    engine: MockOhMyMacEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
  ) -> BackgroundDaemonCoordinator {
    BackgroundDaemonCoordinator(
      engine: engine,
      notificationPoster: InMemoryUserNotificationPoster(),
      initialConfig: HealthAlertConfig(),
      initialAlerts: MockOhMyMacEngine.makeSampleHealthAlerts(),
      initialOffers: MockOhMyMacEngine.makeSampleTrashLeftoverOffers(),
      initialRules: MockOhMyMacEngine.makeSampleScheduledTaskRules(),
      initialRuns: MockOhMyMacEngine.makeSampleScheduledTaskRuns(),
      initialWatcherStatus: TrashAppWatcherStatus(
        isRunning: true,
        backendName: "macOS FSEvents",
        watchedTrashPath: "/Users/demo/.Trash",
        offersDetectedCount: 1,
        activeOfferCount: 1
      ),
      sleep: { _ in throw CancellationError() },
      clock: { 1_766_550_000 }
    )
  }
}
