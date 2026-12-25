// 菜单栏常驻伴侣下拉面板的浅深色对比度、笔记本/台式机自动隐藏电池、中英双语差异、二级详情页与零漂移视觉回归验证。

import CoreGraphics
import FeatureMenuBar
import Foundation
import OhMyMacCore
import SwiftUI
import Testing

@testable import OhMyMacShell

/// 供菜单栏视觉回归测试使用的确定性硬件增量覆盖采集桩（避免读取宿主机真实硬件导致像素漂移）。
private struct VisualMenuBarHardwareStub: HardwareMetricsOverlayCollecting {
  let overlay: MacOSHardwareOverlay

  /// 返回预设的确定性 Wi-Fi、外置磁盘与蓝牙外设增量数据。
  func collect(mode: MetricsSamplingMode) -> MacOSHardwareOverlay { overlay }
}

extension VisualRegressionTests {
  private static let menuBarPopoverSize = CGSize(  // 菜单栏伴侣下拉面板视觉回归逻辑点尺寸
    width: MenuBarPopoverView.popoverWidth,
    height: MenuBarPopoverView.popoverHeight
  )

  /// 校验笔记本（含电池 8 卡）与台式 Mac（无电池 7 卡）总览面板的浅深色对比度、台式布局差异与中英双语差异。
  @Test("MenuBarPopoverView laptop vs desktop layout, light/dark contrast, and bilingual diff")
  func menuBarOverviewLaptopDesktopContrastAndBilingual() async throws {
    let outDir = try prepareOutputDirectory()
    let laptopStore = await makeVisualMenuBarStore(isDesktopMac: false)
    let desktopStore = await makeVisualMenuBarStore(isDesktopMac: true)

    try verifyLightDarkPair(
      pairID: "contrast_menubar_overview_laptop",
      lightSpec: VisualCaptureSpec(
        id: "menubar_overview_laptop_light",
        category: "integrity",
        filename: "reg_144_menubar_overview_laptop_light.png",
        size: Self.menuBarPopoverSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "menubar_overview_laptop_dark",
        category: "integrity",
        filename: "reg_145_menubar_overview_laptop_dark.png",
        size: Self.menuBarPopoverSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      MenuBarPopoverView(store: laptopStore)
    }

    try verifyLightDarkPair(
      pairID: "contrast_menubar_overview_desktop",
      lightSpec: VisualCaptureSpec(
        id: "menubar_overview_desktop_light",
        category: "integrity",
        filename: "reg_146_menubar_overview_desktop_light.png",
        size: Self.menuBarPopoverSize,
        dark: false,
        language: .chineseSimplified
      ),
      darkSpec: VisualCaptureSpec(
        id: "menubar_overview_desktop_dark",
        category: "integrity",
        filename: "reg_147_menubar_overview_desktop_dark.png",
        size: Self.menuBarPopoverSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    ) {
      MenuBarPopoverView(store: desktopStore)
    }

    let laptopLightURL = outDir.appendingPathComponent("reg_144_menubar_overview_laptop_light.png")
    let desktopLightURL = outDir.appendingPathComponent(
      "reg_146_menubar_overview_desktop_light.png")
    let laptopVsDesktopDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: laptopLightURL,
      rhsURL: desktopLightURL
    )
    #expect(laptopVsDesktopDiff > 0.02)

    let enSpec = VisualCaptureSpec(
      id: "l10n_menubar_overview_en",
      category: "localization",
      filename: "reg_148_menubar_overview_en_light.png",
      size: Self.menuBarPopoverSize,
      dark: false,
      language: .english
    )
    let enResult = try captureAndVerify(
      MenuBarPopoverView(store: laptopStore),
      spec: enSpec,
      in: outDir
    )
    let l10nDiff = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: laptopLightURL,
      rhsURL: enResult.url
    )
    #expect(l10nDiff > 0.0)

    let l10nRecord = VisualRegressionComparisonRecord(
      id: "localization_menubar_overview_zh_vs_en",
      kind: "localizationDiff",
      lhsFilename: "reg_144_menubar_overview_laptop_light.png",
      rhsFilename: enSpec.filename,
      hammingDistance: VisualRegressionAnalyzer.hammingDistance(
        try VisualRegressionAnalyzer.analyze(pngURL: laptopLightURL).dHash,
        enResult.metrics.dHash
      ),
      pixelDiffRatio: l10nDiff,
      luminanceDelta: abs(
        try VisualRegressionAnalyzer.analyze(pngURL: laptopLightURL).meanLuminance
          - enResult.metrics.meanLuminance
      )
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: l10nRecord, in: outDir)
  }

  /// 校验 CPU、内存、Wi-Fi 测速、废纸篓二次确认与外置设备/蓝牙电量五大展开详情页的视觉完整性。
  @Test("MenuBarPopoverView renders expanded CPU, Memory, Wi-Fi, Trash confirm, and Devices views")
  func menuBarExpandedDetailPagesVisualRegression() async throws {
    let outDir = try prepareOutputDirectory()

    let cpuStore = await makeVisualMenuBarStore(isDesktopMac: false, selectedCard: .cpu)
    _ = try captureAndVerify(
      MenuBarPopoverView(store: cpuStore),
      spec: VisualCaptureSpec(
        id: "menubar_detail_cpu_dark",
        category: "integrity",
        filename: "reg_149_menubar_detail_cpu_dark.png",
        size: Self.menuBarPopoverSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    )

    let memStore = await makeVisualMenuBarStore(isDesktopMac: false, selectedCard: .memory)
    _ = try captureAndVerify(
      MenuBarPopoverView(store: memStore),
      spec: VisualCaptureSpec(
        id: "menubar_detail_memory_light",
        category: "integrity",
        filename: "reg_150_menubar_detail_memory_light.png",
        size: Self.menuBarPopoverSize,
        dark: false,
        language: .chineseSimplified
      ),
      in: outDir
    )

    let wifiStore = await makeVisualMenuBarStore(
      isDesktopMac: false,
      selectedCard: .wifi,
      includeSpeedTestResult: true
    )
    _ = try captureAndVerify(
      MenuBarPopoverView(store: wifiStore),
      spec: VisualCaptureSpec(
        id: "menubar_detail_wifi_speedtest_dark",
        category: "integrity",
        filename: "reg_151_menubar_detail_wifi_speedtest_dark.png",
        size: Self.menuBarPopoverSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    )

    let trashStore = await makeVisualMenuBarStore(
      isDesktopMac: false,
      selectedCard: .trash,
      openTrashConfirmation: true
    )
    _ = try captureAndVerify(
      MenuBarPopoverView(store: trashStore),
      spec: VisualCaptureSpec(
        id: "menubar_detail_trash_confirm_light",
        category: "integrity",
        filename: "reg_152_menubar_detail_trash_confirm_light.png",
        size: Self.menuBarPopoverSize,
        dark: false,
        language: .chineseSimplified
      ),
      in: outDir
    )

    let devicesStore = await makeVisualMenuBarStore(
      isDesktopMac: false,
      selectedCard: .connectedDevices
    )
    _ = try captureAndVerify(
      MenuBarPopoverView(store: devicesStore),
      spec: VisualCaptureSpec(
        id: "menubar_detail_devices_dark",
        category: "integrity",
        filename: "reg_153_menubar_detail_devices_dark.png",
        size: Self.menuBarPopoverSize,
        dark: true,
        language: .chineseSimplified
      ),
      in: outDir
    )
  }

  /// 校验菜单栏常驻伴侣总览面板连续两次离屏渲染的确定性零指纹漂移。
  @Test("MenuBarPopoverView renders deterministically with zero dHash drift")
  func menuBarOverviewDeterministicZeroDrift() async throws {
    let outDir = try prepareOutputDirectory()
    let store = await makeVisualMenuBarStore(isDesktopMac: false)

    let pass1Spec = VisualCaptureSpec(
      id: "det_menubar_pass1",
      category: "determinism",
      filename: "reg_154_menubar_det_pass1_dark.png",
      size: Self.menuBarPopoverSize,
      dark: true,
      language: .chineseSimplified
    )
    let pass2Spec = VisualCaptureSpec(
      id: "det_menubar_pass2",
      category: "determinism",
      filename: "reg_155_menubar_det_pass2_dark.png",
      size: Self.menuBarPopoverSize,
      dark: true,
      language: .chineseSimplified
    )

    let pass1 = try captureAndVerify(MenuBarPopoverView(store: store), spec: pass1Spec, in: outDir)
    let pass2 = try captureAndVerify(MenuBarPopoverView(store: store), spec: pass2Spec, in: outDir)

    let distance = VisualRegressionAnalyzer.hammingDistance(
      pass1.metrics.dHash,
      pass2.metrics.dHash
    )
    let diffRatio = try VisualRegressionAnalyzer.pixelDiffRatio(
      lhsURL: pass1.url,
      rhsURL: pass2.url
    )
    #expect(distance == 0)
    #expect(diffRatio < Self.maxDeterministicPixelDiffRatio)

    let detRecord = VisualRegressionComparisonRecord(
      id: "determinism_menubar_overview_dark",
      kind: "determinism",
      lhsFilename: pass1Spec.filename,
      rhsFilename: pass2Spec.filename,
      hammingDistance: distance,
      pixelDiffRatio: diffRatio,
      luminanceDelta: abs(pass1.metrics.meanLuminance - pass2.metrics.meanLuminance)
    )
    _ = try VisualRegressionReportAccumulator.shared.record(comparison: detRecord, in: outDir)
  }

  /// 构造包含确定性波形历史、蓝牙电量、外置磁盘、测速与确认态的菜单栏状态容器供视觉回归渲染。
  private func makeVisualMenuBarStore(
    isDesktopMac: Bool,
    selectedCard: MenuBarCardKind? = nil,
    includeSpeedTestResult: Bool = false,
    openTrashConfirmation: Bool = false
  ) async -> MenuBarStore {
    let engine = MockOhMyMacEngine(simulatedDelayMs: 0)
    let battery =
      isDesktopMac ? MockOhMyMacEngine.sampleDesktopBattery : MockOhMyMacEngine.sampleLaptopBattery
    let coordinator = SystemMetricsCoordinator(
      engine: engine,
      hardwareCollector: VisualMenuBarHardwareStub(overlay: Self.makeVisualHardwareOverlay())
    )
    coordinator.setSamplingMode(.activePopover)
    await Self.populateDeterministicHistory(
      engine: engine,
      coordinator: coordinator,
      battery: battery
    )
    if includeSpeedTestResult {
      _ = await coordinator.runSpeedTest()
    }

    let store = MenuBarStore(
      engine: engine,
      metricsCoordinator: coordinator,
      initialProtectionSummary: MenuBarProtectionSummary(
        totalAllowedGrants: 14,
        highRiskAppCount: 2,
        orphanGrantCount: 1,
        isPartiallyRestricted: false,
        privacyTraceCount: 6,
        privacyTraceBytes: 48_200_000,
        isThreatDatabaseConfigured: false,
        isLoaded: true
      ),
      initialSelectedCard: selectedCard,
      trashTargetsResolver: { _ in
        [
          MenuBarTrashTarget(volumeLabel: "Macintosh HD", path: "/Users/demo/.Trash"),
          MenuBarTrashTarget(volumeLabel: "StudioSSD", path: "/Volumes/StudioSSD/.Trashes/501"),
        ]
      }
    )

    if selectedCard == .cpu || selectedCard == .memory {
      await store.loadTopProcessesNow()
    }
    if openTrashConfirmation {
      store.requestEmptyTrashConfirmation()
    }
    return store
  }

  /// 构造包含位置隐私 Wi-Fi、外置移动硬盘与蓝牙外设电量的确定性视觉测试覆盖数据。
  private static func makeVisualHardwareOverlay() -> MacOSHardwareOverlay {
    MacOSHardwareOverlay(
      wifi: WifiTelemetryOverlay(
        interfaceName: "en0",
        ssid: nil,
        ssidHiddenNoLocationPermission: true,
        rssiDbm: -51,
        linkUp: true
      ),
      externalDisks: [
        ExternalDeviceMetric(
          id: "disk:/Volumes/StudioSSD",
          name: "StudioSSD",
          kind: ExternalDeviceMetric.externalDiskKind,
          totalBytes: 2_000_000_000_000,
          availableBytes: 1_240_000_000_000,
          batteryPercent: nil,
          mountPath: "/Volumes/StudioSSD",
          isEjectable: true
        )
      ],
      bluetoothDevices: [
        ExternalDeviceMetric(
          id: "bt:magic-keyboard",
          name: "Magic Keyboard",
          kind: ExternalDeviceMetric.bluetoothKind,
          batteryPercent: 82
        ),
        ExternalDeviceMetric(
          id: "bt:magic-mouse",
          name: "Magic Mouse",
          kind: ExternalDeviceMetric.bluetoothKind,
          batteryPercent: 64
        ),
      ],
      hasAuthoritativeDiskList: true
    )
  }

  /// 向实时指标协调器写入固定 8 步 CPU 与网络吞吐历史曲线以渲染稳定波形图。
  private static func populateDeterministicHistory(
    engine: MockOhMyMacEngine,
    coordinator: SystemMetricsCoordinator,
    battery: BatteryMetricsSnapshot
  ) async {
    let cpuCurve: [Float] = [18.0, 24.5, 36.2, 29.0, 44.8, 38.5, 27.0, 31.4]
    let downCurve: [UInt64] = [
      420_000, 1_180_000, 2_950_000, 1_640_000, 3_420_000, 2_180_000, 1_890_000, 2_450_000,
    ]
    let upCurve: [UInt64] = [
      90_000, 145_000, 310_000, 210_000, 460_000, 240_000, 195_000, 185_000,
    ]
    for index in cpuCurve.indices {
      let base = MockOhMyMacEngine.makeSampleSystemMetricsSnapshot(
        mode: .activePopover,
        battery: battery,
        sampledAtEpochSecs: 1_766_550_000 + Int64(index * 2)
      )
      let stepped = SystemMetricsSnapshot(
        mode: .activePopover,
        sampledAtEpochSecs: base.sampledAtEpochSecs,
        disk: base.disk,
        memory: base.memory,
        cpu: CpuMetricsSnapshot(
          totalUsagePercent: cpuCurve[index],
          perCoreUsagePercent: base.cpu.perCoreUsagePercent,
          coreCount: base.cpu.coreCount,
          uptimeSecs: base.cpu.uptimeSecs,
          temperatureCelsius: base.cpu.temperatureCelsius,
          topProcesses: base.cpu.topProcesses
        ),
        network: NetworkMetricsSnapshot(
          interfaceName: base.network.interfaceName,
          uploadBytesPerSec: upCurve[index],
          downloadBytesPerSec: downCurve[index],
          localIP: base.network.localIP,
          publicIP: base.network.publicIP,
          wifiSsid: nil,
          wifiSsidHiddenNoLocationPermission: true,
          wifiRssiDbm: -51,
          linkUp: true
        ),
        battery: battery,
        trashTotalBytes: base.trashTotalBytes,
        externalDevices: base.externalDevices
      )
      engine.metricsMock.setSnapshot(stepped)
      _ = await coordinator.refreshNow()
    }
  }
}
