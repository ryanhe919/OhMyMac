// 窗口零抖动、清理安全不变量、权限向导流转与顶栏高度一致性测试。

import AppKit
import FeatureCleanup
import FeatureSoftware
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

/// 用于验证刷新过程中窗口几何零抖动的确定性模拟引擎。
private final class GatedRefreshEngine: OhMyMacEngineProtocol, @unchecked Sendable {
  private let baseItems: [SoftwareItem]
  private let nextItems: [SoftwareItem]

  /// 初始化可控刷新模拟引擎。
  init(baseItems: [SoftwareItem], nextItems: [SoftwareItem]) {
    self.baseItems = baseItems
    self.nextItems = nextItems
  }

  /// 返回默认的核心健康状态。
  func health() -> CoreHealthInfo {
    MockOhMyMacEngine.defaultHealth
  }

  /// 返回初始缓存的软件列表。
  func cachedSoftware() -> [SoftwareItem] {
    baseItems
  }

  /// 模拟分阶段异步扫描软件清单并上报进度。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] {
    onProgress?(
      ScanProgressEvent(
        stage: "app_bundle",
        message: "正在并行扫描 /Applications 与 ~/Applications...",
        completedSteps: 1,
        totalSteps: 2,
        discoveredCount: UInt32(baseItems.count)
      )
    )
    try await Task.sleep(for: .milliseconds(90))
    onProgress?(
      ScanProgressEvent(
        stage: "completed",
        message: "扫描完成，共 \(nextItems.count) 项",
        completedSteps: 2,
        totalSteps: 2,
        discoveredCount: UInt32(nextItems.count)
      )
    )
    return nextItems
  }

  /// 校验指定路径是否允许移除。
  func validateRemovablePath(_ path: String) throws -> Bool {
    true
  }

  /// 返回空的单应用存储分解结果。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID, binaryBytes: 0, cacheBytes: 0, userDataBytes: 0, otherBytes: 0, artifacts: [])
  }

  /// 返回空的全局空间扫描报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 0, totalQuickCleanBytes: 0, appCacheSummaries: [],
      orphanGroups: [], quickCleanItems: [])
  }

  /// 返回空的 Homebrew 过期更新列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] {
    []
  }

  /// 模拟执行 Homebrew 升级并返回成功。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool {
    true
  }

  /// 模拟取消正在执行的操作。
  func cancelOperation(operationID: String) -> Bool {
    true
  }

  /// 返回默认的深度清理配置。
  func cleanupConfig() -> CleanupConfig {
    CleanupConfig()
  }

  /// 模拟保存深度清理配置。
  func saveCleanupConfig(_ config: CleanupConfig) throws -> CleanupConfig {
    config
  }

  /// 模拟将路径加入深度清理忽略清单。
  func addCleanupIgnoredPath(_ pathOrID: String) throws -> CleanupConfig {
    var cfg = CleanupConfig()
    cfg.ignoredPaths.append(pathOrID)
    return cfg
  }

  /// 返回缓存的深度清理报告。
  func cachedCleanupReport() -> CleanupScanReport? {
    nil
  }

  /// 返回示例深度清理扫描报告。
  func scanDeepCleanup(
    config: CleanupConfig?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> CleanupScanReport {
    MockOhMyMacEngine.sampleCleanupReport
  }

  /// 模拟执行单项清理操作并返回成功结果。
  func executeCleanupAction(_ request: CleanupActionRequest) async -> CleanupActionOutcome {
    CleanupActionOutcome(itemID: request.itemID, succeeded: true, reclaimedBytes: 0, message: "ok")
  }
}

extension OhMyMacVisualTests {
  /// 验证连续刷新期间主窗口尺寸与位置全程零抖动。
  @Test("Refresh click causes zero NSWindow frame jitter across idle -> scanning -> completed")
  func refreshCausesZeroWindowJitter() async throws {
    _ = NSApplication.shared

    let engine = GatedRefreshEngine(
      baseItems: MockOhMyMacEngine.sampleItems,
      nextItems: MockOhMyMacEngine.sampleItems + MockOhMyMacEngine.longNameItems
    )
    let store = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialSelection: MockOhMyMacEngine.sampleItems.first?.id
    )
    let rootView = RootSplitView(engine: engine, initialSection: .software, softwareStore: store)
    let size = CGSize(width: 1140, height: 720)
    let (window, hostingView) = makeWindow(rootView: rootView, size: size, dark: true)
    defer { window.close() }

    try await Task.sleep(for: .milliseconds(50))
    window.layoutIfNeeded()
    hostingView.layoutSubtreeIfNeeded()

    let initialWindowFrame = window.frame
    let initialContentSize = hostingView.frame.size
    #expect(initialContentSize == size)

    for _ in 0..<2 {
      let refreshTask = Task { @MainActor in
        await store.refresh()
      }

      try await Task.sleep(for: .milliseconds(35))
      window.layoutIfNeeded()
      hostingView.layoutSubtreeIfNeeded()
      let midScanWindowFrame = window.frame
      let midScanContentSize = hostingView.frame.size

      #expect(store.isScanning == true)
      #expect(!store.items.isEmpty)
      #expect(store.selectedItemID == MockOhMyMacEngine.sampleItems.first?.id)

      await refreshTask.value
      window.layoutIfNeeded()
      hostingView.layoutSubtreeIfNeeded()
      let postScanWindowFrame = window.frame
      let postScanContentSize = hostingView.frame.size

      #expect(midScanWindowFrame == initialWindowFrame)
      #expect(postScanWindowFrame == initialWindowFrame)
      #expect(midScanContentSize == initialContentSize)
      #expect(postScanContentSize == initialContentSize)
    }
    #expect(
      store.items.count == MockOhMyMacEngine.sampleItems.count
        + MockOhMyMacEngine.longNameItems.count)
  }

  /// 验证清理状态容器保护运行中服务且强制保留至少一份重复文件副本。
  @Test("CleanupStore protects running services and enforces keeping at least one duplicate copy")
  func cleanupStoreSafetyInvariants() {
    let engine = MockOhMyMacEngine(scenario: .populated)
    let store = CleanupStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.sampleCleanupReport
    )

    let protectedService = MockOhMyMacEngine.sampleCleanupItems[2]
    #expect(!protectedService.isSelectable)
    store.toggleSelection(for: protectedService)
    #expect(!store.selectedIDs.contains(protectedService.id))

    let primaryDup = MockOhMyMacEngine.sampleCleanupItems[3]
    let copyDup = MockOhMyMacEngine.sampleCleanupItems[4]
    #expect(store.selectedIDs.contains(copyDup.id))
    #expect(!store.selectedIDs.contains(primaryDup.id))
    #expect(!store.canSelect(primaryDup))

    store.toggleSelection(for: primaryDup)
    #expect(!store.selectedIDs.contains(primaryDup.id))
    #expect(store.selectionGuardNotice != nil)

    store.toggleSelection(for: copyDup)
    #expect(store.canSelect(primaryDup))
    store.toggleSelection(for: primaryDup)
    #expect(store.selectedIDs.contains(primaryDup.id))
    #expect(!store.canSelect(copyDup))

    let dockerVolume = MockOhMyMacEngine.sampleCleanupItems[8]
    let aiModel = MockOhMyMacEngine.sampleCleanupItems[12]
    #expect(!store.selectedIDs.contains(dockerVolume.id))
    #expect(!store.selectedIDs.contains(aiModel.id))
  }

  /// 验证侧边栏分组架构暴露包含安全与隐私、杂乱整理、空间透镜与性能维护的核心养护和系统工具一级工作区并支持路由映射。
  @Test("Sidebar sections expose grouped Core Care and Tools workspaces with target routing")
  func sidebarSectionsExcludeRemovedUninstaller() {
    #expect(
      AppSection.allCases
        == [
          .smartCare, .deepCleanup, .protection, .clutter, .spaceLens, .cloudCleanup, .performance,
          .software, .myActivity, .aiAssistant, .diagnostics,
        ])
    #expect(
      AppSectionGroup.coreCare.sections
        == [
          .smartCare, .deepCleanup, .protection, .clutter, .spaceLens, .cloudCleanup, .performance,
          .software, .myActivity,
        ])
    #expect(AppSectionGroup.tools.sections == [.aiAssistant, .diagnostics])
    #expect(AppSection.fromTargetSectionID("smart_care") == .smartCare)
    #expect(AppSection.fromTargetSectionID("deep_cleanup") == .deepCleanup)
    #expect(AppSection.fromTargetSectionID("protection") == .protection)
    #expect(AppSection.fromTargetSectionID("protect") == .protection)
    #expect(AppSection.fromTargetSectionID("permissions") == .protection)
    #expect(AppSection.fromTargetSectionID("privacy") == .protection)
    #expect(AppSection.fromTargetSectionID("clutter") == .clutter)
    #expect(AppSection.fromTargetSectionID("declutter") == .clutter)
    #expect(AppSection.fromTargetSectionID("space_lens") == .spaceLens)
    #expect(AppSection.fromTargetSectionID("spacelens") == .spaceLens)
    #expect(AppSection.fromTargetSectionID("cloud") == .cloudCleanup)
    #expect(AppSection.fromTargetSectionID("cloud_cleanup") == .cloudCleanup)
    #expect(AppSection.fromTargetSectionID("icloud") == .cloudCleanup)
    #expect(AppSection.fromTargetSectionID("performance") == .performance)
    #expect(AppSection.fromTargetSectionID("speed_up") == .performance)
    #expect(AppSection.fromTargetSectionID("software") == .software)
    #expect(AppSection.fromTargetSectionID("my_activity") == .myActivity)
    #expect(AppSection.fromTargetSectionID("ai_assistant") == .aiAssistant)
    #expect(AppSection.fromTargetSectionID("ai") == .aiAssistant)
    #expect(AppSection.fromTargetSectionID("ai_models") == .aiAssistant)
    #expect(AppSection.fromTargetSectionID("ai_review") == .aiAssistant)
    #expect(AppSection.fromTargetSectionID("diagnostics") == .diagnostics)
    #expect(AppSection.fromTargetSectionID("unknown_section") == nil)
  }

  /// 验证权限引导会话能够根据是否需要手动进入子页调整步骤流转。
  @Test("FDACoachSession adapts step progression for macOS 27.3+ manual drill-down vs older macOS")
  func coachSessionAdaptsForMacOS273() {
    let denied = FullDiskAccessStatus(
      isGranted: false,
      checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      isInApplicationsFolder: true
    )

    let macOS27Session = FDACoachSession(fdaStatus: denied, requiresManualDrillDown: true)
    #expect(macOS27Session.currentStep == .openFullDiskAccessPane)
    #expect(macOS27Session.guideSteps.count == 4)
    macOS27Session.advanceStep()
    #expect(macOS27Session.currentStep == .addApp)
    macOS27Session.advanceStep()
    #expect(macOS27Session.currentStep == .enableToggle)
    macOS27Session.advanceStep()
    #expect(macOS27Session.currentStep == .relaunch)

    let legacySession = FDACoachSession(fdaStatus: denied, requiresManualDrillDown: false)
    #expect(legacySession.currentStep == .addApp)
    #expect(legacySession.guideSteps.count == 3)
  }

  /// 验证悬浮权限面板停靠计算在屏幕边界内自动选择左右侧位置。
  @Test("Coach panel smart docking prefers right edge and flips left when near screen right edge")
  func coachDockPlacementClampsToScreenBounds() {
    let screen = CGRect(x: 0, y: 0, width: 1440, height: 900)
    let panelSize = CGSize(width: 356, height: 392)

    let centered = CGRect(x: 220, y: 200, width: 680, height: 520)
    let rightPlacement = MacOSHostServices.computeCoachDockPlacement(
      targetFrame: centered,
      panelSize: panelSize,
      visibleScreenFrame: screen
    )
    #expect(rightPlacement.edge == .trailingOfTarget)
    #expect(rightPlacement.frame.minX == centered.maxX + 14)
    #expect(screen.contains(rightPlacement.frame))

    let nearRight = CGRect(x: 740, y: 200, width: 680, height: 520)
    let leftPlacement = MacOSHostServices.computeCoachDockPlacement(
      targetFrame: nearRight,
      panelSize: panelSize,
      visibleScreenFrame: screen
    )
    #expect(leftPlacement.edge == .leadingOfTarget)
    #expect(leftPlacement.frame.maxX == nearRight.minX - 14)
    #expect(screen.contains(leftPlacement.frame))
  }

  /// 验证顶栏搜索框、下拉菜单与操作按钮保持一致的 32pt 渲染高度。
  @Test(
    "Header GlassSearchField, GlassBubbleMenu, and GlassBubbleButton render at identical 32pt height"
  )
  func headerControlsRenderAtExact32ptHeight() async throws {
    _ = NSApplication.shared

    var measuredHeights: [String: CGFloat] = [:]
    let probeView = HStack(spacing: 8) {
      GlassSearchField(text: .constant(""), prompt: "搜索")
        .frame(width: 180)
        .onGeometryChange(for: CGFloat.self) {
          $0.size.height
        } action: {
          measuredHeights["search"] = $0
        }
      GlassBubbleMenu("按名称 A–Z", systemImage: "arrow.up.arrow.down") {
        Button("按名称 A–Z") {}
      }
      .onGeometryChange(for: CGFloat.self) {
        $0.size.height
      } action: {
        measuredHeights["menu"] = $0
      }
      GlassBubbleButton("刷新", systemImage: "arrow.clockwise", fixedWidth: 88) {}
        .onGeometryChange(for: CGFloat.self) {
          $0.size.height
        } action: {
          measuredHeights["refresh"] = $0
        }
    }
    .padding(16)

    let (window, hostingView) = makeWindow(
      rootView: probeView, size: CGSize(width: 520, height: 80), dark: false)
    defer { window.close() }

    try await Task.sleep(for: .milliseconds(60))
    window.layoutIfNeeded()
    hostingView.layoutSubtreeIfNeeded()

    #expect(measuredHeights["search"] == 32.0)
    #expect(measuredHeights["menu"] == 32.0)
    #expect(measuredHeights["refresh"] == 32.0)
  }

  /// 验证同页多个毛玻璃选择框在不同文案长度下保持完全一致的宽度与高度对齐。
  @Test("Multiple GlassSelectField form controls align to identical width and height")
  func glassSelectFieldsAlignAcrossFormRows() async throws {
    _ = NSApplication.shared

    var widths: [String: CGFloat] = [:]
    var heights: [String: CGFloat] = [:]

    let probeView = VStack(alignment: .leading, spacing: 10) {
      HStack {
        Text("Low Disk")
        Spacer()
        GlassSelectField("Low Disk", selection: .constant("10%"), options: ["5%", "10%"]) { $0 }
          .onGeometryChange(for: CGSize.self) {
            $0.size
          } action: { size in
            widths["short"] = size.width
            heights["short"] = size.height
          }
      }
      HStack {
        Text("AI Language")
        Spacer()
        GlassSelectField(
          "AI Language",
          selection: .constant("Follow App Language"),
          options: ["Follow App Language", "English"]
        ) { $0 }
        .onGeometryChange(for: CGSize.self) {
          $0.size
        } action: { size in
          widths["long"] = size.width
          heights["long"] = size.height
        }
      }
      HStack(spacing: 8) {
        GlassSelectField(
          "Scope",
          selection: .constant("Global"),
          options: ["Global", "Applications"],
          width: .flexible(min: 118, max: .infinity)
        ) { $0 }
        .onGeometryChange(for: CGSize.self) {
          $0.size
        } action: { size in
          widths["flexLeft"] = size.width
          heights["flexLeft"] = size.height
        }

        GlassSelectField(
          "Match",
          selection: .constant("Path Prefix"),
          options: ["Path Prefix", "Exact ID"],
          width: .flexible(min: 118, max: .infinity)
        ) { $0 }
        .onGeometryChange(for: CGSize.self) {
          $0.size
        } action: { size in
          widths["flexRight"] = size.width
          heights["flexRight"] = size.height
        }
      }
    }
    .glassSelectWidth(.settingsStandard)
    .padding(16)

    let (window, hostingView) = makeWindow(
      rootView: probeView, size: CGSize(width: 440, height: 180), dark: false)
    defer { window.close() }

    try await Task.sleep(for: .milliseconds(60))
    window.layoutIfNeeded()
    hostingView.layoutSubtreeIfNeeded()

    #expect(widths["short"] == 176.0)
    #expect(widths["long"] == 176.0)
    #expect(heights["short"] == 30.0)
    #expect(heights["long"] == 30.0)
    let flexLeft = try #require(widths["flexLeft"])
    let flexRight = try #require(widths["flexRight"])
    #expect(abs(flexLeft - flexRight) <= 0.5)
    #expect(flexLeft >= 118.0)
  }
}
