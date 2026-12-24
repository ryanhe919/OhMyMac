// 全量视觉场景矩阵离屏截图渲染测试。

import AppKit
import FeatureCleanup
import FeatureSoftware
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension OhMyMacVisualTests {
  /// 渲染覆盖各页面、卡片、主题与边界态的全量视觉场景矩阵截图。
  @Test("Render full visual scenario matrix across all pages, cards, themes, and edge cases")
  func renderVisualScenarioMatrix() throws {
    _ = NSApplication.shared
    let outDir = Self.outputDirectory
    try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

    try captureSoftwarePrimaryScenarios(in: outDir)
    try captureSoftwareEdgeScenarios(in: outDir)
    try captureSettingsAndDiagnosticsScenarios(in: outDir)
    try captureComponentStressScenarios(in: outDir)
    try captureCoachPreviewScenarios(in: outDir)
    try captureDeepCleanupScenarios(in: outDir)

    let pngFiles = try FileManager.default.contentsOfDirectory(atPath: outDir.path)
      .filter { $0.hasSuffix(".png") }
    #expect(pngFiles.count >= 26)
  }

  /// 渲染软件管理主界面的常规填充、空数据与无搜索结果场景。
  private func captureSoftwarePrimaryScenarios(in outDir: URL) throws {
    let standardSize = CGSize(width: 1140, height: 720)
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .populated),
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .populated),
          autoRefreshOnAppear: false,
          initialSelection: MockOhMyMacEngine.sampleItems.first?.id
        )
      ),
      filename: "01_software_populated_dark.png",
      size: standardSize,
      dark: true,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .populated),
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .populated),
          autoRefreshOnAppear: false,
          initialSelection: MockOhMyMacEngine.sampleItems[1].id
        )
      ),
      filename: "02_software_populated_light.png",
      size: standardSize,
      dark: false,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .empty),
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .empty),
          autoRefreshOnAppear: false
        )
      ),
      filename: "03_software_empty_dark.png",
      size: standardSize,
      dark: true,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .populated),
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .populated),
          autoRefreshOnAppear: false,
          initialSearch: "不存在的软件XYZ-2026"
        )
      ),
      filename: "04_software_no_filter_match_dark.png",
      size: standardSize,
      dark: true,
      in: outDir
    )
  }

  /// 渲染软件管理界面的扫描中、超长名称、紧凑尺寸与可恢复错误场景。
  private func captureSoftwareEdgeScenarios(in outDir: URL) throws {
    let standardSize = CGSize(width: 1140, height: 720)
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .populated),
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .populated),
          autoRefreshOnAppear: false,
          initialIsScanning: true,
          initialProgress: ScanProgressEvent(
            stage: "homebrew",
            message: "正在读取 Homebrew 元数据 (1/2)...",
            completedSteps: 1,
            totalSteps: 2,
            discoveredCount: 55
          ),
          initialSelection: MockOhMyMacEngine.sampleItems.first?.id
        )
      ),
      filename: "05_software_refreshing_dark.png",
      size: standardSize,
      dark: true,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .longNames),
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .longNames),
          autoRefreshOnAppear: false,
          initialSelection: MockOhMyMacEngine.longNameItems.first?.id
        )
      ),
      filename: "06_software_long_names_dark.png",
      size: standardSize,
      dark: true,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .longNames),
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .longNames),
          autoRefreshOnAppear: false,
          initialSelection: MockOhMyMacEngine.longNameItems.first?.id
        )
      ),
      filename: "07_software_long_names_compact_920x600.png",
      size: CGSize(width: 920, height: 600),
      dark: true,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .error("扫描 /opt/homebrew 失败：权限不足")),
        initialSection: .software,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .populated),
          autoRefreshOnAppear: false,
          initialError: "扫描 /opt/homebrew 失败：目录读取权限不足"
        )
      ),
      filename: "08_software_error_dark.png",
      size: standardSize,
      dark: true,
      in: outDir
    )
  }

  /// 渲染系统设置权限状态与核心诊断视图的边界场景。
  private func captureSettingsAndDiagnosticsScenarios(in outDir: URL) throws {
    let fdaDeniedStatus = FullDiskAccessStatus(
      isGranted: false,
      checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      isInApplicationsFolder: true
    )
    let fdaGrantedStatus = FullDiskAccessStatus(
      isGranted: true,
      checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      isInApplicationsFolder: true
    )

    try capture(
      MacSettingsView(initialFDAStatus: fdaDeniedStatus),
      filename: "09_settings_fda_denied_dark.png",
      size: CGSize(width: 500, height: 590),
      dark: true,
      in: outDir
    )
    try capture(
      MacSettingsView(initialFDAStatus: fdaGrantedStatus),
      filename: "10_settings_fda_granted_light.png",
      size: CGSize(width: 500, height: 590),
      dark: false,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .longNames),
        initialSection: .diagnostics,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .longNames),
          autoRefreshOnAppear: false
        )
      ),
      filename: "11_diagnostics_many_providers_dark.png",
      size: CGSize(width: 1140, height: 720),
      dark: true,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: MockOhMyMacEngine(scenario: .empty),
        initialSection: .diagnostics,
        softwareStore: SoftwareStore(
          engine: MockOhMyMacEngine(scenario: .empty),
          autoRefreshOnAppear: false
        )
      ),
      filename: "12_diagnostics_empty_providers_light.png",
      size: CGSize(width: 1140, height: 720),
      dark: false,
      in: outDir
    )
  }

  /// 渲染独立组件压力矩阵、顶栏控件对齐与悬浮滚动条场景。
  private func captureComponentStressScenarios(in outDir: URL) throws {
    try capture(
      sceneCardsMatrixView(),
      filename: "13_scene_cards_matrix_dark.png",
      size: CGSize(width: 1040, height: 260),
      dark: true,
      in: outDir
    )
    try capture(
      headerControlsAlignmentView(),
      filename: "14_header_controls_alignment_light.png",
      size: CGSize(width: 560, height: 96),
      dark: false,
      in: outDir
    )
    try capture(
      overlayScrollbarPreviewView(),
      filename: "15_overlay_scrollbar_active_dark.png",
      size: CGSize(width: 640, height: 380),
      dark: true,
      in: outDir
    )
  }

  /// 构建场景指标卡与状态胶囊边界展示视图。
  private func sceneCardsMatrixView() -> some View {
    ZStack {
      UnifiedAppBackdrop()
      VStack(alignment: .leading, spacing: 14) {
        Text("场景卡边界可视化矩阵（有数据 / 无数据 / 选中态 / 超大数值 / 超长名称）")
          .font(.system(size: 16, weight: .semibold, design: .rounded))

        LazyVGrid(
          columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4),
          spacing: 10
        ) {
          SceneMetricCard(
            title: "全部软件（选中态）",
            value: "150",
            subtitle: "已纳管",
            systemImage: "square.grid.2x2.fill",
            tint: OhMyMacTheme.accentBlue,
            isSelected: true
          )
          SceneMetricCard(
            title: "无数据状态卡片",
            value: "0",
            subtitle: "暂无数据",
            systemImage: "tray.fill",
            tint: OhMyMacTheme.storeIndigo,
            isDimmed: true
          )
          SceneMetricCard(
            title: "超大体积统计",
            value: "99,999+",
            subtitle: "1.28 TB APFS",
            systemImage: "internaldrive.fill",
            tint: OhMyMacTheme.brewAmber
          )
          SceneMetricCard(
            title: "超长场景卡片标题测试不会撑破卡片高度或挤压数值",
            value: "v2026.12.23-beta.99",
            subtitle: "超长副标题截断与悬停完整显示测试",
            systemImage: "sparkles",
            tint: OhMyMacTheme.caskViolet
          )
        }

        HStack(spacing: 10) {
          FixedStatusPill(mode: .idle(text: "已同步 · 150 项", tint: OhMyMacTheme.safeEmerald))
          FixedStatusPill(
            mode: .busy(message: "正在扫描超长目录名称 /Users/heyufan/Applications...", fraction: 0.55))
          FixedStatusPill(mode: .error(message: "读取受保护路径失败：Operation not permitted (EPERM)"))
        }
      }
      .padding(24)
    }
  }

  /// 构建顶栏搜索框、排序菜单与刷新按钮的对齐预览视图。
  private func headerControlsAlignmentView() -> some View {
    ZStack {
      UnifiedAppBackdrop()
      HStack(spacing: 10) {
        GlassSearchField(text: .constant(""), prompt: "搜索名称、Bundle ID、路径")
          .frame(width: 220)
        GlassBubbleMenu("按名称 A–Z", systemImage: "arrow.up.arrow.down") {
          Button("按名称 A–Z") {}
          Button("按来源分组") {}
        }
        GlassBubbleButton(
          "刷新", systemImage: "arrow.clockwise", tint: OhMyMacTheme.accentBlue, fixedWidth: 88
        ) {}
      }
      .padding(24)
    }
  }

  /// 构建悬浮滚动条激活状态的视觉预览视图。
  private func overlayScrollbarPreviewView() -> some View {
    ZStack {
      UnifiedAppBackdrop()
      OhMyMacScrollView(trailingInset: 4, forceVisibleForPreview: true) {
        VStack(spacing: 10) {
          GlassSurfaceCard(padding: 12, cornerRadius: 14) {
            HStack {
              Text("悬浮滚动条测试卡片（滚动时渐显，不挤压页面）")
                .font(.system(size: 13, weight: .semibold))
              Spacer()
              StatusBadge("0pt 挤压", systemImage: "checkmark.circle", tint: OhMyMacTheme.safeEmerald)
            }
          }
          ForEach(1...14, id: \.self) { idx in
            GlassSurfaceCard(padding: 10, cornerRadius: 12) {
              HStack {
                Text("已安装应用示例 #\(idx)")
                  .font(.system(size: 12.5, weight: .medium))
                Spacer()
                Text("68.4 MB")
                  .font(.system(size: 11.5))
                  .monospacedDigit()
                  .foregroundStyle(.secondary)
              }
            }
          }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
      }
    }
  }

  /// 渲染权限悬浮向导五个步骤的组合预览截图。
  private func captureCoachPreviewScenarios(in outDir: URL) throws {
    let fdaDeniedStatus = FullDiskAccessStatus(
      isGranted: false,
      checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      isInApplicationsFolder: true
    )
    let fdaGrantedStatus = FullDiskAccessStatus(
      isGranted: true,
      checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
      isInApplicationsFolder: true
    )
    let previewSize = CGSize(width: 1120, height: 600)

    try capture(
      coachCompositePreview(status: fdaDeniedStatus, step: .openFullDiskAccessPane, dark: false),
      filename: "16_fda_coach_step0_open_subpane_light.png",
      size: previewSize,
      dark: false,
      in: outDir
    )
    try capture(
      coachCompositePreview(status: fdaDeniedStatus, step: .addApp, dark: true),
      filename: "17_fda_coach_step1_add_app_dark.png",
      size: previewSize,
      dark: true,
      in: outDir
    )
    try capture(
      coachCompositePreview(status: fdaDeniedStatus, step: .enableToggle, dark: true),
      filename: "18_fda_coach_step2_toggle_dark.png",
      size: previewSize,
      dark: true,
      in: outDir
    )
    try capture(
      coachCompositePreview(status: fdaDeniedStatus, step: .relaunch, dark: false),
      filename: "19_fda_coach_step3_relaunch_light.png",
      size: previewSize,
      dark: false,
      in: outDir
    )
    try capture(
      coachCompositePreview(status: fdaGrantedStatus, step: .granted, dark: true),
      filename: "20_fda_coach_step4_granted_dark.png",
      size: previewSize,
      dark: true,
      in: outDir
    )
  }

  /// 渲染深度清理工作区及设置、确认弹窗的视觉场景截图。
  private func captureDeepCleanupScenarios(in outDir: URL) throws {
    let standardSize = CGSize(width: 1140, height: 720)
    let preScanEngine = MockOhMyMacEngine(cleanupReport: nil)
    try capture(
      RootSplitView(
        engine: preScanEngine,
        initialSection: .deepCleanup,
        cleanupStore: CleanupStore(engine: preScanEngine, initialReport: nil)
      ),
      filename: "51_deep_cleanup_prescan_dark.png",
      size: standardSize,
      dark: true,
      in: outDir
    )

    let cleanupEngine = MockOhMyMacEngine(scenario: .populated)
    try capture(
      RootSplitView(
        engine: cleanupEngine,
        initialSection: .deepCleanup,
        cleanupStore: CleanupStore(
          engine: cleanupEngine,
          initialReport: MockOhMyMacEngine.sampleCleanupReport,
          initialSelection: MockOhMyMacEngine.sampleCleanupItems[2].id
        )
      ),
      filename: "52_deep_cleanup_populated_protected_inspector_dark.png",
      size: standardSize,
      dark: true,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: cleanupEngine,
        initialSection: .deepCleanup,
        cleanupStore: CleanupStore(
          engine: cleanupEngine,
          initialReport: MockOhMyMacEngine.sampleCleanupReport,
          initialFilter: .category(.duplicateFiles),
          initialSelection: MockOhMyMacEngine.sampleCleanupItems[4].id
        )
      ),
      filename: "53_deep_cleanup_duplicates_light.png",
      size: standardSize,
      dark: false,
      in: outDir
    )
    try capture(
      RootSplitView(
        engine: cleanupEngine,
        initialSection: .deepCleanup,
        cleanupStore: CleanupStore(
          engine: cleanupEngine,
          initialReport: MockOhMyMacEngine.sampleCleanupReport,
          initialFilter: .category(.dockerSlimming),
          initialSelection: MockOhMyMacEngine.sampleCleanupItems[8].id
        )
      ),
      filename: "54_deep_cleanup_docker_compact_920x600.png",
      size: CGSize(width: 920, height: 600),
      dark: true,
      in: outDir
    )
    try capture(
      CleanupSettingsSheet(
        initialConfig: CleanupConfig(
          projectRoots: ["/Users/heyufan/Projects", "/Users/heyufan/Workspaces"],
          ignoredPaths: ["/Users/heyufan/Projects/prod-bot/.venv"]
        ),
        onSave: { _ in },
        onReset: {},
        onCancel: {}
      ),
      filename: "55_deep_cleanup_settings_light.png",
      size: CGSize(width: 740, height: 620),
      dark: false,
      in: outDir
    )
    try capture(
      CleanupConfirmSheet(
        store: CleanupStore(
          engine: cleanupEngine,
          initialReport: MockOhMyMacEngine.sampleCleanupReport
        ),
        onClose: {}
      ),
      filename: "56_deep_cleanup_confirm_dark.png",
      size: CGSize(width: 620, height: 520),
      dark: true,
      in: outDir
    )
  }
}
