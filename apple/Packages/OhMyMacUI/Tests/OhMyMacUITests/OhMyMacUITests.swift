// 验证界面层布局断点、本地化查表、主题设计令牌与核心组件的离屏渲染稳定性。

import AppKit
import Foundation
import SwiftUI
import Testing

@testable import OhMyMacUI

/// 覆盖界面层布局计算、本地化回退、语义主题色板及组件离屏布局的单元测试套件。
@Suite("Unit: OhMyMacUI Components & Layout")
struct OhMyMacUITests {
  /// 记录单个窗口尺寸断点对应的预期布局属性集合。
  private struct LayoutExpectation {
    let size: CGSize
    let short: Bool
    let narrow: Bool
    let floatingInspector: Bool
    let sidebar: CGFloat
    let inspector: CGFloat
    let gap: CGFloat
    let header: CGFloat
    let row: CGFloat
  }

  /// 验证多种典型窗口尺寸下的布局断点判定、侧栏宽度、浮层切换与低窗口工具栏高度。
  @Test("MacLayout computes breakpoints, sidebar width, inspector docking, and compact header")
  func macLayoutBreakpointsAcrossWindowSizes() {
    let cases: [LayoutExpectation] = [
      LayoutExpectation(
        size: CGSize(width: 920, height: 600),
        short: true,
        narrow: true,
        floatingInspector: true,
        sidebar: 182,
        inspector: 304,
        gap: 16,
        header: 62,
        row: 54
      ),
      LayoutExpectation(
        size: CGSize(width: 1027, height: 680),
        short: false,
        narrow: true,
        floatingInspector: true,
        sidebar: 182,
        inspector: 304,
        gap: 16,
        header: 76,
        row: 61.5
      ),
      LayoutExpectation(
        size: CGSize(width: 1028, height: 680),
        short: false,
        narrow: true,
        floatingInspector: false,
        sidebar: 182,
        inspector: 266,
        gap: 16,
        header: 76,
        row: 61.5
      ),
      LayoutExpectation(
        size: CGSize(width: 1140, height: 720),
        short: false,
        narrow: false,
        floatingInspector: false,
        sidebar: 204,
        inspector: 288,
        gap: 22,
        header: 76,
        row: 61.5
      ),
      LayoutExpectation(
        size: CGSize(width: 1440, height: 900),
        short: false,
        narrow: false,
        floatingInspector: false,
        sidebar: 204,
        inspector: 288,
        gap: 22,
        header: 76,
        row: 61.5
      ),
    ]

    for expected in cases {
      let layout = MacLayout(size: expected.size)
      #expect(layout.size == expected.size)
      #expect(layout.short == expected.short)
      #expect(layout.narrow == expected.narrow)
      #expect(layout.floatingInspector == expected.floatingInspector)
      #expect(layout.sidebar == expected.sidebar)
      #expect(layout.inspector == expected.inspector)
      #expect(layout.gap == expected.gap)
      #expect(layout.header == expected.header)
      #expect(layout.row == expected.row)
    }
  }

  /// 验证布局高度与宽度临界点精确边界及环境默认布局尺寸。
  @Test("MacLayout exact threshold boundaries and environment default")
  func macLayoutExactThresholdsAndDefault() {
    let atShortCeiling = MacLayout(size: CGSize(width: 1070, height: 670))
    #expect(atShortCeiling.short)
    #expect(atShortCeiling.narrow)
    #expect(!atShortCeiling.floatingInspector)
    #expect(atShortCeiling.header == 62)
    #expect(atShortCeiling.row == 54)
    #expect(atShortCeiling.sidebar == 182)
    #expect(atShortCeiling.inspector == 266)
    #expect(atShortCeiling.gap == 16)

    let aboveShortAndNarrow = MacLayout(size: CGSize(width: 1071, height: 671))
    #expect(!aboveShortAndNarrow.short)
    #expect(!aboveShortAndNarrow.narrow)
    #expect(!aboveShortAndNarrow.floatingInspector)
    #expect(aboveShortAndNarrow.header == 76)
    #expect(aboveShortAndNarrow.row == 61.5)
    #expect(aboveShortAndNarrow.sidebar == 204)
    #expect(aboveShortAndNarrow.inspector == 288)
    #expect(aboveShortAndNarrow.gap == 22)

    let defaultEnv = EnvironmentValues()
    #expect(defaultEnv.macLayout == MacLayout(size: CGSize(width: 1140, height: 720)))
    #expect(defaultEnv.fullDiskAccessActions == nil)
    #expect(defaultEnv.glassSelectWidth == nil)
    #expect(defaultEnv.glassSelectControlHeight == 30)
    #expect(!defaultEnv.glassSelectMonospaced)
    #expect(defaultEnv.glassSelectTruncationMode == .tail)
  }

  /// 验证毛玻璃选择框的语义宽度预设以及浅深色、禁用态、等宽字体与降低透明度下的离屏布局稳定性。
  @MainActor
  @Test("GlassSelectField enforces semantic width presets and renders across visual states")
  func glassSelectFieldPresetsAndOffscreenStates() {
    _ = NSApplication.shared
    #expect(GlassSelectWidth.settingsStandard == .fixed(176))
    #expect(GlassSelectWidth.settingsPaired == .fixed(108))
    #expect(GlassSelectWidth.dashboardStandard == .fixed(240))
    #expect(GlassSelectWidth.sheetStandard == .fixed(220))

    let sampleView = VStack(alignment: .leading, spacing: 10) {
      GlassSelectField(
        "Percentage",
        selection: .constant("10%"),
        options: ["5%", "10%", "15%"]
      ) { $0 }
      GlassSelectField(
        "Language",
        selection: .constant("Follow App Language"),
        options: ["Follow App Language", "English"],
        systemImage: "globe"
      ) { $0 }
      GlassSelectField(
        "Disabled",
        selection: .constant("03:00"),
        options: ["03:00", "04:00"],
        width: .settingsPaired
      ) { $0 }
      .glassSelectMonospaced()
      .disabled(true)
      HStack(spacing: 8) {
        GlassSelectField(
          "Scope",
          selection: .constant("Global"),
          options: ["Global", "Cleanup"],
          width: .flexible(min: 118, max: .infinity)
        ) { $0 }
        GlassSelectField(
          "Match",
          selection: .constant("Path Prefix"),
          options: ["Path Prefix", "Exact ID"],
          width: .flexible(min: 118, max: .infinity)
        ) { $0 }
      }
      GlassSelectField(
        "Auto",
        selection: .constant("gpt-5.4-mini"),
        options: ["gpt-5.4-mini", "gemini-2.5-flash"],
        width: .automatic
      ) { $0 }
      .glassSelectControlHeight(34)
      .glassSelectTruncationMode(.middle)
    }
    .glassSelectWidth(.settingsStandard)
    .padding(16)
    .background(OhMyMacTheme.panel)

    let modes: [(ColorScheme, NSAppearance.Name)] = [(.light, .aqua), (.dark, .darkAqua)]
    for (scheme, appearance) in modes {
      let metrics = layoutOffscreen(
        sampleView,
        size: CGSize(width: 420, height: 260),
        colorScheme: scheme,
        appearanceName: appearance
      )
      #expect(metrics.bounds.width == 420)
      #expect(metrics.fittingSize.height > 0)
    }
  }

  /// 验证界面本地化器在中英文查表、参数格式化、区域匹配及未知键回退上的行为。
  @Test("UILocalizer supports zh-Hans/en lookup, argument formatting, and unknown key fallback")
  func uiLocalizerLookupFormattingAndFallback() throws {
    let zhTable = try #require(UILocalizer.stringsTable(forLanguageCode: "zh-Hans"))
    let enTable = try #require(UILocalizer.stringsTable(forLanguageCode: "en"))
    #expect(!zhTable.isEmpty)
    #expect(Set(zhTable.keys) == Set(enTable.keys))
    #expect(UILocalizer.stringsTable(forLanguageCode: "xx-INVALID") == nil)

    let zhLocale = Locale(identifier: "zh-Hans")
    let zhRegionLocale = Locale(identifier: "zh_CN")
    let enLocale = Locale(identifier: "en")
    let enRegionLocale = Locale(identifier: "en_US")

    #expect(UILocalizer.tr("ui.search.focus", locale: zhLocale) == "聚焦搜索")
    #expect(UILocalizer.tr("ui.search.focus", locale: zhRegionLocale) == "聚焦搜索")
    #expect(UILocalizer.tr("ui.search.clear", locale: zhLocale) == "清空搜索")
    #expect(UILocalizer.tr("ui.search.focus", locale: enLocale) == "Focus search")
    #expect(UILocalizer.tr("ui.search.focus", locale: enRegionLocale) == "Focus search")
    #expect(UILocalizer.tr("ui.search.clear", locale: enLocale) == "Clear search")

    #expect(
      UILocalizer.tr("ui.tab.badgeAccessibility", locale: zhLocale, "深度清理", "12")
        == "深度清理，12 项"
    )
    #expect(
      UILocalizer.tr("ui.tab.badgeAccessibility", locale: enLocale, "Cleanup", "12")
        == "Cleanup, 12 items"
    )
    #expect(UILocalizer.tr("ui.metric.tooltip", locale: zhLocale, "空间", "4.2 GB") == "空间：4.2 GB")
    #expect(
      UILocalizer.tr("ui.metric.tooltip", locale: enLocale, "Space", "4.2 GB") == "Space: 4.2 GB"
    )
    #expect(
      UILocalizer.tr("ui.sceneCard.tooltip", locale: zhLocale, "清理", "2.1 GB", "6 项")
        == "清理：2.1 GB（6 项）"
    )
    #expect(
      UILocalizer.tr("ui.sceneCard.tooltip", locale: enLocale, "Cleanup", "2.1 GB", "6 items")
        == "Cleanup: 2.1 GB (6 items)"
    )
    #expect(
      UILocalizer.tr("ui.search.tooltip", locale: enLocale, "Filter") == "Filter (⌘F)"
    )

    let unknownKey = "ui.test.missing.key.sentinel"
    #expect(UILocalizer.tr(unknownKey, locale: zhLocale) == unknownKey)
    #expect(UILocalizer.tr(unknownKey, locale: enLocale) == unknownKey)
    #expect(UILocalizer.tr(unknownKey, locale: enLocale, "unused") == unknownKey)
  }

  /// 验证主题尺寸、圆角、布局间距以及浅深色语义色板对比度不变量。
  @Test("OhMyMacTheme enforces geometry tokens and light/dark semantic color contrast")
  func ohMyMacThemeTokenInvariants() throws {
    #expect(OhMyMacTheme.metricCardHeight == 86)
    #expect(OhMyMacTheme.cardCornerRadius == 16)
    #expect(OhMyMacTheme.metricCardHeight > OhMyMacTheme.cardCornerRadius * 2)

    let compactLayout = MacLayout(size: CGSize(width: 920, height: 600))
    let standardLayout = MacLayout(size: CGSize(width: 1140, height: 720))
    #expect(compactLayout.sidebar < standardLayout.sidebar)
    #expect(compactLayout.gap < standardLayout.gap)
    #expect(compactLayout.header < standardLayout.header)
    #expect(compactLayout.row < standardLayout.row)

    let lightAppearance = try #require(NSAppearance(named: .aqua))
    let darkAppearance = try #require(NSAppearance(named: .darkAqua))

    let lightPanel = try resolveRGB(OhMyMacTheme.baseCanvasColor(for: .light), in: lightAppearance)
    let darkPanel = try resolveRGB(OhMyMacTheme.baseCanvasColor(for: .dark), in: darkAppearance)
    let lightInk = try resolveRGB(OhMyMacTheme.ink, in: lightAppearance)
    let darkInk = try resolveRGB(OhMyMacTheme.ink, in: darkAppearance)

    #expect(luminance(lightPanel) > 0.90)
    #expect(luminance(darkPanel) < 0.20)
    #expect(luminance(lightInk) < 0.25)
    #expect(luminance(darkInk) > 0.85)

    let semanticPalette: [Color] = [
      OhMyMacTheme.ink,
      OhMyMacTheme.detail,
      OhMyMacTheme.panel,
      OhMyMacTheme.paper,
      OhMyMacTheme.soft,
      OhMyMacTheme.field,
      OhMyMacTheme.selection,
      OhMyMacTheme.sidebar,
      OhMyMacTheme.sidebarSelection,
      OhMyMacTheme.sidebarLabel,
      OhMyMacTheme.accentBlue,
      OhMyMacTheme.primaryButton,
      OhMyMacTheme.destructiveButton,
      OhMyMacTheme.safeEmerald,
      OhMyMacTheme.brewAmber,
      OhMyMacTheme.dangerCoral,
      OhMyMacTheme.line,
      OhMyMacTheme.edge,
      OhMyMacTheme.veil,
      OhMyMacTheme.storeIndigo,
      OhMyMacTheme.caskViolet,
    ]
    for color in semanticPalette {
      let lightRGBA = try resolveRGB(color, in: lightAppearance)
      let darkRGBA = try resolveRGB(color, in: darkAppearance)
      #expect(lightRGBA.alpha > 0 && lightRGBA.alpha <= 1)
      #expect(darkRGBA.alpha > 0 && darkRGBA.alpha <= 1)
    }
  }

  /// 验证内置矢量插图资源在资源包中均可成功加载且具备有效尺寸。
  @MainActor
  @Test("MacArtwork loads all bundled SVG resources with positive dimensions")
  func macArtworkLoadsBundledAssets() {
    #expect(MacArtwork.allCases.count == 3)
    for artwork in MacArtwork.allCases {
      let image = artwork.image
      #expect(image.size.width > 0)
      #expect(image.size.height > 0)
    }
  }

  /// 验证三套可选品牌图标风格均正确加载高清图标、程序坞图标与单色菜单栏模板图标并可持久化切换。
  @MainActor
  @Test("BrandIconStyle loads all three themes and persists selection in isolated UserDefaults")
  func brandIconStylesLoadAndPersist() {
    #expect(BrandIconStyle.allCases.count == 3)
    for style in BrandIconStyle.allCases {
      #expect(style.iconImage.size.width >= 256)
      #expect(style.dockIconImage.size.width == 512)
      let template = style.menuBarTemplateImage
      #expect(template.isTemplate)
      #expect(template.size.width > 0)
      #expect(template.size.height > 0)
    }

    let suiteName = "dev.ohmymac.tests.brandIcon.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defaults.removePersistentDomain(forName: suiteName)
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let store = BrandIconStore(defaults: defaults, applyToDock: false)
    #expect(store.selectedStyle == .liquidRing)
    store.selectedStyle = .corePrism
    #expect(
      defaults.string(forKey: BrandIconStore.defaultsKey) == BrandIconStyle.corePrism.rawValue)

    let reloaded = BrandIconStore(defaults: defaults, applyToDock: false)
    #expect(reloaded.selectedStyle == .corePrism)
  }

  /// 验证核心界面组件在浅色与深色模式下离屏实例化及宿主视图布局不崩溃。
  @MainActor
  @Test("Core OhMyMacUI components lay out offscreen in light and dark modes without crashing")
  func coreComponentsOffscreenLayoutInLightAndDarkModes() {
    _ = NSApplication.shared
    let modes: [(ColorScheme, NSAppearance.Name)] = [
      (.light, .aqua),
      (.dark, .darkAqua),
    ]
    let layout = MacLayout(size: CGSize(width: 1140, height: 720))

    for (scheme, appearanceName) in modes {
      let gallery = buildComponentGallery(layout: layout)
      let metrics = layoutOffscreen(
        gallery,
        size: CGSize(width: 960, height: 720),
        colorScheme: scheme,
        appearanceName: appearanceName
      )
      #expect(metrics.bounds.width == 960)
      #expect(metrics.bounds.height == 720)
      #expect(metrics.fittingSize.width > 0)
      #expect(metrics.fittingSize.height > 0)
    }
  }

  /// 组装涵盖玻璃卡片、场景指标、状态徽章、搜索框、进度条与布局容器的测试视图集合。
  @MainActor
  private func buildComponentGallery(layout: MacLayout) -> some View {
    let searchBinding = Binding<String>(get: { "Xcode" }, set: { _ in })
    let emptySearchBinding = Binding<String>(get: { "" }, set: { _ in })
    let segments = [
      StorageCompositionBar.Segment(
        id: "stale",
        label: "Stale",
        bytes: 1_200_000_000,
        color: OhMyMacTheme.storeIndigo
      ),
      StorageCompositionBar.Segment(
        id: "cache",
        label: "Caches",
        bytes: 800_000_000,
        color: OhMyMacTheme.safeEmerald
      ),
    ]

    return ZStack {
      UnifiedAppBackdrop()
      OhMyMacScrollView(forceVisibleForPreview: true) {
        VStack(alignment: .leading, spacing: 14) {
          MacToolbar("OhMyMacUI Gallery") {
            Spacer()
            FixedStatusPill(mode: .busy(message: "Scanning caches...", fraction: 0.65))
          }

          GlassSurfaceCard(tint: OhMyMacTheme.accentBlue, isHighlighted: true) {
            HStack(spacing: 12) {
              SceneMetricCard(
                title: "Reclaimable",
                value: "4.2 GB",
                subtitle: "12 items",
                systemImage: "sparkles",
                tint: OhMyMacTheme.accentBlue,
                isSelected: true
              ) {}
              SceneMetricCard(
                title: "Protected",
                value: "640 MB",
                subtitle: "2 locked",
                systemImage: "lock.shield",
                tint: OhMyMacTheme.brewAmber,
                isDimmed: true
              )
            }
          }

          HStack(spacing: 8) {
            StatusBadge(
              "Safe", systemImage: "checkmark.circle.fill", tint: OhMyMacTheme.safeEmerald)
            StatusBadge("Long status title for truncation verification", maxWidth: 120)
            FixedStatusPill(mode: .idle(text: "Ready", tint: OhMyMacTheme.safeEmerald))
            FixedStatusPill(mode: .error(message: "Permission required"))
          }

          HStack(spacing: 10) {
            GlassSearchField(text: searchBinding, prompt: "Search items")
            GlassSearchField(text: emptySearchBinding, prompt: "Filter caches")
          }

          StorageCompositionBar(segments: segments, showLegend: true)
          StorageCompositionBar(segments: [], showLegend: false)

          MacGroup {
            MacSectionTitle("Details")
            MacInfoRow("Runtime", "OrbStack", technical: true)
            MacRule()
            TruncatedTooltipText("/Users/example/Library/Caches/VeryLongComponentPath")
          }

          HStack(spacing: 10) {
            MacInsightCard(
              title: "Docker",
              value: "2.4 GB",
              symbol: "cube.transparent.fill",
              tint: OhMyMacTheme.caskViolet,
              isSelected: true
            ) {}
            GlassBubbleButton("Rescan", systemImage: "arrow.clockwise", isProminent: true) {}
            MacIconButton("Close", symbol: "xmark", style: .close) {}
            MacArtwork.mark.view(28)
          }

          GlassEmptyStateCard(
            title: "Nothing to clean",
            subtitle: "All tracked directories are clean.",
            systemImage: "checkmark.seal.fill",
            actionTitle: "Scan Again"
          ) {}
        }
        .padding(16)
      }
    }
    .environment(\.macLayout, layout)
  }

  /// 在离屏窗口中托管并完成目标视图的完整布局计算。
  @MainActor
  private func layoutOffscreen<V: View>(
    _ view: V,
    size: CGSize,
    colorScheme: ColorScheme,
    appearanceName: NSAppearance.Name
  ) -> (bounds: CGRect, fittingSize: CGSize) {
    let appearance = NSAppearance(named: appearanceName)
    let root = AnyView(
      view
        .environment(\.colorScheme, colorScheme)
        .environment(\.locale, Locale(identifier: "zh-Hans"))
        .frame(width: size.width, height: size.height)
    )
    let hostingView = NSHostingView(rootView: root)
    hostingView.safeAreaRegions = []
    hostingView.frame = CGRect(origin: .zero, size: size)
    hostingView.appearance = appearance

    let window = NSWindow(
      contentRect: CGRect(origin: .zero, size: size),
      styleMask: [.titled, .closable, .resizable],
      backing: .buffered,
      defer: false
    )
    window.isReleasedWhenClosed = false
    window.appearance = appearance
    window.contentView = hostingView
    window.setContentSize(size)
    defer { window.close() }

    window.layoutIfNeeded()
    hostingView.layoutSubtreeIfNeeded()
    if let rep = hostingView.bitmapImageRepForCachingDisplay(in: hostingView.bounds) {
      hostingView.cacheDisplay(in: hostingView.bounds, to: rep)
    }
    return (hostingView.bounds, hostingView.fittingSize)
  }

  /// 在指定系统外观上下文下将语义颜色解析为 sRGB 分量。
  private func resolveRGB(
    _ color: Color,
    in appearance: NSAppearance
  ) throws -> (red: CGFloat, green: CGFloat, blue: CGFloat, alpha: CGFloat) {
    var resolved: NSColor?
    appearance.performAsCurrentDrawingAppearance {
      resolved = NSColor(color).usingColorSpace(.sRGB)
    }
    let rgb = try #require(resolved)
    return (rgb.redComponent, rgb.greenComponent, rgb.blueComponent, rgb.alphaComponent)
  }

  /// 根据 sRGB 分量计算感知亮度以校验浅深色对比度方向。
  private func luminance(
    _ rgba: (red: CGFloat, green: CGFloat, blue: CGFloat, alpha: CGFloat)
  ) -> CGFloat {
    0.2126 * rgba.red + 0.7152 * rgba.green + 0.0722 * rgba.blue
  }
}
