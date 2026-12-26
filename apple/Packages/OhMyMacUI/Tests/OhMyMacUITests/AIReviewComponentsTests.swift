// 验证 AI 审核语义分级令牌与全套可复用 SwiftUI 审核展示组件的布局稳定性与视觉不变量。

import AppKit
import Foundation
import SwiftUI
import Testing

@testable import OhMyMacUI

/// 覆盖 AI 审核语义分级、结论徽章、触发按钮、详情卡片、行级浮层与批量横幅的单元测试套件。
@Suite("Unit: OhMyMacUI AI Review Components")
struct AIReviewComponentsTests {
  /// 验证全部五档 AI 审核结论语义等级均具备唯一且有效的系统图标与浅深色自适应着色。
  @Test("AIVerdictTone defines distinct valid SF Symbols and adaptive colors for all cases")
  func verdictToneIconsAndAdaptiveColors() throws {
    let tones = AIVerdictTone.allCases
    #expect(tones == [.safe, .caution, .keep, .suspicious, .uncertain])

    let icons = tones.map(\.systemImage)
    #expect(Set(icons).count == tones.count)
    for icon in icons {
      #expect(!icon.isEmpty)
      let symbol = NSImage(systemSymbolName: icon, accessibilityDescription: nil)
      #expect(symbol != nil)
    }

    let lightAppearance = try #require(NSAppearance(named: .aqua))
    let darkAppearance = try #require(NSAppearance(named: .darkAqua))
    let expectedTokens: [AIVerdictTone: Color] = [
      .safe: OhMyMacTheme.safeEmerald,
      .caution: OhMyMacTheme.brewAmber,
      .keep: OhMyMacTheme.accentBlue,
      .suspicious: OhMyMacTheme.dangerCoral,
      .uncertain: OhMyMacTheme.detail,
    ]

    for tone in tones {
      let expected = try #require(expectedTokens[tone])
      for appearance in [lightAppearance, darkAppearance] {
        let actualRGB = try resolveRGB(tone.tint, in: appearance)
        let expectedRGB = try resolveRGB(expected, in: appearance)
        #expect(actualRGB.alpha > 0 && actualRGB.alpha <= 1)
        #expect(abs(actualRGB.red - expectedRGB.red) < 0.001)
        #expect(abs(actualRGB.green - expectedRGB.green) < 0.001)
        #expect(abs(actualRGB.blue - expectedRGB.blue) < 0.001)
      }
    }
  }

  /// 验证置信度百分比格式化对常规区间、边界夹紧与非有限浮点数的正确处理。
  @Test("AIReviewVerdictBadge clamps and formats confidence percentages safely")
  func confidencePercentFormatting() {
    #expect(AIReviewVerdictBadge.confidencePercent(from: nil) == nil)
    #expect(AIReviewVerdictBadge.confidencePercent(from: .nan) == nil)
    #expect(AIReviewVerdictBadge.confidencePercent(from: .infinity) == nil)
    #expect(AIReviewVerdictBadge.confidencePercent(from: -.infinity) == nil)
    #expect(AIReviewVerdictBadge.confidencePercent(from: -0.25) == 0)
    #expect(AIReviewVerdictBadge.confidencePercent(from: 0.0) == 0)
    #expect(AIReviewVerdictBadge.confidencePercent(from: 0.924) == 92)
    #expect(AIReviewVerdictBadge.confidencePercent(from: 0.926) == 93)
    #expect(AIReviewVerdictBadge.confidencePercent(from: 1.0) == 100)
    #expect(AIReviewVerdictBadge.confidencePercent(from: 1.45) == 100)
  }

  /// 验证触发按钮在空闲态与加载态之间切换时尺寸保持严格一致且不产生布局抖动。
  @MainActor
  @Test("AIReviewActionButton maintains zero layout shift when toggling loading state")
  func actionButtonZeroLayoutShiftAcrossLoadingStates() {
    _ = NSApplication.shared
    for isCompact in [false, true] {
      let idleSize = measureFittingSize(
        AIReviewActionButton(
          "AI 审核",
          loadingTitle: "AI 审核中...",
          isLoading: false,
          isCompact: isCompact
        ) {}
      )
      let loadingSize = measureFittingSize(
        AIReviewActionButton(
          "AI 审核",
          loadingTitle: "AI 审核中...",
          isLoading: true,
          isCompact: isCompact
        ) {}
      )
      #expect(idleSize.width > 0)
      #expect(abs(idleSize.width - loadingSize.width) < 0.5)
      #expect(abs(idleSize.height - loadingSize.height) < 0.5)
      let expectedHeight: CGFloat = isCompact ? 26 : 32
      #expect(abs(idleSize.height - expectedHeight) < 0.5)
    }
  }

  /// 验证结论徽章在标准与紧凑模式下均保持固定高度且超长标签被稳定截断。
  @MainActor
  @Test("AIReviewVerdictBadge preserves fixed height and bounded width for long labels")
  func verdictBadgeGeometryInvariants() {
    _ = NSApplication.shared
    let standardSize = measureFittingSize(
      AIReviewVerdictBadge(
        tone: .safe,
        label: "AI 建议可删的非常长的一段测试标签内容用于验证自动截断与宽度上限",
        confidence: 0.92,
        compact: false
      )
    )
    let compactSize = measureFittingSize(
      AIReviewVerdictBadge(
        tone: .suspicious,
        label: "AI 高风险可疑项超长文本测试内容",
        confidence: 0.88,
        compact: true
      )
    )
    #expect(abs(standardSize.height - 22) < 0.5)
    #expect(abs(compactSize.height - 20) < 0.5)
    #expect(standardSize.width < 260)
    #expect(compactSize.width < 200)
  }

  /// 验证全部 AI 审核展示组件在浅色与深色模式、全结论等级与多业务状态下离屏布局均不崩溃。
  @MainActor
  @Test("All AI review components render offscreen across tones, states, and appearances")
  func allAIReviewComponentsOffscreenLayout() {
    _ = NSApplication.shared
    let modes: [(ColorScheme, NSAppearance.Name)] = [
      (.light, .aqua),
      (.dark, .darkAqua),
    ]

    for (scheme, appearanceName) in modes {
      let gallery = buildAIReviewGallery()
      let metrics = layoutOffscreen(
        gallery,
        size: CGSize(width: 960, height: 860),
        colorScheme: scheme,
        appearanceName: appearanceName
      )
      #expect(metrics.bounds.width == 960)
      #expect(metrics.bounds.height == 860)
      #expect(metrics.fittingSize.width > 0)
      #expect(metrics.fittingSize.height > 0)

      let narrowInspector = buildNarrowInspectorCards()
      let narrowMetrics = layoutOffscreen(
        narrowInspector,
        size: CGSize(width: 266, height: 520),
        colorScheme: scheme,
        appearanceName: appearanceName
      )
      #expect(narrowMetrics.bounds.width == 266)
      #expect(narrowMetrics.fittingSize.height > 0)
    }
  }

  /// 组装涵盖全部五档结论、按钮状态、详情卡片、浮层徽章与批量横幅状态的测试画廊视图。
  @MainActor
  private func buildAIReviewGallery() -> some View {
    ZStack {
      UnifiedAppBackdrop()
      OhMyMacScrollView(forceVisibleForPreview: true) {
        VStack(alignment: .leading, spacing: 14) {
          badgeMatrixSection
          actionButtonsSection
          batchBannersSection
          detailCardsSection
        }
        .padding(16)
      }
    }
  }

  @MainActor
  private var badgeMatrixSection: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        ForEach(AIVerdictTone.allCases, id: \.self) { tone in
          AIReviewVerdictBadge(
            tone: tone,
            label: "AI \(tone.rawValue)",
            confidence: 0.92,
            tooltip: "Summary\nRationale for \(tone.rawValue)"
          ) {}
        }
      }

      HStack(spacing: 8) {
        ForEach(AIVerdictTone.allCases, id: \.self) { tone in
          AIReviewVerdictPopoverBadge(
            tone: tone,
            verdictLabel: tone.rawValue,
            confidence: 0.78,
            providerCaption: "OpenAI · gpt-5.4-mini",
            summary: "Summary for \(tone.rawValue)",
            rationale:
              "Detailed rationale explaining why this item is classified as \(tone.rawValue).",
            suggestedAction: "Suggested next step",
            compact: true,
            actionTitle: "Apply",
            actionSystemImage: "checkmark.circle.fill",
            onAction: {},
            secondaryActionTitle: "Configure",
            onSecondaryAction: {},
            refreshTooltip: "Re-analyze",
            onRefresh: {},
            dismissTooltip: "Close"
          )
        }
      }
    }
  }

  @MainActor
  private var actionButtonsSection: some View {
    HStack(spacing: 10) {
      AIReviewActionButton("AI 审核", loadingTitle: "AI 审核中...", isProminent: true) {}
      AIReviewActionButton("AI 审核", loadingTitle: "AI 审核中...", isLoading: true) {}
      AIReviewActionButton("AI 分析此项", tooltip: "Analyze selected item", isCompact: true) {}
      AIReviewActionButton("AI 分析此项", isLoading: true, isCompact: true) {}
      AIReviewActionButton("未配置", isDisabled: true) {}
    }
  }

  @MainActor
  private var batchBannersSection: some View {
    VStack(spacing: 10) {
      AIReviewBatchBanner(
        safeCount: 6,
        cautionCount: 2,
        keepCount: 3,
        suspiciousCount: 1,
        uncertainCount: 1,
        safeLabel: "可安全清理",
        cautionLabel: "需留意",
        keepLabel: "建议保留",
        suspiciousLabel: "可疑",
        uncertainLabel: "待定",
        providerCaption: "OpenAI · gpt-5.4-mini",
        batchSummary: "已完成 13 项扫描结果的 AI 风险复核，6 项可直接勾选清理。",
        applySafeTitle: "按 AI 建议勾选安全项",
        onApplySafe: {},
        secondaryActionTitle: "配置模型",
        secondaryActionSystemImage: "slider.horizontal.3",
        onSecondaryAction: {},
        clearTitle: "清除",
        onClear: {}
      )

      AIReviewBatchBanner(
        safeCount: 2,
        isReviewing: true,
        progressText: "AI 正在批量审核第 4 / 13 项...",
        applySafeTitle: "按 AI 建议勾选安全项",
        onApplySafe: {},
        onClear: {}
      )

      AIReviewBatchBanner(
        safeCount: 0,
        cautionCount: 2,
        keepCount: 1,
        batchSummary: "暂无建议直接勾选的安全项。",
        applySafeTitle: "按 AI 建议勾选安全项",
        onApplySafe: {},
        clearTooltip: "关闭横幅",
        onClear: {}
      )

      AIReviewBatchBanner(
        safeCount: -1,
        errorMessage: "模型请求超时，请检查网络连接或 API Key 配置。",
        secondaryActionTitle: "配置模型",
        onSecondaryAction: {},
        clearTooltip: "清除错误",
        onClear: {}
      )
    }
  }

  @MainActor
  private var detailCardsSection: some View {
    VStack(spacing: 10) {
      ForEach(AIVerdictTone.allCases, id: \.self) { tone in
        AIReviewDetailCard(
          tone: tone,
          verdictLabel: "AI 结论 · \(tone.rawValue)",
          confidence: 0.91,
          providerCaption: "OpenAI · gpt-5.4-mini",
          summary: "该条目属于可重建构建缓存，对正在运行的项目无影响。",
          rationale: "分析路径元信息与最近修改时间后，确认目录仅存储编译期产物，可安全清理并在下次编译自动恢复。",
          suggestedAction: "建议勾选并随本次清理一并移除",
          actionTitle: "应用此建议",
          actionSystemImage: "checkmark.circle.fill",
          onAction: {},
          secondaryActionTitle: "配置模型",
          onSecondaryAction: {},
          refreshTooltip: "重新分析",
          isRefreshing: tone == .uncertain,
          onRefresh: {},
          dismissTooltip: "收起",
          onDismiss: {},
          isHighlighted: tone == .suspicious,
          elevatedBackdrop: tone == .safe
        )
      }
    }
  }

  /// 构建窄检查器宽度下的详情卡片用于验证头部自适应换行布局。
  @MainActor
  private func buildNarrowInspectorCards() -> some View {
    VStack(spacing: 10) {
      AIReviewDetailCard(
        tone: .caution,
        verdictLabel: "AI 建议谨慎处理",
        confidence: 0.64,
        providerCaption: "Anthropic · claude-sonnet-4-20250514",
        summary: "包含用户自定义插件与本地配置快照",
        rationale: "删除后需要重新登录与同步扩展配置，建议清理前确认是否已有备份。",
        suggestedAction: "在 Finder 中核对后再决定",
        actionTitle: "应用建议",
        onAction: {},
        onRefresh: {},
        onDismiss: {}
      )
      AIReviewDetailCard(
        tone: .keep,
        verdictLabel: "AI 建议保留",
        summary: "核心系统组件依赖项",
        rationale: "移除将导致关联开发工具启动异常。"
      )
    }
    .padding(10)
  }

  /// 通过离屏宿主视图测量目标视图在无强制宽高约束下的自然拟合尺寸。
  @MainActor
  private func measureFittingSize<V: View>(_ view: V) -> CGSize {
    let hostingView = NSHostingView(
      rootView: AnyView(view.environment(\.colorScheme, .light))
    )
    hostingView.layoutSubtreeIfNeeded()
    return hostingView.fittingSize
  }

  /// 在离屏窗口中托管并完成目标视图在指定浅深色外观下的布局与绘制测试。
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
}
