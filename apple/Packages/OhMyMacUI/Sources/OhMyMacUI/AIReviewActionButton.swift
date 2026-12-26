// 提供统一玻璃质感的 AI 审核触发按钮组件，支持加载态无抖动切换与紧凑尺寸变体。

import SwiftUI

/// 展示带星光图标与玻璃胶囊质感的标准 AI 审核触发操作按钮。
public struct AIReviewActionButton: View {
  private static let standardHeight: CGFloat = 32  // 标准尺寸按钮固定高度
  private static let compactHeight: CGFloat = 26  // 紧凑尺寸按钮固定高度
  private static let standardIconSide: CGFloat = 14  // 标准尺寸图标槽位边长
  private static let compactIconSide: CGFloat = 12  // 紧凑尺寸图标槽位边长

  public let title: String
  public let loadingTitle: String?
  public let systemImage: String
  public let tooltip: String?
  public let tint: Color
  public let isLoading: Bool
  public let isCompact: Bool
  public let isProminent: Bool
  public let isDisabled: Bool
  public let fixedWidth: CGFloat?
  public let action: () -> Void

  @State private var isHovered = false
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  /// 初始化 AI 审核触发按钮的文案、加载态配置、尺寸风格、提示文本与点击回调。
  public init(
    _ title: String,
    loadingTitle: String? = nil,
    systemImage: String = "sparkles",
    tooltip: String? = nil,
    tint: Color = OhMyMacTheme.storeIndigo,
    isLoading: Bool = false,
    isCompact: Bool = false,
    isProminent: Bool = false,
    isDisabled: Bool = false,
    fixedWidth: CGFloat? = nil,
    action: @escaping () -> Void
  ) {
    self.title = title
    self.loadingTitle = loadingTitle
    self.systemImage = systemImage
    self.tooltip = tooltip
    self.tint = tint
    self.isLoading = isLoading
    self.isCompact = isCompact
    self.isProminent = isProminent
    self.isDisabled = isDisabled
    self.fixedWidth = fixedWidth
    self.action = action
  }

  public var body: some View {
    let buttonHeight = isCompact ? Self.compactHeight : Self.standardHeight
    let iconSide = isCompact ? Self.compactIconSide : Self.standardIconSide
    let effectiveDisabled = isDisabled || isLoading
    let emphasizeTint = isProminent || isLoading || (isHovered && !effectiveDisabled)

    Button(action: action) {
      HStack(spacing: isCompact ? 5 : 6) {
        leadingIndicator(side: iconSide)
        titleLabel
          .foregroundStyle(emphasizeTint ? tint : OhMyMacTheme.ink)
      }
      .padding(.horizontal, isCompact ? 10 : 12)
      .frame(width: fixedWidth, height: buttonHeight)
      .fixedSize(horizontal: fixedWidth == nil, vertical: true)
      .contentShape(Capsule())
      .ohMyMacGlassBubble(
        tint: tint,
        isSelected: emphasizeTint,
        isInteractive: !effectiveDisabled,
        in: Capsule()
      )
      .opacity(isDisabled && !isLoading ? 0.54 : 1.0)
    }
    .buttonStyle(.plain)
    .disabled(effectiveDisabled)
    .help(resolvedTooltip)
    .accessibilityLabel(activeTitle)
    .onHover { hovering in
      if reduceMotion {
        isHovered = hovering
      } else {
        withAnimation(.easeOut(duration: 0.14)) {
          isHovered = hovering
        }
      }
    }
  }

  private var activeTitle: String {
    if isLoading, let loadingTitle, !loadingTitle.isEmpty {
      return loadingTitle
    }
    return title
  }

  private var resolvedTooltip: String {
    if let tooltip, !tooltip.isEmpty {
      return tooltip
    }
    return activeTitle
  }

  private var titleLabel: some View {
    let effectiveLoadingTitle = (loadingTitle?.isEmpty == false) ? loadingTitle : nil
    let showLoadingText = isLoading && effectiveLoadingTitle != nil
    return ZStack {
      Text(title)
        .lineLimit(1)
        .opacity(showLoadingText ? 0 : 1)
        .accessibilityHidden(showLoadingText)

      if let effectiveLoadingTitle {
        Text(effectiveLoadingTitle)
          .lineLimit(1)
          .opacity(isLoading ? 1 : 0)
          .accessibilityHidden(!isLoading)
      }
    }
    .font(.system(size: isCompact ? 11.5 : 12.5, weight: .semibold))
  }

  /// 构建固定占位尺寸的前置加载指示器或星光系统图标。
  private func leadingIndicator(side: CGFloat) -> some View {
    ZStack {
      if isLoading {
        ProgressView()
          .progressViewStyle(.circular)
          .controlSize(.mini)
          .scaleEffect(isCompact ? 0.72 : 0.84)
          .tint(tint)
      } else {
        Image(systemName: systemImage)
          .font(.system(size: isCompact ? 11 : 12.5, weight: .semibold))
          .foregroundStyle(tint)
      }
    }
    .frame(width: side, height: side)
  }
}
