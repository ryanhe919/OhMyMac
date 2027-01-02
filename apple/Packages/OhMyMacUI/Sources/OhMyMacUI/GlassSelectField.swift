// 提供适配 iOS 27 液态毛玻璃风格与同页多表单等宽对齐能力的下拉选择框组件。

import SwiftUI

private typealias Theme = OhMyMacTheme

/// 定义毛玻璃下拉选择框的语义化宽度约束模式，用于同页多个选择表单的长度对齐。
public enum GlassSelectWidth: Equatable, Sendable {
  case fixed(CGFloat)
  case flexible(min: CGFloat? = nil, max: CGFloat? = .infinity)
  case automatic

  public static let settingsStandard: Self = .fixed(176)  // 偏好设置页右侧单列选择框统一对齐宽度
  public static let settingsPaired: Self = .fixed(108)  // 偏好设置页同行双选择框对称宽度
  public static let dashboardStandard: Self = .fixed(240)  // 工作台配置页右侧多表单统一对齐宽度
  public static let sheetStandard: Self = .fixed(220)  // 紧凑模态表单内选择框标准宽度
}

extension EnvironmentValues {
  @Entry public var glassSelectWidth: GlassSelectWidth?
  @Entry public var glassSelectControlHeight: CGFloat = 30
  @Entry public var glassSelectMonospaced: Bool = false
  @Entry public var glassSelectTruncationMode: Text.TruncationMode = .tail
}

extension View {
  /// 为当前视图子树内的毛玻璃选择框统一指定对齐宽度模式。
  public func glassSelectWidth(_ width: GlassSelectWidth?) -> some View {
    environment(\.glassSelectWidth, width)
  }

  /// 为当前视图子树内的毛玻璃选择框设置胶囊高度。
  public func glassSelectControlHeight(_ height: CGFloat) -> some View {
    environment(\.glassSelectControlHeight, height)
  }

  /// 为当前视图子树内的毛玻璃选择框启用或关闭等宽技术字体。
  public func glassSelectMonospaced(_ enabled: Bool = true) -> some View {
    environment(\.glassSelectMonospaced, enabled)
  }

  /// 为当前视图子树内的毛玻璃选择框配置超长文本截断位置。
  public func glassSelectTruncationMode(_ mode: Text.TruncationMode) -> some View {
    environment(\.glassSelectTruncationMode, mode)
  }
}

/// 适配 iOS 27 液态毛玻璃折射质感与多表单等宽对齐的下拉选择框组件。
public struct GlassSelectField<Option: Hashable>: View {
  private let title: String
  @Binding private var selection: Option
  private let options: [Option]
  private let width: GlassSelectWidth?
  private let systemImage: String?
  private let optionLabel: (Option) -> String

  @State private var isHovered = false
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.colorSchemeContrast) private var contrast
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @Environment(\.controlActiveState) private var activeState
  @Environment(\.isEnabled) private var isEnabled
  @Environment(\.glassSelectWidth) private var environmentWidth
  @Environment(\.glassSelectControlHeight) private var controlHeight
  @Environment(\.glassSelectMonospaced) private var isMonospaced
  @Environment(\.glassSelectTruncationMode) private var truncationMode

  /// 初始化液态毛玻璃下拉选择框的无障碍标题、选中项绑定、候选项集合与展示文本提供器。
  public init(
    _ title: String,
    selection: Binding<Option>,
    options: [Option],
    width: GlassSelectWidth? = nil,
    systemImage: String? = nil,
    label: @escaping (Option) -> String
  ) {
    self.title = title
    self._selection = selection
    self.options = options
    self.width = width
    self.systemImage = systemImage
    self.optionLabel = label
  }

  public var body: some View {
    let selectedTitle = optionLabel(selection)
    let resolvedWidth = width ?? environmentWidth ?? .automatic
    let activeHover = isHovered && isEnabled

    Menu {
      Picker(title, selection: $selection) {
        ForEach(options, id: \.self) { option in
          Text(optionLabel(option)).tag(option)
        }
      }
      .pickerStyle(.inline)
      .labelsHidden()
    } label: {
      triggerLabel(
        selectedTitle: selectedTitle,
        resolvedWidth: resolvedWidth,
        activeHover: activeHover
      )
    }
    .menuStyle(.button)
    .buttonStyle(.plain)
    .menuIndicator(.hidden)
    .modifier(GlassSelectOuterFrame(width: resolvedWidth, height: controlHeight))
    .accessibilityLabel(title)
    .accessibilityValue(selectedTitle)
    .help(selectedTitle)
    .onHover { hovering in
      updateHoverState(hovering && isEnabled)
    }
    .onChange(of: isEnabled) { _, enabled in
      if !enabled {
        isHovered = false
      }
    }
  }

  /// 构建具备多层液态玻璃折射、高光描边与微凹箭头徽章的触发胶囊视图。
  private func triggerLabel(
    selectedTitle: String,
    resolvedWidth: GlassSelectWidth,
    activeHover: Bool
  ) -> some View {
    let expandsHorizontally = resolvedWidth != .automatic
    return HStack(spacing: expandsHorizontally ? 6 : 8) {
      if let systemImage {
        Image(systemName: systemImage)
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(iconForegroundStyle(activeHover: activeHover))
          .frame(width: 14, height: 14)
      }

      Text(selectedTitle)
        .font(labelFont)
        .monospacedDigit()
        .foregroundStyle(textForegroundStyle)
        .lineLimit(1)
        .truncationMode(truncationMode)
        .frame(maxWidth: expandsHorizontally ? .infinity : nil, alignment: .leading)

      chevronLensBadge(activeHover: activeHover)
    }
    .padding(.leading, systemImage == nil ? 12 : 10)
    .padding(.trailing, 5)
    .modifier(GlassSelectInnerFrame(width: resolvedWidth, height: controlHeight))
    .background {
      liquidGlassSurface(activeHover: activeHover)
    }
    .overlay {
      liquidGlassRim(activeHover: activeHover)
    }
    .shadow(
      color: contactShadowColor(activeHover: activeHover),
      radius: 1.2,
      y: 0.5
    )
    .shadow(
      color: ambientShadowColor(activeHover: activeHover),
      radius: activeHover ? 7 : 4.5,
      y: activeHover ? 2.5 : 1.5
    )
    .opacity(isEnabled ? 1.0 : 0.56)
    .contentShape(Capsule())
  }

  /// 构建选择框主体背景的液态毛玻璃折射材质与光影渐变层。
  @ViewBuilder
  private func liquidGlassSurface(activeHover: Bool) -> some View {
    let shape = Capsule()
    if reduceTransparency {
      shape.fill(colorScheme == .dark ? Theme.field : Theme.paper)
    } else {
      ZStack {
        shape.fill(.thinMaterial)
        shape.fill(bodyWashGradient(activeHover: activeHover))

        if activeHover {
          shape.fill(
            Theme.accentBlue.opacity(colorScheme == .dark ? 0.14 : 0.08)
          )
        }

        if #available(macOS 26.0, *) {
          let glass = resolvedNativeGlass(activeHover: activeHover)
          Color.clear
            .glassEffect(glass, in: shape)
            .allowsHitTesting(false)
        }
      }
    }
  }

  /// 构建模拟曲率镜头折射的双层外轮廓与内顶部高光描边。
  @ViewBuilder
  private func liquidGlassRim(activeHover: Bool) -> some View {
    let shape = Capsule()
    if reduceTransparency {
      shape
        .strokeBorder(
          contrast == .increased ? Theme.detail : Theme.edge,
          lineWidth: contrast == .increased ? 1.1 : 0.85
        )
        .allowsHitTesting(false)
    } else {
      ZStack {
        shape.strokeBorder(
          outerBorderGradient(activeHover: activeHover),
          lineWidth: activeHover ? 0.95 : 0.8
        )
        shape.inset(by: 0.75).strokeBorder(
          innerSpecularGradient(activeHover: activeHover),
          lineWidth: 0.75
        )
      }
      .allowsHitTesting(false)
    }
  }

  /// 构建右侧带微透玻璃光泽的上下双箭头指示圆标。
  private func chevronLensBadge(activeHover: Bool) -> some View {
    let badgeSide = max(18, controlHeight - 10)
    let isAccentActive = isEnabled && activeState != .inactive
    return Image(systemName: "chevron.up.chevron.down")
      .font(.system(size: 8.5, weight: .bold))
      .foregroundStyle(
        chevronForegroundStyle(activeHover: activeHover, isAccentActive: isAccentActive)
      )
      .frame(width: badgeSide, height: badgeSide)
      .background {
        Circle().fill(chevronWellFill(activeHover: activeHover, isAccentActive: isAccentActive))
      }
      .overlay {
        Circle().strokeBorder(
          Color.white.opacity(colorScheme == .dark ? 0.14 : 0.78),
          lineWidth: 0.55
        )
      }
      .accessibilityHidden(true)
  }

  private var labelFont: Font {
    if isMonospaced {
      return .system(size: 12, weight: .medium, design: .monospaced)
    }
    return .system(size: 12.5, weight: .medium)
  }

  private var textForegroundStyle: Color {
    if !isEnabled {
      return Theme.detail.opacity(0.82)
    }
    return activeState == .inactive ? Theme.ink.opacity(0.88) : Theme.ink
  }

  /// 计算左侧可选图标在当前交互与窗口激活状态下的前景色。
  private func iconForegroundStyle(activeHover: Bool) -> Color {
    if !isEnabled {
      return Theme.detail.opacity(0.7)
    }
    return activeHover ? Theme.accentBlue : Theme.detail
  }

  /// 计算右侧双箭头图标在悬停、禁用与非激活窗口下的前景色。
  private func chevronForegroundStyle(activeHover: Bool, isAccentActive: Bool) -> Color {
    guard isAccentActive else {
      return Theme.detail.opacity(isEnabled ? 0.78 : 0.62)
    }
    if activeHover {
      return Theme.accentBlue
    }
    return Theme.accentBlue.opacity(colorScheme == .dark ? 0.92 : 0.84)
  }

  /// 计算右侧指示圆标底层的微透色彩填充。
  private func chevronWellFill(activeHover: Bool, isAccentActive: Bool) -> Color {
    guard isAccentActive else {
      return Color.primary.opacity(colorScheme == .dark ? 0.08 : 0.055)
    }
    if activeHover {
      return Theme.accentBlue.opacity(colorScheme == .dark ? 0.28 : 0.18)
    }
    return Theme.accentBlue.opacity(colorScheme == .dark ? 0.17 : 0.10)
  }

  /// 生成选择框玻璃表面从顶部高光到底部微冷折射的纵向渐变。
  private func bodyWashGradient(activeHover: Bool) -> LinearGradient {
    if colorScheme == .dark {
      return LinearGradient(
        colors: [
          Color.white.opacity(activeHover ? 0.20 : 0.14),
          Color.white.opacity(activeHover ? 0.09 : 0.055),
        ],
        startPoint: .top,
        endPoint: .bottom
      )
    }
    return LinearGradient(
      colors: [
        Color.white.opacity(activeHover ? 0.96 : 0.90),
        Color(red: 0.93, green: 0.955, blue: 0.99).opacity(activeHover ? 0.86 : 0.76),
      ],
      startPoint: .top,
      endPoint: .bottom
    )
  }

  /// 生成选择框外缘在浅深色及悬停态下的描边渐变。
  private func outerBorderGradient(activeHover: Bool) -> LinearGradient {
    if activeHover {
      return LinearGradient(
        colors: [
          Theme.accentBlue.opacity(colorScheme == .dark ? 0.64 : 0.44),
          Theme.accentBlue.opacity(colorScheme == .dark ? 0.30 : 0.24),
        ],
        startPoint: .top,
        endPoint: .bottom
      )
    }
    if colorScheme == .dark {
      return LinearGradient(
        colors: [
          Color.white.opacity(0.28),
          Color.white.opacity(0.11),
          Color.white.opacity(0.07),
        ],
        startPoint: .top,
        endPoint: .bottom
      )
    }
    return LinearGradient(
      colors: [
        Color.black.opacity(0.075),
        Color.black.opacity(0.15),
      ],
      startPoint: .top,
      endPoint: .bottom
    )
  }

  /// 生成模拟液态玻璃表面曲率的顶部内高光反射渐变。
  private func innerSpecularGradient(activeHover: Bool) -> LinearGradient {
    if colorScheme == .dark {
      return LinearGradient(
        colors: [
          Color.white.opacity(activeHover ? 0.26 : 0.18),
          Color.clear,
        ],
        startPoint: .top,
        endPoint: .bottom
      )
    }
    return LinearGradient(
      colors: [
        Color.white.opacity(0.98),
        Color.white.opacity(0.24),
        Color.white.opacity(0.05),
      ],
      startPoint: .top,
      endPoint: .bottom
    )
  }

  /// 返回 macOS 26 及以上系统原生的交互式液态玻璃材质配置。
  @available(macOS 26.0, *)
  private func resolvedNativeGlass(activeHover: Bool) -> Glass {
    var glass = Glass.regular
    if activeHover {
      glass = glass.tint(Theme.accentBlue.opacity(colorScheme == .dark ? 0.20 : 0.12))
    }
    return glass.interactive(isEnabled && !reduceMotion)
  }

  /// 计算贴近底边的轻柔接触投影颜色。
  private func contactShadowColor(activeHover: Bool) -> Color {
    guard isEnabled else { return .clear }
    if colorScheme == .dark {
      return Color.black.opacity(activeHover ? 0.28 : 0.18)
    }
    return Color.black.opacity(activeHover ? 0.06 : 0.04)
  }

  /// 计算悬浮胶囊玻璃的柔和环境弥散投影颜色。
  private func ambientShadowColor(activeHover: Bool) -> Color {
    guard isEnabled else { return .clear }
    if colorScheme == .dark {
      return Color.black.opacity(activeHover ? 0.36 : 0.24)
    }
    return Color.black.opacity(activeHover ? 0.10 : 0.055)
  }

  /// 根据系统减少动态效果偏好平滑切换悬停视觉态。
  private func updateHoverState(_ hovering: Bool) {
    if reduceMotion {
      isHovered = hovering
    } else {
      withAnimation(.easeOut(duration: 0.15)) {
        isHovered = hovering
      }
    }
  }
}

/// 为选择框内部触发胶囊应用精确的固定或自适应宽度框架修饰器。
private struct GlassSelectInnerFrame: ViewModifier {
  let width: GlassSelectWidth
  let height: CGFloat

  /// 按当前宽度模式约束触发胶囊内部尺寸。
  func body(content: Content) -> some View {
    switch width {
    case .fixed(let value):
      content.frame(width: value, height: height)
    case .flexible(let min, let max):
      content.frame(minWidth: min, maxWidth: max, alignment: .leading).frame(height: height)
    case .automatic:
      content.frame(height: height)
    }
  }
}

/// 为外层菜单宿主应用与触发胶囊严格一致的布局框架修饰器。
private struct GlassSelectOuterFrame: ViewModifier {
  let width: GlassSelectWidth
  let height: CGFloat

  /// 按当前宽度模式约束菜单容器的外部占位尺寸。
  func body(content: Content) -> some View {
    switch width {
    case .fixed(let value):
      content.frame(width: value, height: height)
    case .flexible(let min, let max):
      content.frame(minWidth: min, maxWidth: max, alignment: .leading).frame(height: height)
    case .automatic:
      content.fixedSize()
    }
  }
}
