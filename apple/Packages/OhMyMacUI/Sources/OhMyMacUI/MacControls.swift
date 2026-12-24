// 提供桌面端按钮样式、玻璃控件容器、悬浮导航栏、图标按钮与基础表面修饰器。

import SwiftUI

private typealias Theme = OhMyMacTheme

/// 提供符合桌面端语义层级的自定义原生按钮样式。
public struct MacButtonStyle: PrimitiveButtonStyle {
  /// 定义按钮支持的语义外观类型。
  public enum Kind { case primary, secondary, destructive, link, toolbar, close, accessory, quiet }

  private let kind: Kind
  private let wide: Bool
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.controlActiveState) private var activeState
  @Environment(\.isEnabled) private var isEnabled

  /// 初始化桌面端按钮样式类型与是否铺满宽度。
  public init(_ kind: Kind = .secondary, wide: Bool = false) {
    self.kind = kind
    self.wide = wide
  }

  private var prominent: Bool { kind == .primary || kind == .destructive }

  private var size: ControlSize {
    switch kind {
    case .close, .accessory: .regular
    case .link, .quiet, .toolbar: .large
    case .primary, .secondary, .destructive: .extraLarge
    }
  }

  /// 根据按钮语义类型构建对应的交互视图。
  public func makeBody(configuration: Configuration) -> some View {
    let button = Button(configuration)
      .lineLimit(1)
    Group {
      if kind == .quiet {
        button.buttonStyle(.plain).foregroundStyle(Theme.detail)
      } else if kind == .link {
        linkButton(configuration: configuration)
      } else if prominent {
        prominentButton(configuration: configuration)
      } else if kind == .secondary {
        secondaryButton(configuration: configuration)
      } else if #available(macOS 26.0, *), !reduceTransparency {
        button.buttonStyle(.glass)
          .buttonSizing(wide ? .flexible : .automatic)
      } else {
        button.buttonStyle(.bordered)
      }
    }
    .controlSize(size)
    .buttonBorderShape(
      kind == .toolbar || kind == .close || kind == .accessory ? .circle : .capsule
    )
    .frame(maxWidth: wide ? .infinity : nil)
  }

  /// 构建文字链接样式的按钮视图。
  private func linkButton(configuration: Configuration) -> some View {
    Button(action: configuration.trigger) {
      configuration.label
        .font(.system(size: 12.5, weight: .medium))
        .foregroundStyle(Theme.accentBlue)
        .padding(.horizontal, 8)
        .frame(height: 28)
        .contentShape(Capsule())
    }
    .buttonStyle(.plain)
    .opacity(isEnabled ? 1.0 : 0.45)
  }

  /// 构建主操作或危险操作强调按钮视图。
  private func prominentButton(configuration: Configuration) -> some View {
    let accent = kind == .destructive ? Theme.destructiveButton : Theme.primaryButton
    return Button(action: configuration.trigger) {
      configuration.label
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(Color.white)
        .lineLimit(1)
        .padding(.horizontal, 16)
        .frame(maxWidth: wide ? .infinity : nil)
        .frame(height: 34)
        .background {
          Capsule()
            .fill(
              LinearGradient(
                colors: [accent.opacity(0.92), accent],
                startPoint: .top,
                endPoint: .bottom
              )
            )
            .overlay {
              Capsule()
                .strokeBorder(Color.white.opacity(0.28), lineWidth: 0.75)
            }
            .shadow(
              color: accent.opacity(activeState == .inactive ? 0.14 : 0.30), radius: 7, y: 3)
        }
        .opacity(isEnabled ? (activeState == .inactive ? 0.88 : 1.0) : 0.45)
        .contentShape(Capsule())
    }
    .buttonStyle(.plain)
  }

  /// 构建次级操作胶囊按钮视图。
  private func secondaryButton(configuration: Configuration) -> some View {
    Button(action: configuration.trigger) {
      configuration.label
        .font(.system(size: 12.5, weight: .medium))
        .foregroundStyle(Theme.ink)
        .lineLimit(1)
        .padding(.horizontal, 14)
        .frame(maxWidth: wide ? .infinity : nil)
        .frame(height: 32)
        .background {
          if reduceTransparency {
            Capsule().fill(Theme.paper)
          } else {
            ZStack {
              Capsule().fill(.ultraThinMaterial)
              Capsule().fill(Theme.paper.opacity(0.72))
            }
          }
        }
        .overlay {
          Capsule().strokeBorder(Theme.edge, lineWidth: 0.85)
        }
        .shadow(color: Color.black.opacity(0.05), radius: 4, y: 1.5)
        .opacity(isEnabled ? 1.0 : 0.45)
        .contentShape(Capsule())
    }
    .buttonStyle(.plain)
  }
}

/// 将相邻玻璃控件分组以协调统一的反射与材质表现。
public struct MacControlGroup<Content: View>: View {
  private let spacing: CGFloat
  private let content: Content

  /// 初始化控件分组的间距与子视图内容。
  public init(spacing: CGFloat = 6, @ViewBuilder content: () -> Content) {
    self.spacing = spacing
    self.content = content()
  }

  public var body: some View {
    if #available(macOS 26.0, *) {
      GlassEffectContainer(spacing: spacing) { content }
    } else {
      content
    }
  }
}

/// 悬浮于内容区上方的胶囊式玻璃分段导航栏。
public struct MacFloatingGlassBar<Option: Identifiable & Hashable>: View {
  @Binding private var selection: Option
  private let options: [Option]
  private let title: (Option) -> String
  private let badge: (Option) -> String?
  private let helpText: (Option) -> String

  @Namespace private var pillNamespace
  @State private var hovered: Option?
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.controlActiveState) private var activeState
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @Environment(\.locale) private var locale

  /// 初始化悬浮导航栏的选中项绑定、选项列表及标签提供器。
  public init(
    selection: Binding<Option>,
    options: [Option],
    title: @escaping (Option) -> String,
    badge: @escaping (Option) -> String? = { _ in nil },
    help: @escaping (Option) -> String = { _ in "" }
  ) {
    self._selection = selection
    self.options = options
    self.title = title
    self.badge = badge
    self.helpText = help
  }

  public var body: some View {
    let inactive = activeState == .inactive
    MacControlGroup(spacing: 4) {
      HStack(spacing: 2) {
        ForEach(options) { option in
          let isSelected = selection == option
          let isHovered = hovered == option
          let labelText = title(option)
          let badgeText = badge(option)
          let tooltip = helpText(option)

          Button {
            if reduceMotion {
              selection = option
            } else {
              withAnimation(.snappy(duration: 0.24, extraBounce: 0.04)) {
                selection = option
              }
            }
          } label: {
            HStack(spacing: 5) {
              Text(labelText)
                .font(.system(size: 13, weight: isSelected ? .semibold : .medium))
                .lineLimit(1)
              if let badgeText {
                Text(badgeText)
                  .font(.system(size: 11.5, weight: .medium).monospacedDigit())
                  .lineLimit(1)
                  .foregroundStyle(
                    isSelected
                      ? (inactive ? Theme.detail.opacity(0.65) : Theme.accentBlue.opacity(0.85))
                      : (inactive ? Theme.detail.opacity(0.58) : Theme.detail)
                  )
              }
            }
            .fixedSize(horizontal: true, vertical: false)
            .foregroundStyle(
              isSelected
                ? (inactive ? Theme.ink.opacity(0.58) : Theme.accentBlue)
                : (inactive ? Theme.ink.opacity(0.52) : Theme.ink)
            )
            .padding(.horizontal, 12)
            .frame(height: 30)
            .background {
              if isSelected {
                Capsule()
                  .fill(
                    colorScheme == .dark
                      ? Color.white.opacity(inactive ? 0.10 : 0.16)
                      : Color.black.opacity(inactive ? 0.055 : 0.08)
                  )
                  .matchedGeometryEffect(id: "floating-glass-active-pill", in: pillNamespace)
              } else if isHovered && !inactive {
                Capsule()
                  .fill(Color.primary.opacity(colorScheme == .dark ? 0.08 : 0.045))
              }
            }
            .contentShape(Capsule())
          }
          .buttonStyle(.plain)
          .onHover { isInside in
            hovered = isInside ? option : (hovered == option ? nil : hovered)
          }
          .accessibilityLabel(
            badgeText.map {
              UILocalizer.tr("ui.tab.badgeAccessibility", locale: locale, labelText, $0)
            }
              ?? labelText
          )
          .accessibilityAddTraits(isSelected ? .isSelected : [])
          .help(tooltip.isEmpty ? labelText : tooltip)
        }
      }
      .padding(4)
      .macGlassCapsule(interactive: true)
    }
  }
}

/// 为输入框与嵌入式菜单控件提供统一的胶囊玻璃表面与焦点描边。
private struct ControlSurface: ViewModifier {
  let focused: Bool
  let interactive: Bool
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.colorSchemeContrast) private var contrast
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @Environment(\.controlActiveState) private var activeState

  /// 为目标控件应用统一的玻璃背景与焦点指示边框。
  func body(content: Content) -> some View {
    let showFocus = focused && activeState != .inactive
    let outline = contrast == .increased ? Theme.detail : Color.clear
    let surfaceContent = content.opacity(interactive && activeState == .inactive ? 0.42 : 1)
    Group {
      if #available(macOS 26.0, *), !reduceTransparency {
        surfaceContent.glassEffect(
          .regular.interactive(interactive && !reduceMotion),
          in: Capsule()
        )
      } else if reduceTransparency {
        surfaceContent.background(Theme.field, in: Capsule())
      } else {
        surfaceContent.background(.regularMaterial, in: Capsule())
      }
    }
    .overlay {
      Capsule().inset(by: showFocus ? -2 : 0)
        .strokeBorder(showFocus ? Theme.accentBlue : outline, lineWidth: showFocus ? 2 : 1)
        .allowsHitTesting(false)
    }
  }
}

/// 为胶囊容器应用自适应降低透明度的原生玻璃效果修饰器。
private struct NativeGlassCapsuleModifier: ViewModifier {
  let interactive: Bool
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @Environment(\.colorScheme) private var colorScheme

  /// 为内容视图附加胶囊形状的玻璃或降级材质表面。
  func body(content: Content) -> some View {
    if #available(macOS 26.0, *), !reduceTransparency {
      content
        .glassEffect(.regular.interactive(interactive && !reduceMotion), in: Capsule())
    } else if reduceTransparency {
      content
        .background(Theme.paper, in: Capsule())
        .overlay(Capsule().strokeBorder(Theme.edge, lineWidth: 0.8).allowsHitTesting(false))
        .shadow(color: .black.opacity(colorScheme == .dark ? 0.35 : 0.12), radius: 10, y: 4)
    } else {
      content
        .background(.regularMaterial, in: Capsule())
        .overlay(
          Capsule().strokeBorder(Color.primary.opacity(0.12), lineWidth: 0.7).allowsHitTesting(
            false)
        )
        .shadow(color: .black.opacity(colorScheme == .dark ? 0.35 : 0.12), radius: 12, y: 4)
    }
  }
}

/// 为圆角矩形面板应用自适应降低透明度的原生玻璃效果修饰器。
private struct NativeGlassPanelModifier: ViewModifier {
  let cornerRadius: CGFloat
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.colorScheme) private var colorScheme

  /// 为内容视图附加圆角矩形的玻璃或降级材质表面。
  func body(content: Content) -> some View {
    let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
    if #available(macOS 26.0, *), !reduceTransparency {
      content
        .glassEffect(.regular, in: shape)
    } else if reduceTransparency {
      content
        .background(Theme.panel, in: shape)
        .overlay(shape.strokeBorder(Theme.edge, lineWidth: 0.8).allowsHitTesting(false))
    } else {
      content
        .background(.regularMaterial, in: shape)
        .overlay(
          shape.strokeBorder(
            Color.primary.opacity(colorScheme == .dark ? 0.18 : 0.12), lineWidth: 0.75
          )
          .allowsHitTesting(false)
        )
    }
  }
}

extension View {
  /// 为输入类控件应用胶囊玻璃表面与焦点状态样式。
  public func macFieldSurface(focused: Bool) -> some View {
    modifier(ControlSurface(focused: focused, interactive: false))
  }

  /// 为菜单控件应用无原生边框的交互式玻璃胶囊样式。
  public func macGlassMenu(iconOnly: Bool = false) -> some View {
    self.menuStyle(.button)
      .menuIndicator(.hidden)
      .buttonStyle(.plain)
      .font(.system(size: iconOnly ? 15 : 13, weight: .medium))
      .padding(.horizontal, iconOnly ? 0 : 13)
      .frame(width: iconOnly ? 32 : nil, height: iconOnly ? 32 : 28)
      .contentShape(Capsule())
      .modifier(ControlSurface(focused: false, interactive: true))
  }

  /// 为视图附加原生胶囊玻璃容器外观。
  public func macGlassCapsule(interactive: Bool = false) -> some View {
    modifier(NativeGlassCapsuleModifier(interactive: interactive))
  }

  /// 为视图附加指定圆角的原生玻璃面板外观。
  public func macGlassPanel(cornerRadius: CGFloat = 20) -> some View {
    modifier(NativeGlassPanelModifier(cornerRadius: cornerRadius))
  }
}

/// 展示带无障碍标签与悬停提示的圆形桌面端图标按钮。
public struct MacIconButton: View {
  let label: String
  let symbol: String
  let style: MacButtonStyle.Kind
  let action: () -> Void
  @State private var hovered = false

  private var iconSide: CGFloat {
    switch style {
    case .close: 17
    case .accessory: 20
    case .toolbar: 20
    default: 24
    }
  }

  /// 初始化图标按钮的无障碍标签、系统图标名、按钮样式与点击回调。
  public init(
    _ label: String, symbol: String, style: MacButtonStyle.Kind = .toolbar,
    action: @escaping () -> Void
  ) {
    self.label = label
    self.symbol = symbol
    self.style = style
    self.action = action
  }

  public var body: some View {
    Button(action: action) {
      Image(systemName: symbol)
        .font(.system(size: style == .close ? 10 : 13, weight: .medium))
        .frame(width: iconSide, height: iconSide)
        .contentShape(Circle())
    }
    .buttonStyle(MacButtonStyle(style))
    .background(style == .quiet && hovered ? Theme.line : .clear, in: Circle())
    .onHover { hovered = $0 }
    .accessibilityLabel(label)
    .help(label)
  }
}
