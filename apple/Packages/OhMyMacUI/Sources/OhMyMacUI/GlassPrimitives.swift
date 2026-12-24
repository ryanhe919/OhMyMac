// 提供毛玻璃气泡表面、卡片、按钮、菜单与分段切换条等基础视觉组件。

import SwiftUI

/// 为目标视图添加浅深色自适应的毛玻璃气泡背景与高光边框。
public struct GlassBubbleSurface<S: InsettableShape>: ViewModifier {
  @Environment(\.colorScheme) private var colorScheme
  private let tint: Color?
  private let isSelected: Bool
  private let isInteractive: Bool
  private let shape: S

  /// 初始化毛玻璃气泡表面样式配置。
  public init(
    tint: Color? = nil,
    isSelected: Bool = false,
    isInteractive: Bool = true,
    shape: S
  ) {
    self.tint = tint
    self.isSelected = isSelected
    self.isInteractive = isInteractive
    self.shape = shape
  }

  /// 为内容视图应用毛玻璃气泡背景、边框与投影效果。
  public func body(content: Content) -> some View {
    let activeTint = tint ?? OhMyMacTheme.accentBlue

    content
      .background {
        ZStack {
          shape.fill(
            colorScheme == .dark
              ? Color.white.opacity(isSelected ? 0.13 : 0.075)
              : Color.white.opacity(isSelected ? 0.86 : 0.66)
          )

          if isSelected || tint != nil {
            shape.fill(
              activeTint.opacity(
                isSelected
                  ? (colorScheme == .dark ? 0.24 : 0.16)
                  : (colorScheme == .dark ? 0.10 : 0.07)
              )
            )
          }

          if #available(macOS 26.0, *) {
            let baseGlass: Glass = {
              var glass = Glass.regular
              if isSelected || tint != nil {
                glass = glass.tint(activeTint.opacity(isSelected ? 0.20 : 0.10))
              }
              return glass.interactive(isInteractive)
            }()

            Color.clear
              .glassEffect(baseGlass, in: shape)
              .allowsHitTesting(false)
          }
        }
      }
      .overlay {
        shape.strokeBorder(
          LinearGradient(
            colors: isSelected
              ? [
                activeTint.opacity(colorScheme == .dark ? 0.58 : 0.45),
                activeTint.opacity(colorScheme == .dark ? 0.24 : 0.20),
              ]
              : [
                Color.white.opacity(colorScheme == .dark ? 0.20 : 0.82),
                Color.white.opacity(colorScheme == .dark ? 0.05 : 0.24),
              ],
            startPoint: .top,
            endPoint: .bottom
          ),
          lineWidth: isSelected ? 0.9 : 0.7
        )
      }
      .shadow(
        color: Color.black.opacity(colorScheme == .dark ? 0.22 : 0.06),
        radius: isSelected ? 8 : 4,
        y: 2
      )
  }
}

extension View {
  /// 为视图附加统一毛玻璃气泡外观修饰器。
  public func ohMyMacGlassBubble<S: InsettableShape>(
    tint: Color? = nil,
    isSelected: Bool = false,
    isInteractive: Bool = true,
    in shape: S = Capsule()
  ) -> some View {
    modifier(
      GlassBubbleSurface(
        tint: tint,
        isSelected: isSelected,
        isInteractive: isInteractive,
        shape: shape
      )
    )
  }

  /// 为滚动区域启用柔和边缘过渡效果。
  @ViewBuilder
  public func ohMyMacSoftScrollEdge() -> some View {
    if #available(macOS 26.0, *) {
      self.scrollEdgeEffectStyle(.soft, for: .all)
    } else {
      self
    }
  }
}

/// 呈现半透明玻璃质感的内容承载卡片容器。
public struct GlassSurfaceCard<Content: View>: View {
  @Environment(\.colorScheme) private var colorScheme
  private let padding: CGFloat
  private let cornerRadius: CGFloat
  private let tint: Color?
  private let isHighlighted: Bool
  private let elevatedBackdrop: Bool
  private let content: Content

  /// 初始化玻璃表面卡片的边距、圆角、着色与内容。
  public init(
    padding: CGFloat = 14,
    cornerRadius: CGFloat = OhMyMacTheme.cardCornerRadius,
    tint: Color? = nil,
    isHighlighted: Bool = false,
    elevatedBackdrop: Bool = false,
    @ViewBuilder content: () -> Content
  ) {
    self.padding = padding
    self.cornerRadius = cornerRadius
    self.tint = tint
    self.isHighlighted = isHighlighted
    self.elevatedBackdrop = elevatedBackdrop
    self.content = content()
  }

  public var body: some View {
    let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
    content
      .padding(padding)
      .background {
        ZStack {
          if elevatedBackdrop {
            shape.fill(OhMyMacTheme.baseCanvasColor(for: colorScheme).opacity(0.95))
          }
          shape
            .fill(
              colorScheme == .dark
                ? Color.white.opacity(isHighlighted ? 0.095 : (elevatedBackdrop ? 0.075 : 0.058))
                : Color.white.opacity(isHighlighted ? 0.86 : (elevatedBackdrop ? 0.92 : 0.68))
            )
            .overlay {
              if let tint {
                shape.fill(tint.opacity(isHighlighted ? 0.15 : 0.065))
              }
            }
        }
      }
      .overlay {
        shape.strokeBorder(
          isHighlighted
            ? (tint ?? OhMyMacTheme.accentBlue).opacity(colorScheme == .dark ? 0.48 : 0.40)
            : Color.primary.opacity(colorScheme == .dark ? (elevatedBackdrop ? 0.18 : 0.10) : 0.09),
          lineWidth: isHighlighted ? 1.0 : 0.75
        )
      }
      .shadow(
        color: Color.black.opacity(
          colorScheme == .dark ? (elevatedBackdrop ? 0.42 : 0.18) : (elevatedBackdrop ? 0.16 : 0.05)
        ),
        radius: elevatedBackdrop ? 22 : (isHighlighted ? 10 : 6),
        y: elevatedBackdrop ? 8 : 2
      )
  }
}

/// 具备固定尺寸与旋转忙态支持的毛玻璃气泡操作按钮。
public struct GlassBubbleButton: View {
  private let title: String?
  private let systemImage: String
  private let tooltip: String
  private let tint: Color?
  private let isProminent: Bool
  private let isSpinning: Bool
  private let isDisabled: Bool
  private let fixedWidth: CGFloat?
  private let action: () -> Void

  @State private var isHovered = false
  @State private var spinAngle: Double = 0

  /// 初始化毛玻璃气泡按钮的文案、图标、状态与点击回调。
  public init(
    _ title: String? = nil,
    systemImage: String,
    tooltip: String? = nil,
    tint: Color? = nil,
    isProminent: Bool = false,
    isSpinning: Bool = false,
    isDisabled: Bool = false,
    fixedWidth: CGFloat? = nil,
    action: @escaping () -> Void
  ) {
    self.title = title
    self.systemImage = systemImage
    self.tooltip = tooltip ?? title ?? ""
    self.tint = tint
    self.isProminent = isProminent
    self.isSpinning = isSpinning
    self.isDisabled = isDisabled
    self.fixedWidth = fixedWidth
    self.action = action
  }

  public var body: some View {
    Button(action: action) {
      HStack(spacing: 6) {
        Image(systemName: systemImage)
          .font(.system(size: 12.5, weight: .semibold))
          .frame(width: 14, height: 14)
          .rotationEffect(.degrees(spinAngle))

        if let title {
          Text(title)
            .font(.system(size: 12.5, weight: .semibold))
            .lineLimit(1)
        }
      }
      .foregroundStyle(isProminent ? (tint ?? OhMyMacTheme.accentBlue) : Color.primary)
      .padding(.horizontal, title == nil ? 0 : 12)
      .frame(
        width: fixedWidth ?? (title == nil ? 32 : nil),
        height: 32
      )
      .contentShape(Capsule())
      .ohMyMacGlassBubble(
        tint: tint ?? (isProminent ? OhMyMacTheme.accentBlue : nil),
        isSelected: isProminent || isHovered,
        isInteractive: true,
        in: Capsule()
      )
      .opacity(isDisabled && !isSpinning ? 0.58 : 1.0)
    }
    .buttonStyle(.plain)
    .disabled(isDisabled)
    .help(tooltip)
    .onHover { hovering in
      withAnimation(.easeOut(duration: 0.15)) {
        isHovered = hovering
      }
    }
    .onChange(of: isSpinning, initial: true) { _, spinning in
      if spinning {
        withAnimation(.linear(duration: 0.9).repeatForever(autoreverses: false)) {
          spinAngle = 360
        }
      } else {
        withAnimation(.easeOut(duration: 0.25)) {
          spinAngle = 0
        }
      }
    }
  }
}

/// 呈现与气泡按钮等高对齐的毛玻璃下拉菜单触发控件。
public struct GlassBubbleMenu<MenuContent: View>: View {
  private let title: String
  private let systemImage: String
  private let tooltip: String
  private let menuContent: MenuContent
  @State private var isHovered = false

  /// 初始化毛玻璃下拉菜单的标题、图标、提示与菜单项内容。
  public init(
    _ title: String,
    systemImage: String,
    tooltip: String? = nil,
    @ViewBuilder content: () -> MenuContent
  ) {
    self.title = title
    self.systemImage = systemImage
    self.tooltip = tooltip ?? title
    self.menuContent = content()
  }

  public var body: some View {
    Menu {
      menuContent
    } label: {
      HStack(spacing: 6) {
        Image(systemName: systemImage)
          .font(.system(size: 12, weight: .semibold))
          .frame(width: 14, height: 14)
        Text(title)
          .font(.system(size: 12.5, weight: .medium))
          .lineLimit(1)
        Image(systemName: "chevron.down")
          .font(.system(size: 9.5, weight: .bold))
          .foregroundStyle(.secondary)
      }
      .foregroundStyle(.primary)
      .padding(.horizontal, 12)
      .frame(height: 32)
      .contentShape(Capsule())
      .ohMyMacGlassBubble(
        isSelected: isHovered,
        isInteractive: true,
        in: Capsule()
      )
    }
    .menuStyle(.button)
    .buttonStyle(.plain)
    .menuIndicator(.hidden)
    .fixedSize()
    .help(tooltip)
    .onHover { hovering in
      withAnimation(.easeOut(duration: 0.15)) {
        isHovered = hovering
      }
    }
  }
}

/// 用于筛选与视图切换的胶囊式毛玻璃分段选择栏。
public struct GlassSegmentedBar<Option: Identifiable & Hashable>: View {
  @Binding private var selection: Option
  private let options: [Option]
  private let titleProvider: (Option) -> String
  private let iconProvider: ((Option) -> String)?
  private let compact: Bool
  @Namespace private var pillNamespace
  @Environment(\.colorScheme) private var colorScheme

  /// 初始化分段选择栏的选中绑定、选项列表与标题图标提供器。
  public init(
    selection: Binding<Option>,
    options: [Option],
    compact: Bool = false,
    title: @escaping (Option) -> String,
    icon: ((Option) -> String)? = nil
  ) {
    self._selection = selection
    self.options = options
    self.compact = compact
    self.titleProvider = title
    self.iconProvider = icon
  }

  public var body: some View {
    HStack(spacing: 3) {
      ForEach(options) { option in
        let isSelected = selection == option
        Button {
          withAnimation(.snappy(duration: 0.24, extraBounce: 0.04)) {
            selection = option
          }
        } label: {
          HStack(spacing: 4) {
            if !compact, let icon = iconProvider?(option) {
              Image(systemName: icon)
                .font(.system(size: 11, weight: .semibold))
            }
            Text(titleProvider(option))
              .font(.system(size: 12, weight: isSelected ? .semibold : .medium))
              .lineLimit(1)
              .fixedSize(horizontal: true, vertical: false)
          }
          .foregroundStyle(isSelected ? Color.primary : Color.secondary)
          .padding(.horizontal, compact ? 9 : 11)
          .frame(height: 26)
          .background {
            if isSelected {
              Capsule()
                .fill(
                  colorScheme == .dark
                    ? Color.white.opacity(0.18)
                    : Color.white.opacity(0.95)
                )
                .overlay {
                  Capsule().strokeBorder(
                    Color.white.opacity(colorScheme == .dark ? 0.24 : 0.80),
                    lineWidth: 0.65
                  )
                }
                .shadow(color: .black.opacity(0.08), radius: 3, y: 1)
                .matchedGeometryEffect(id: "glass-segment-pill", in: pillNamespace)
            }
          }
          .contentShape(Capsule())
        }
        .buttonStyle(.plain)
      }
    }
    .padding(3)
    .ohMyMacGlassBubble(isSelected: false, isInteractive: false, in: Capsule())
  }
}
