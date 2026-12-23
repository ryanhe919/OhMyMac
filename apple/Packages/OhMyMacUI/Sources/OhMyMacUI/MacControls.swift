import SwiftUI

private typealias Theme = OhMyMacTheme

/// Keep the original Button action, keyboard equivalent and accessibility role.
/// Let the system render native Liquid Glass bezels on macOS 26+ and standard controls earlier.
public struct MacButtonStyle: PrimitiveButtonStyle {
    public enum Kind { case primary, secondary, destructive, link, toolbar, close, accessory, quiet }

    private let kind: Kind
    private let wide: Bool
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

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

    public func makeBody(configuration: Configuration) -> some View {
        let button = Button(configuration)
            .lineLimit(1)
        Group {
            if kind == .quiet {
                button.buttonStyle(.plain).foregroundStyle(Theme.detail)
            } else if #available(macOS 26.0, *), !reduceTransparency {
                if prominent {
                    button.buttonStyle(.glassProminent)
                        .tint(kind == .destructive ? Theme.destructiveButton : Theme.primaryButton)
                        .buttonSizing(wide ? .flexible : .automatic)
                } else {
                    button.buttonStyle(.glass)
                        .buttonSizing(wide ? .flexible : .automatic)
                }
            } else if prominent {
                button.buttonStyle(.borderedProminent)
                    .tint(kind == .destructive ? Theme.destructiveButton : Theme.primaryButton)
            } else {
                button.buttonStyle(.bordered)
            }
        }
        .controlSize(size)
        .buttonBorderShape(kind == .toolbar || kind == .close || kind == .accessory ? .circle : .capsule)
        .frame(maxWidth: wide ? .infinity : nil)
    }
}

/// Group neighbouring Liquid Glass controls so macOS coordinates their specular reflections.
public struct MacControlGroup<Content: View>: View {
    private let spacing: CGFloat
    private let content: Content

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

/// Native macOS 26+ floating Liquid Glass capsule switcher that floats over scrolling content.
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
                    .accessibilityLabel(badgeText.map { "\(labelText)，\($0) 项" } ?? labelText)
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                    .help(tooltip.isEmpty ? labelText : tooltip)
                }
            }
            .padding(4)
            .macGlassCapsule(interactive: true)
        }
    }
}

/// The editor and its embedded controls share one surface. Menus use an
/// interactive surface on the label so AppKit doesn't draw a second pop-up bezel.
private struct ControlSurface: ViewModifier {
    let focused: Bool
    let interactive: Bool
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.controlActiveState) private var activeState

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

private struct NativeGlassCapsuleModifier: ViewModifier {
    let interactive: Bool
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme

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
                .overlay(Capsule().strokeBorder(Color.primary.opacity(0.12), lineWidth: 0.7).allowsHitTesting(false))
                .shadow(color: .black.opacity(colorScheme == .dark ? 0.35 : 0.12), radius: 12, y: 4)
        }
    }
}

private struct NativeGlassPanelModifier: ViewModifier {
    let cornerRadius: CGFloat
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorScheme) private var colorScheme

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
                    shape.strokeBorder(Color.primary.opacity(colorScheme == .dark ? 0.18 : 0.12), lineWidth: 0.75)
                        .allowsHitTesting(false)
                )
        }
    }
}

public extension View {
    func macFieldSurface(focused: Bool) -> some View {
        modifier(ControlSurface(focused: focused, interactive: false))
    }

    func macGlassMenu(iconOnly: Bool = false) -> some View {
        self.menuStyle(.button)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)
            .font(.system(size: iconOnly ? 15 : 13, weight: .medium))
            .padding(.horizontal, iconOnly ? 0 : 13)
            .frame(width: iconOnly ? 32 : nil, height: iconOnly ? 32 : 28)
            .contentShape(Capsule())
            .modifier(ControlSurface(focused: false, interactive: true))
    }

    func macGlassCapsule(interactive: Bool = false) -> some View {
        modifier(NativeGlassCapsuleModifier(interactive: interactive))
    }

    func macGlassPanel(cornerRadius: CGFloat = 20) -> some View {
        modifier(NativeGlassPanelModifier(cornerRadius: cornerRadius))
    }
}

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

    public init(_ label: String, symbol: String, style: MacButtonStyle.Kind = .toolbar, action: @escaping () -> Void) {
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

public struct MacToolbar<Content: View>: View {
    let title: String
    let content: Content
    @Environment(\.macLayout) private var layout

    public init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    public var body: some View {
        HStack(spacing: 12) {
            Text(title)
                .font(.system(size: 21, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
                .fixedSize()
            content
        }
        .frame(height: layout.header)
    }
}

public struct MacGroup<Content: View>: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorScheme) private var colorScheme
    let cornerRadius: CGFloat
    let horizontalPadding: CGFloat
    let content: Content

    public init(cornerRadius: CGFloat = 18, horizontalPadding: CGFloat = 17, @ViewBuilder content: () -> Content) {
        self.cornerRadius = cornerRadius
        self.horizontalPadding = horizontalPadding
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        VStack(spacing: 0) { content }
            .frame(maxWidth: .infinity)
            .padding(.horizontal, horizontalPadding)
            .background {
                if reduceTransparency {
                    shape.fill(Theme.paper)
                } else {
                    ZStack {
                        shape.fill(.ultraThinMaterial)
                        shape.fill(
                            colorScheme == .dark
                                ? Color.white.opacity(0.035)
                                : Color.white.opacity(0.58)
                        )
                    }
                }
            }
            .overlay {
                if reduceTransparency {
                    shape.strokeBorder(Theme.edge, lineWidth: 0.8)
                        .allowsHitTesting(false)
                } else {
                    ZStack {
                        shape.strokeBorder(
                            LinearGradient(
                                colors: colorScheme == .dark
                                    ? [Color.white.opacity(0.22), Color.white.opacity(0.07)]
                                    : [Color.black.opacity(0.06), Color.black.opacity(0.11)],
                                startPoint: .top,
                                endPoint: .bottom
                            ),
                            lineWidth: 0.75
                        )
                        shape.inset(by: 0.75).strokeBorder(
                            LinearGradient(
                                colors: colorScheme == .dark
                                    ? [Color.white.opacity(0.10), Color.clear]
                                    : [Color.white.opacity(0.90), Color.white.opacity(0.18)],
                                startPoint: .top,
                                endPoint: .bottom
                            ),
                            lineWidth: 0.75
                        )
                    }
                    .allowsHitTesting(false)
                }
            }
    }
}

public struct MacInfoRow: View {
    let title: String
    let value: String
    let technical: Bool
    @Environment(\.macLayout) private var layout

    public init(_ title: String, _ value: String, technical: Bool = false) {
        self.title = title
        self.value = value
        self.technical = technical
    }

    public var body: some View {
        HStack(spacing: 10) {
            Text(title).foregroundStyle(Theme.detail).fixedSize()
            Spacer(minLength: 0)
            Text(value)
                .font(technical ? .system(size: 12.5, design: .monospaced) : .system(size: 13, weight: .medium))
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
                .help(value)
        }
        .frame(minHeight: layout.short ? 36 : 42)
    }
}

public struct MacRule: View {
    public init() {}
    public var body: some View { Rectangle().fill(Theme.line).frame(height: 0.75).accessibilityHidden(true) }
}

public struct MacSectionTitle: View {
    let title: String
    public init(_ title: String) { self.title = title }
    public var body: some View {
        Text(title)
            .font(.system(size: 14, weight: .semibold))
            .accessibilityAddTraits(.isHeader)
    }
}

public extension View {
    func macPageContent() -> some View {
        self.frame(maxWidth: 740, alignment: .leading)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity)
    }

    func macSheetSurface() -> some View {
        self.font(.system(size: 13))
            .foregroundStyle(Theme.ink)
            .background(Theme.panel, in: RoundedRectangle(cornerRadius: 26, style: .continuous))
            .presentationCornerRadius(26)
    }
}
