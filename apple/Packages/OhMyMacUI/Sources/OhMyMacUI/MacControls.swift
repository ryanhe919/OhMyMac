import SwiftUI

private typealias Theme = OhMyMacTheme

/// Keep the original Button action, keyboard equivalent and accessibility role.
/// Let the system render native Liquid Glass bezels on macOS 26+ and standard controls earlier.
public struct MacButtonStyle: PrimitiveButtonStyle {
    public enum Kind { case primary, secondary, destructive, link, toolbar, close, accessory, quiet }

    private let kind: Kind
    private let wide: Bool
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.controlActiveState) private var activeState
    @Environment(\.isEnabled) private var isEnabled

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
            } else if kind == .link {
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
            } else if prominent {
                // Keep Sapphire Blue / Destructive Red primary CTAs crisp and unmistakable in
                // both active windows and inactive/offscreen snapshots (fixing washed-out gray fill).
                let accent = kind == .destructive ? Theme.destructiveButton : Theme.primaryButton
                Button(action: configuration.trigger) {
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
                                .shadow(color: accent.opacity(activeState == .inactive ? 0.14 : 0.30), radius: 7, y: 3)
                        }
                        .opacity(isEnabled ? (activeState == .inactive ? 0.88 : 1.0) : 0.45)
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
            } else if kind == .secondary {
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
            } else if #available(macOS 26.0, *), !reduceTransparency {
                button.buttonStyle(.glass)
                    .buttonSizing(wide ? .flexible : .automatic)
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

/// Clean 2-line Liquid Glass summary insight card matching Stitch Screens 11 & 12.
public struct MacInsightCard: View {
    public let title: String
    public let value: String
    public let symbol: String
    public let tint: Color
    public let isSelected: Bool
    public let action: () -> Void

    @State private var hovered = false
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    public init(
        title: String,
        value: String,
        symbol: String,
        tint: Color,
        isSelected: Bool = false,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.value = value
        self.symbol = symbol
        self.tint = tint
        self.isSelected = isSelected
        self.action = action
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 15, style: .continuous)
        Button(action: action) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 5) {
                    Image(systemName: symbol)
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(tint)
                    Text(title)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(Theme.detail)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                Text(value)
                    .font(.system(size: 16.5, weight: .semibold, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(isSelected ? tint : Theme.ink)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background {
                if reduceTransparency {
                    shape.fill(isSelected ? Theme.selection : Theme.soft)
                } else {
                    ZStack {
                        shape.fill(.ultraThinMaterial)
                        shape.fill(
                            isSelected
                                ? tint.opacity(scheme == .dark ? 0.20 : 0.12)
                                : (scheme == .dark ? Color.white.opacity(hovered ? 0.07 : 0.04) : Color.white.opacity(hovered ? 0.85 : 0.68))
                        )
                    }
                }
            }
            .overlay {
                shape.strokeBorder(
                    isSelected ? tint.opacity(0.45) : Theme.edge,
                    lineWidth: isSelected ? 1.0 : 0.75
                )
            }
            .contentShape(shape)
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
        .help("\(title)：\(value)")
    }
}

/// Horizontal segmented bar breaking down disk space (e.g. 本体 / 用户数据 / 缓存日志).
public struct StorageCompositionBar: View {
    public struct Segment: Identifiable, Sendable {
        public let id: String
        public let label: String
        public let bytes: UInt64
        public let color: Color

        public init(id: String, label: String, bytes: UInt64, color: Color) {
            self.id = id
            self.label = label
            self.bytes = bytes
            self.color = color
        }
    }

    public let segments: [Segment]
    public let showLegend: Bool

    public init(segments: [Segment], showLegend: Bool = true) {
        self.segments = segments
        self.showLegend = showLegend
    }

    private var totalBytes: UInt64 {
        max(segments.reduce(0) { $0 &+ $1.bytes }, 1)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            GeometryReader { proxy in
                let width = max(proxy.size.width, 1)
                let nonZero = segments.filter { $0.bytes > 0 }
                HStack(spacing: 2) {
                    if nonZero.isEmpty {
                        Capsule().fill(Theme.field)
                    } else {
                        ForEach(nonZero) { seg in
                            let ratio = Double(seg.bytes) / Double(totalBytes)
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .fill(seg.color)
                                .frame(width: max(6, width * ratio - 2))
                        }
                    }
                }
            }
            .frame(height: 7)
            .clipShape(Capsule())
            .background(Theme.field, in: Capsule())

            if showLegend {
                HStack(spacing: 10) {
                    ForEach(segments) { seg in
                        HStack(spacing: 4) {
                            Circle()
                                .fill(seg.color)
                                .frame(width: 6, height: 6)
                            Text("\(seg.label) \(ByteCountFormatter.string(fromByteCount: Int64(clamping: seg.bytes), countStyle: .file))")
                                .font(.system(size: 10.5, weight: .medium))
                                .monospacedDigit()
                                .foregroundStyle(Theme.detail)
                                .lineLimit(1)
                        }
                    }
                    Spacer(minLength: 0)
                }
            }
        }
    }
}
