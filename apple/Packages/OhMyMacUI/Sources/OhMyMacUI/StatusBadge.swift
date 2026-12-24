import SwiftUI

/// Compact Surge-style overview scene card ("场景卡") with fixed height so cards stay
/// pixel-aligned across empty, populated, loading, and long-label states.
public struct SceneMetricCard: View {
    public let title: String
    public let value: String
    public let subtitle: String
    public let systemImage: String
    public let tint: Color
    public let isSelected: Bool
    public let isDimmed: Bool
    public let action: (() -> Void)?

    @State private var isHovered = false

    public init(
        title: String,
        value: String,
        subtitle: String,
        systemImage: String,
        tint: Color = OhMyMacTheme.accentBlue,
        isSelected: Bool = false,
        isDimmed: Bool = false,
        action: (() -> Void)? = nil
    ) {
        self.title = title
        self.value = value
        self.subtitle = subtitle
        self.systemImage = systemImage
        self.tint = tint
        self.isSelected = isSelected
        self.isDimmed = isDimmed
        self.action = action
    }

    public var body: some View {
        Group {
            if let action {
                Button(action: action) {
                    cardContent
                }
                .buttonStyle(.plain)
            } else {
                cardContent
            }
        }
        .onHover { hovering in
            withAnimation(.easeOut(duration: 0.14)) {
                isHovered = hovering
            }
        }
        .help("\(title)：\(value)（\(subtitle)）")
    }

    private var cardContent: some View {
        GlassSurfaceCard(
            padding: 12,
            cornerRadius: 15,
            tint: (isSelected || isHovered) ? tint : nil,
            isHighlighted: isSelected
        ) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: systemImage)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(tint)
                        .frame(width: 26, height: 26)
                        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

                    Text(title)
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
                }

                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(value)
                        .font(.system(size: 22, weight: .semibold, design: .rounded))
                        .monospacedDigit()
                        .contentTransition(.numericText())
                        .foregroundStyle(isDimmed ? .secondary : .primary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.72)

                    Text(subtitle)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .frame(minWidth: 0, maxWidth: .infinity, alignment: .trailing)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        }
        .frame(height: OhMyMacTheme.metricCardHeight)
        .opacity(isDimmed && !isSelected ? 0.78 : 1.0)
    }
}

/// Compact pill badge with bounded width and automatic full-text hover tooltip.
public struct StatusBadge: View {
    public let title: String
    public let systemImage: String?
    public let tint: Color
    public let maxWidth: CGFloat?

    public init(
        _ title: String,
        systemImage: String? = nil,
        tint: Color = .secondary,
        maxWidth: CGFloat? = 150
    ) {
        self.title = title
        self.systemImage = systemImage
        self.tint = tint
        self.maxWidth = maxWidth
    }

    public var body: some View {
        HStack(spacing: 4) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.system(size: 10, weight: .semibold))
            }
            Text(title)
                .font(.system(size: 11, weight: .medium))
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(maxWidth: maxWidth, alignment: .leading)
                .fixedSize(horizontal: maxWidth == nil, vertical: false)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3.5)
        .fixedSize(horizontal: true, vertical: false)
        .foregroundStyle(tint)
        .background(tint.opacity(0.13), in: Capsule())
        .overlay {
            Capsule().strokeBorder(tint.opacity(0.22), lineWidth: 0.5)
        }
        .help(title)
    }
}

/// Fixed-height status capsule displayed inside the unified header bar.
/// Cross-fades smoothly between idle, scanning, and error states without resizing the window or header.
public struct FixedStatusPill: View {
    public enum Mode: Equatable, Sendable {
        case idle(text: String, tint: Color)
        case busy(message: String, fraction: Double)
        case error(message: String)
    }

    private let mode: Mode

    public init(mode: Mode) {
        self.mode = mode
    }

    public var body: some View {
        ZStack(alignment: .leading) {
            switch mode {
            case .idle(let text, let tint):
                HStack(spacing: 6) {
                    Circle()
                        .fill(tint)
                        .frame(width: 7, height: 7)
                    Text(text)
                        .font(.system(size: 11.5, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .help(text)

            case .busy(let message, let fraction):
                HStack(spacing: 7) {
                    ProgressView(value: fraction)
                        .progressViewStyle(.linear)
                        .tint(OhMyMacTheme.accentBlue)
                        .frame(width: 48)
                    Text(message)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .help(message)

            case .error(let message):
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(OhMyMacTheme.dangerCoral)
                    Text(message)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(OhMyMacTheme.dangerCoral)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .help(message)
            }
        }
        .padding(.horizontal, 10)
        .frame(height: 28)
        .frame(maxWidth: 280, alignment: .leading)
        .ohMyMacGlassBubble(isSelected: false, isInteractive: false, in: Capsule())
        .animation(.easeInOut(duration: 0.18), value: mode)
    }
}

/// Reusable empty-state surface card matching Surge's unified aesthetic.
public struct GlassEmptyStateCard: View {
    private let title: String
    private let subtitle: String
    private let systemImage: String
    private let tint: Color
    private let actionTitle: String?
    private let actionIcon: String?
    private let action: (() -> Void)?

    public init(
        title: String,
        subtitle: String,
        systemImage: String,
        tint: Color = OhMyMacTheme.accentBlue,
        actionTitle: String? = nil,
        actionIcon: String? = nil,
        action: (() -> Void)? = nil
    ) {
        self.title = title
        self.subtitle = subtitle
        self.systemImage = systemImage
        self.tint = tint
        self.actionTitle = actionTitle
        self.actionIcon = actionIcon
        self.action = action
    }

    public var body: some View {
        GlassSurfaceCard(padding: 28, cornerRadius: 18) {
            VStack(spacing: 12) {
                Image(systemName: systemImage)
                    .font(.system(size: 26, weight: .semibold))
                    .foregroundStyle(tint)
                    .frame(width: 52, height: 52)
                    .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

                VStack(spacing: 5) {
                    Text(title)
                        .font(.system(size: 15, weight: .semibold))
                        .multilineTextAlignment(.center)
                    Text(subtitle)
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 360)
                }

                if let actionTitle, let action {
                    GlassBubbleButton(
                        actionTitle,
                        systemImage: actionIcon ?? "arrow.clockwise",
                        tint: tint,
                        isProminent: true,
                        action: action
                    )
                    .padding(.top, 4)
                }
            }
            .frame(maxWidth: .infinity)
        }
    }
}

public struct GlassSearchField: View {
    @Binding private var text: String
    @FocusState private var focused: Bool
    private let prompt: String

    public init(text: Binding<String>, prompt: String) {
        self._text = text
        self.prompt = prompt
    }

    public var body: some View {
        HStack(spacing: 7) {
            Button {
                focused = true
            } label: {
                Image(systemName: "magnifyingglass").font(.system(size: 13, weight: .medium))
            }
            .keyboardShortcut("f", modifiers: .command)
            .buttonStyle(.plain)
            .accessibilityLabel("聚焦搜索")
            TextField(prompt, text: $text, prompt: Text(prompt).foregroundColor(OhMyMacTheme.detail))
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .foregroundStyle(OhMyMacTheme.ink)
                .focused($focused)
                .accessibilityLabel("搜索软件名称、版本、路径或 Bundle ID")
                .onExitCommand {
                    if text.isEmpty { focused = false } else { text = "" }
                }
            if text.isEmpty {
                Text("⌘F").font(.system(size: 12)).accessibilityHidden(true)
            } else {
                MacIconButton("清空搜索", symbol: "xmark.circle.fill", style: .quiet) {
                    text = ""
                    focused = true
                }
            }
        }
        .foregroundStyle(OhMyMacTheme.detail)
        .padding(.horizontal, 13)
        .frame(height: 32)
        .macFieldSurface(focused: focused)
        .help("搜索名称、版本、Bundle ID 或路径 (⌘F)")
    }
}

/// Single-line truncated text that always reveals full text on hover.
public struct TruncatedTooltipText: View {
    private let text: String
    private let font: Font
    private let color: Color
    private let truncationMode: Text.TruncationMode

    public init(
        _ text: String,
        font: Font = .body,
        color: Color = .primary,
        truncationMode: Text.TruncationMode = .tail
    ) {
        self.text = text
        self.font = font
        self.color = color
        self.truncationMode = truncationMode
    }

    public var body: some View {
        Text(text)
            .font(font)
            .foregroundStyle(color)
            .lineLimit(1)
            .truncationMode(truncationMode)
            .help(text)
    }
}

/// Backward-compatible alias in case any caller references `MetricTile`.
public typealias MetricTile = SceneMetricCard
