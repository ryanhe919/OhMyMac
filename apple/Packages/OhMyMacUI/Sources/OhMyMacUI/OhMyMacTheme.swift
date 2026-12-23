import AppKit
import SwiftUI

/// Adaptive visual tokens inspired by Surge for Mac + macOS Liquid Glass.
public enum OhMyMacTheme {
    public static let sidebarWidth: CGFloat = 208
    public static let inspectorWidth: CGFloat = 304
    public static let headerHeight: CGFloat = 56
    public static let metricCardHeight: CGFloat = 86
    public static let cardCornerRadius: CGFloat = 16
    public static let rowCornerRadius: CGFloat = 11

    public static let accentBlue = Color(red: 0.24, green: 0.58, blue: 0.99)
    public static let storeIndigo = Color(red: 0.41, green: 0.46, blue: 0.98)
    public static let brewAmber = Color(red: 0.96, green: 0.63, blue: 0.20)
    public static let caskViolet = Color(red: 0.68, green: 0.45, blue: 0.98)
    public static let safeEmerald = Color(red: 0.19, green: 0.80, blue: 0.55)
    public static let dangerCoral = Color(red: 0.95, green: 0.37, blue: 0.37)

    public static func baseCanvasColor(for colorScheme: ColorScheme) -> Color {
        colorScheme == .dark
            ? Color(red: 0.075, green: 0.095, blue: 0.135)
            : Color(red: 0.935, green: 0.953, blue: 0.982)
    }
}

/// Native macOS behind-window translucent surface fused across the entire window.
public struct WindowMaterialView: NSViewRepresentable {
    public let material: NSVisualEffectView.Material
    public let blendingMode: NSVisualEffectView.BlendingMode

    public init(
        material: NSVisualEffectView.Material = .underWindowBackground,
        blendingMode: NSVisualEffectView.BlendingMode = .behindWindow
    ) {
        self.material = material
        self.blendingMode = blendingMode
    }

    public func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = .active
        view.isEmphasized = true
        return view
    }

    public func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = material
        nsView.blendingMode = blendingMode
    }
}

/// Single continuous backdrop shared by sidebar, header, main content, and inspector
/// so the entire app reads as one unified canvas with zero harsh borderlines.
public struct UnifiedAppBackdrop: View {
    @Environment(\.colorScheme) private var colorScheme

    public init() {}

    public var body: some View {
        ZStack {
            // Calm Surge-style unified canvas gradient so glass bubbles keep crisp depth
            // across wallpapers, Dark/Light mode, and automated visual tests.
            LinearGradient(
                colors: colorScheme == .dark
                    ? [
                        Color(red: 0.082, green: 0.102, blue: 0.148).opacity(0.92),
                        Color(red: 0.068, green: 0.084, blue: 0.118).opacity(0.95),
                    ]
                    : [
                        Color(red: 0.945, green: 0.962, blue: 0.990).opacity(0.92),
                        Color(red: 0.916, green: 0.938, blue: 0.972).opacity(0.95),
                    ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )

            // Whisper-subtle ambient glow for glass refraction depth (no sharp edges).
            RadialGradient(
                colors: [
                    OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.16 : 0.10),
                    Color.clear,
                ],
                center: .init(x: 0.14, y: 0.08),
                startRadius: 20,
                endRadius: 520
            )

            RadialGradient(
                colors: [
                    OhMyMacTheme.caskViolet.opacity(colorScheme == .dark ? 0.11 : 0.07),
                    Color.clear,
                ],
                center: .init(x: 0.88, y: 0.14),
                startRadius: 20,
                endRadius: 460
            )
        }
        .background {
            WindowMaterialView(material: .underWindowBackground, blendingMode: .behindWindow)
        }
        .ignoresSafeArea()
    }
}
