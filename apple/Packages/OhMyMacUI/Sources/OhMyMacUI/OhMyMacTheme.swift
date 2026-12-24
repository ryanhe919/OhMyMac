import AppKit
import SwiftUI

/// Values are in window points. Use the window, never the screen or the list, for the breakpoints.
public struct MacLayout: Equatable, Sendable {
  public let size: CGSize

  public init(size: CGSize) { self.size = size }

  public var short: Bool { size.height <= 670 }
  public var narrow: Bool { size.width <= 1070 }
  public var floatingInspector: Bool { size.width < 1028 }
  public var sidebar: CGFloat { narrow ? 182 : 204 }
  public var inspector: CGFloat { floatingInspector ? 304 : (narrow ? 266 : 288) }
  public var gap: CGFloat { narrow ? 16 : 22 }
  public var header: CGFloat { short ? 62 : 76 }
  public var row: CGFloat { short ? 54 : 61.5 }
}

/// Decoupled triggers for opening the Full Disk Access guide or floating coach from feature modules.
public struct FullDiskAccessActions: Sendable {
  public let openGuide: @MainActor @Sendable () -> Void
  public let startCoach: @MainActor @Sendable () -> Void

  public init(
    openGuide: @escaping @MainActor @Sendable () -> Void,
    startCoach: @escaping @MainActor @Sendable () -> Void
  ) {
    self.openGuide = openGuide
    self.startCoach = startCoach
  }
}

extension EnvironmentValues {
  @Entry public var macLayout = MacLayout(size: CGSize(width: 1140, height: 720))
  @Entry public var fullDiskAccessActions: FullDiskAccessActions?
}

public enum OhMyMacTheme {
  private static func adaptive(_ light: UInt32, _ dark: UInt32) -> Color {
    Color(
      nsColor: NSColor(name: nil) { appearance in
        let rgb = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
        return NSColor(
          srgbRed: CGFloat(rgb >> 16) / 255, green: CGFloat(rgb >> 8 & 255) / 255,
          blue: CGFloat(rgb & 255) / 255, alpha: 1
        )
      })
  }

  public static let ink = adaptive(0x171A21, 0xF1F4FA)
  public static let detail = adaptive(0x4C5667, 0xC0C8D6)
  public static let panel = adaptive(0xFCFCFD, 0x1B1D22)
  public static let paper = adaptive(0xFFFFFF, 0x25282E)
  public static let soft = adaptive(0xF3F5F8, 0x23262D)
  public static let field = adaptive(0xEDF0F4, 0x30333A)
  public static let selection = adaptive(0xE2EFFF, 0x1C426D)
  public static let sidebar = adaptive(0xE9F1FB, 0x272C3A)
  public static let sidebarSelection = adaptive(0xC3DDFF, 0x2362A5)
  public static let sidebarLabel = adaptive(0x004EA9, 0xB4DAFF)
  public static let accentBlue = adaptive(0x005BC6, 0x80BEFF)
  public static let primaryButton = adaptive(0x0064D9, 0x0066DE)
  public static let destructiveButton = adaptive(0xBE2D32, 0xBE2D32)
  public static let safeEmerald = adaptive(0x087344, 0x6DE6AC)
  public static let brewAmber = adaptive(0x935000, 0xFFC477)
  public static let dangerCoral = adaptive(0xBD2829, 0xFF938B)
  public static let line = adaptive(0x24314B, 0xE4EEFF).opacity(0.105)
  public static let edge = adaptive(0x222F4E, 0xF2F7FF).opacity(0.13)
  public static let veil = adaptive(0x171E2A, 0x000000)

  public static let storeIndigo = adaptive(0x525BCA, 0xAEB1FF)
  public static let caskViolet = adaptive(0x7541BC, 0xCBACFF)
  public static let metricCardHeight: CGFloat = 86
  public static let cardCornerRadius: CGFloat = 16
  public static func baseCanvasColor(for colorScheme: ColorScheme) -> Color { panel }
}

public struct UnifiedAppBackdrop: View {
  public init() {}
  public var body: some View { OhMyMacTheme.panel.ignoresSafeArea() }
}

public enum MacArtwork: String, CaseIterable, Sendable {
  case mark, crystal, processor

  @MainActor public var image: NSImage {
    Self.images[self] ?? NSImage(named: NSImage.applicationIconName) ?? NSImage()
  }

  @MainActor private static let images: [Self: NSImage] = {
    var result: [Self: NSImage] = [:]
    for art in allCases {
      if let url = Bundle.module.url(forResource: art.rawValue, withExtension: "svg") {
        result[art] = NSImage(contentsOf: url)
      }
    }
    return result
  }()

  @MainActor public func view(_ size: CGFloat) -> some View {
    Image(nsImage: image)
      .resizable()
      .interpolation(.high)
      .scaledToFit()
      .frame(width: size, height: size)
      .shadow(color: .blue.opacity(0.17), radius: size * 0.065, y: size * 0.06)
      .accessibilityHidden(true)
  }
}
