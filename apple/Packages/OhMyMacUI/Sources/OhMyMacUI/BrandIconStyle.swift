// 定义应用可选品牌图标风格、持久化状态容器及响应切换的动态品牌图标视图。

import AppKit
import CoreGraphics
import Observation
import SwiftUI

/// 描述用户可在系统设置中自由切换的三套品牌图标与菜单栏图标风格。
public enum BrandIconStyle: String, CaseIterable, Identifiable, Sendable, Hashable {
  case liquidRing = "liquid_ring"
  case precisionOM = "precision_om"
  case corePrism = "core_prism"

  public var id: String { rawValue }

  /// 返回对应高清品牌圆角方块图标在资源包中的文件名。
  public var appIconResourceName: String {
    switch self {
    case .liquidRing: return "brand-liquid-ring"
    case .precisionOM: return "brand-precision-om"
    case .corePrism: return "brand-core-prism"
    }
  }

  /// 返回对应单色 macOS 菜单栏模板矢量图在资源包中的文件名。
  public var menuBarGlyphResourceName: String {
    switch self {
    case .liquidRing: return "menubar-liquid-ring"
    case .precisionOM: return "menubar-precision-om"
    case .corePrism: return "menubar-core-prism"
    }
  }

  /// 加载并缓存用于侧边栏、设置页与弹出面板渲染的高清透明圆角图标。
  @MainActor
  public var iconImage: NSImage {
    Self.iconImages[self] ?? MacArtwork.mark.image
  }

  /// 加载并缓存符合 macOS HIG 安全留白与柔和底影比例的程序坞应用图标。
  @MainActor
  public var dockIconImage: NSImage {
    Self.dockImages[self] ?? iconImage
  }

  /// 加载并缓存支持系统明暗主题自动反色的单色菜单栏模板图标。
  @MainActor
  public var menuBarTemplateImage: NSImage {
    Self.menuBarImages[self] ?? Self.fallbackMenuBarImage()
  }

  @MainActor
  private static let iconImages: [Self: NSImage] = {  // 三套高清品牌图标内存缓存表
    var result: [Self: NSImage] = [:]
    for style in allCases {
      if let url = Bundle.module.url(forResource: style.appIconResourceName, withExtension: "png"),
        let image = NSImage(contentsOf: url)
      {
        result[style] = image
      }
    }
    return result
  }()

  @MainActor
  private static let dockImages: [Self: NSImage] = {  // 按 macOS HIG 留白与阴影合成的程序坞图标缓存表
    var result: [Self: NSImage] = [:]
    for style in allCases {
      if let source = iconImages[style] {
        result[style] = buildDockIcon(from: source)
      }
    }
    return result
  }()

  @MainActor
  private static let menuBarImages: [Self: NSImage] = {  // 三套单色菜单栏模板矢量图内存缓存表
    var result: [Self: NSImage] = [:]
    for style in allCases {
      if let url = Bundle.module.url(
        forResource: style.menuBarGlyphResourceName,
        withExtension: "svg"
      ),
        let image = NSImage(contentsOf: url)
      {
        image.isTemplate = true
        image.size = NSSize(width: 17, height: 17)
        result[style] = image
      }
    }
    return result
  }()

  /// 将紧贴画布的品牌方块图标按 Apple HIG 824/1024 留白比例合成标准 macOS 程序坞图标。
  @MainActor
  private static func buildDockIcon(from source: NSImage) -> NSImage {
    let canvasSide: CGFloat = 512
    let margin = canvasSide * 0.082
    let targetRect = NSRect(
      x: margin,
      y: margin,
      width: canvasSide - margin * 2,
      height: canvasSide - margin * 2
    )
    let result = NSImage(size: NSSize(width: canvasSide, height: canvasSide))
    result.lockFocus()
    NSGraphicsContext.current?.imageInterpolation = .high
    let shadow = NSShadow()
    shadow.shadowOffset = NSSize(width: 0, height: -canvasSide * 0.014)
    shadow.shadowBlurRadius = canvasSide * 0.028
    shadow.shadowColor = NSColor(srgbRed: 0.01, green: 0.05, blue: 0.16, alpha: 0.32)
    shadow.set()
    source.draw(
      in: targetRect,
      from: .zero,
      operation: .sourceOver,
      fraction: 1.0
    )
    result.unlockFocus()
    return result
  }

  /// 资源缺失时返回系统默认单色模板图标作为兜底保护。
  @MainActor
  private static func fallbackMenuBarImage() -> NSImage {
    let image =
      NSImage(systemSymbolName: "circle.circle", accessibilityDescription: nil)
      ?? NSImage()
    image.isTemplate = true
    image.size = NSSize(width: 17, height: 17)
    return image
  }
}

/// 持久化并实时广播用户所选品牌图标风格的全局状态容器，支持即时同步程序坞图标。
@Observable
@MainActor
public final class BrandIconStore {
  public static let shared = BrandIconStore()  // 全应用共享的品牌图标配置状态实例
  public static let defaultsKey = "dev.ohmymac.brandIconStyle"  // 品牌图标风格在 UserDefaults 中的存储键名

  private let defaults: UserDefaults
  private let applyToDock: Bool

  public var selectedStyle: BrandIconStyle {
    didSet {
      guard oldValue != selectedStyle else { return }
      defaults.set(selectedStyle.rawValue, forKey: Self.defaultsKey)
      applyCurrentDockIcon()
    }
  }

  /// 使用指定偏好存储与程序坞应用开关初始化品牌图标状态容器。
  public init(defaults: UserDefaults = .standard, applyToDock: Bool = true) {
    self.defaults = defaults
    self.applyToDock = applyToDock
    if let raw = defaults.string(forKey: Self.defaultsKey),
      let persisted = BrandIconStyle(rawValue: raw)
    {
      self.selectedStyle = persisted
    } else {
      self.selectedStyle = .liquidRing
    }
  }

  /// 将当前选中的品牌图标风格应用到 macOS 程序坞图标（测试环境下自动跳过）。
  public func applyCurrentDockIcon() {
    guard applyToDock else { return }
    guard ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else { return }
    guard let app = NSApp else { return }
    app.applicationIconImage = selectedStyle.dockIconImage
  }
}

/// 响应全局品牌图标风格切换的自适应圆角品牌标识视图。
public struct BrandMarkView: View {
  private let size: CGFloat
  private let styleOverride: BrandIconStyle?
  @State private var store = BrandIconStore.shared

  /// 初始化品牌图标视图，可传入固定风格用于设置页预览卡片。
  public init(size: CGFloat, style: BrandIconStyle? = nil) {
    self.size = size
    self.styleOverride = style
  }

  public var body: some View {
    let activeStyle = styleOverride ?? store.selectedStyle
    Image(nsImage: activeStyle.iconImage)
      .resizable()
      .interpolation(.high)
      .scaledToFit()
      .frame(width: size, height: size)
      .shadow(color: .blue.opacity(0.18), radius: size * 0.065, y: size * 0.055)
      .accessibilityHidden(true)
  }
}
