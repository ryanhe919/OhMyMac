// 定义应用布局断点、全局色彩主题、权限回调与内置矢量插图资源。

import AppKit
import SwiftUI

/// 根据窗口尺寸计算界面布局断点与各区域宽度高度。
public struct MacLayout: Equatable, Sendable {
  public let size: CGSize

  /// 使用当前窗口尺寸初始化布局配置。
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

/// 封装从业务模块触发完全磁盘访问权限引导与悬浮教程的回调集合。
public struct FullDiskAccessActions: Sendable {
  public let openGuide: @MainActor @Sendable () -> Void
  public let startCoach: @MainActor @Sendable () -> Void

  /// 初始化权限引导页与悬浮教程的打开回调。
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

/// 定义应用全局浅深色自适应语义色板与常用卡片尺寸常量。
public enum OhMyMacTheme {
  /// 生成随系统浅深色外观自动切换的语义颜色。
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

  public static let ink = adaptive(0x171A21, 0xF1F4FA)  // 主正文前景色
  public static let detail = adaptive(0x4C5667, 0xC0C8D6)  // 次要说明文字色
  public static let panel = adaptive(0xFCFCFD, 0x1B1D22)  // 主窗口底层面板背景色
  public static let paper = adaptive(0xFFFFFF, 0x25282E)  // 卡片与表层实心背景色
  public static let soft = adaptive(0xF3F5F8, 0x23262D)  // 柔和次级区域背景色
  public static let field = adaptive(0xEDF0F4, 0x30333A)  // 输入框与轨道底色
  public static let selection = adaptive(0xE2EFFF, 0x1C426D)  // 内容区选中高亮背景色
  public static let sidebar = adaptive(0xE9F1FB, 0x272C3A)  // 侧边栏背景色
  public static let sidebarSelection = adaptive(0xC3DDFF, 0x2362A5)  // 侧边栏选中态背景色
  public static let sidebarLabel = adaptive(0x004EA9, 0xB4DAFF)  // 侧边栏强调标签文字色
  public static let accentBlue = adaptive(0x005BC6, 0x80BEFF)  // 品牌主强调蓝色
  public static let primaryButton = adaptive(0x0064D9, 0x0066DE)  // 主操作按钮填充色
  public static let destructiveButton = adaptive(0xBE2D32, 0xBE2D32)  // 危险操作按钮填充色
  public static let safeEmerald = adaptive(0x087344, 0x6DE6AC)  // 安全与成功状态绿色
  public static let brewAmber = adaptive(0x935000, 0xFFC477)  // 警示与提醒琥珀色
  public static let dangerCoral = adaptive(0xBD2829, 0xFF938B)  // 危险与异常珊瑚红色
  public static let line = adaptive(0x24314B, 0xE4EEFF).opacity(0.105)  // 细分割线颜色
  public static let edge = adaptive(0x222F4E, 0xF2F7FF).opacity(0.13)  // 边框描边颜色
  public static let veil = adaptive(0x171E2A, 0x000000)  // 遮罩暗幕基色

  public static let storeIndigo = adaptive(0x525BCA, 0xAEB1FF)  // 商店与工程类靛蓝色
  public static let caskViolet = adaptive(0x7541BC, 0xCBACFF)  // 容器与扩展类紫罗兰色
  public static let metricCardHeight: CGFloat = 86  // 概览指标卡片固定高度
  public static let cardCornerRadius: CGFloat = 16  // 标准表面卡片圆角半径

  /// 返回指定外观模式下的窗口基础画布颜色。
  public static func baseCanvasColor(for colorScheme: ColorScheme) -> Color { panel }
}

/// 铺满全窗口安全区域的统一底色背景视图。
public struct UnifiedAppBackdrop: View {
  /// 初始化统一窗口背景视图。
  public init() {}

  public var body: some View { OhMyMacTheme.panel.ignoresSafeArea() }
}

/// 管理应用内置品牌与引导矢量插图资源的加载与渲染。
public enum MacArtwork: String, CaseIterable, Sendable {
  case mark, crystal, processor

  @MainActor public var image: NSImage {
    Self.images[self] ?? NSImage(named: NSImage.applicationIconName) ?? NSImage()
  }

  @MainActor
  private static let images: [Self: NSImage] = {  // 内置矢量插图资源缓存表
    var result: [Self: NSImage] = [:]
    for art in allCases {
      if let url = Bundle.module.url(forResource: art.rawValue, withExtension: "svg") {
        result[art] = NSImage(contentsOf: url)
      }
    }
    return result
  }()

  /// 按指定正方形尺寸渲染当前矢量或动态品牌插图视图。
  @MainActor
  @ViewBuilder
  public func view(_ size: CGFloat) -> some View {
    if self == .mark {
      BrandMarkView(size: size)
    } else {
      Image(nsImage: image)
        .resizable()
        .interpolation(.high)
        .scaledToFit()
        .frame(width: size, height: size)
        .shadow(color: .blue.opacity(0.17), radius: size * 0.065, y: size * 0.06)
        .accessibilityHidden(true)
    }
  }
}
