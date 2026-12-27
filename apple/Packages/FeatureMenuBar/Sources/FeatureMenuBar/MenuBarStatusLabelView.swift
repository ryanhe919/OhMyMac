// 渲染 macOS 系统顶栏 MenuBarExtra 品牌单色模板图标并在系统或安全告警时叠加琥珀/珊瑚状态圆点。

import OhMyMacUI
import SwiftUI

/// 供 OhMyMacApp 的 MenuBarExtra 使用的系统状态栏品牌图标视图。
public struct MenuBarStatusLabelView: View {
  private static let statusBoxSide: CGFloat = 20  // 适配 NSStatusBarButton 的防裁剪图标外框尺寸
  private static let glyphSide: CGFloat = 17  // 菜单栏单色模板图标在状态栏中的标准视觉尺寸

  private let indicator: MenuBarStatusBarIndicator
  private let styleOverride: BrandIconStyle?
  @State private var brandIconStore = BrandIconStore.shared

  /// 使用状态栏图标指示模型与可选固定风格初始化顶栏标签视图。
  public init(indicator: MenuBarStatusBarIndicator, styleOverride: BrandIconStyle? = nil) {
    self.indicator = indicator
    self.styleOverride = styleOverride
  }

  public var body: some View {
    let activeStyle = styleOverride ?? brandIconStore.selectedStyle
    ZStack(alignment: .topTrailing) {
      Image(nsImage: activeStyle.menuBarTemplateImage)
        .renderingMode(.template)
        .resizable()
        .interpolation(.high)
        .scaledToFit()
        .frame(width: Self.glyphSide, height: Self.glyphSide)
        .frame(width: Self.statusBoxSide, height: Self.statusBoxSide)
      if let dotTint = statusDotTint {
        Circle()
          .fill(dotTint)
          .frame(width: 5.5, height: 5.5)
          .padding(.top, 1.0)
          .padding(.trailing, 1.0)
      }
    }
    .frame(width: Self.statusBoxSide, height: Self.statusBoxSide)
    .accessibilityLabel(indicator.accessibilityLabel)
  }

  private var statusDotTint: Color? {
    switch indicator.severity {
    case .healthy: return nil
    case .warning: return OhMyMacTheme.brewAmber
    case .critical: return OhMyMacTheme.dangerCoral
    }
  }
}
