// 渲染 macOS 系统顶栏 MenuBarExtra 图标并在磁盘、内存或电量异常时在固定安全画布内叠加警示圆点。

import OhMyMacUI
import SwiftUI

/// 供 OhMyMacApp 的 MenuBarExtra 使用的系统状态栏图标视图。
public struct MenuBarStatusLabelView: View {
  private static let statusBoxSide: CGFloat = 20  // 适配 NSStatusBarButton 的防裁剪图标外框尺寸

  private let indicator: MenuBarStatusBarIndicator

  /// 使用状态栏图标指示模型初始化顶栏标签视图。
  public init(indicator: MenuBarStatusBarIndicator) {
    self.indicator = indicator
  }

  public var body: some View {
    ZStack(alignment: .topTrailing) {
      Image(systemName: indicator.symbolName)
        .symbolRenderingMode(.hierarchical)
        .font(.system(size: 13.5, weight: .semibold))
        .frame(width: Self.statusBoxSide, height: Self.statusBoxSide)
      if indicator.hasWarning {
        Circle()
          .fill(OhMyMacTheme.brewAmber)
          .frame(width: 5.5, height: 5.5)
          .padding(.top, 1.5)
          .padding(.trailing, 1.5)
      }
    }
    .frame(width: Self.statusBoxSide, height: Self.statusBoxSide)
    .accessibilityLabel(indicator.accessibilityLabel)
  }
}
