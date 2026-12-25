// 渲染 macOS 系统顶栏 MenuBarExtra 图标并在磁盘、内存或电量异常时叠加细微警示圆点。

import OhMyMacUI
import SwiftUI

/// 供 OhMyMacApp 的 MenuBarExtra 使用的系统状态栏图标视图。
public struct MenuBarStatusLabelView: View {
  private let indicator: MenuBarStatusBarIndicator

  /// 使用状态栏图标指示模型初始化顶栏标签视图。
  public init(indicator: MenuBarStatusBarIndicator) {
    self.indicator = indicator
  }

  public var body: some View {
    ZStack(alignment: .topTrailing) {
      Image(systemName: indicator.symbolName)
        .symbolRenderingMode(.hierarchical)
        .font(.system(size: 14, weight: .semibold))
      if indicator.hasWarning {
        Circle()
          .fill(OhMyMacTheme.brewAmber)
          .frame(width: 6, height: 6)
          .offset(x: 2, y: -1)
      }
    }
    .accessibilityLabel(indicator.accessibilityLabel)
  }
}
