// 为安全与隐私工作区提供统一复用的成功提示与错误告警横幅组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 在安全与隐私各子工作区中复用展示操作结果或异常提示的玻璃横幅组件。
struct ProtectionStatusBanner: View {
  /// 标识横幅的语义色调与图标样式。
  enum Style {
    case notice
    case error
  }

  let style: Style
  let message: String
  let onDismiss: () -> Void

  private var tint: Color {
    switch style {
    case .notice: return Theme.safeEmerald
    case .error: return Theme.dangerCoral
    }
  }

  private var systemImage: String {
    switch style {
    case .notice: return "checkmark.circle.fill"
    case .error: return "exclamationmark.triangle.fill"
    }
  }

  var body: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: tint) {
      HStack(spacing: 10) {
        Image(systemName: systemImage)
          .foregroundStyle(tint)
        Text(message)
          .font(.system(size: 12.5, weight: style == .notice ? .medium : .regular))
          .foregroundStyle(Theme.ink)
          .lineLimit(2)
        Spacer()
        Button(L10n.tr("common.close"), action: onDismiss)
          .buttonStyle(MacButtonStyle(.link))
      }
    }
  }
}
