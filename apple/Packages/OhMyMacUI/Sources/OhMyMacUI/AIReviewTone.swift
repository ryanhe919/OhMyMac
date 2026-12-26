// 定义 AI 辅助审核结论的语义分级、自适应主题色与系统图标映射。

import SwiftUI

/// 表示 AI 辅助审核结论的五档语义等级，提供对应的主题强调色与系统图标名称。
public enum AIVerdictTone: String, CaseIterable, Hashable, Sendable {
  case safe
  case caution
  case keep
  case suspicious
  case uncertain

  public var tint: Color {
    switch self {
    case .safe: OhMyMacTheme.safeEmerald
    case .caution: OhMyMacTheme.brewAmber
    case .keep: OhMyMacTheme.accentBlue
    case .suspicious: OhMyMacTheme.dangerCoral
    case .uncertain: OhMyMacTheme.detail
    }
  }

  public var systemImage: String {
    switch self {
    case .safe: "checkmark.shield.fill"
    case .caution: "exclamationmark.triangle.fill"
    case .keep: "hand.raised.fill"
    case .suspicious: "xmark.shield.fill"
    case .uncertain: "questionmark.circle.fill"
    }
  }
}
