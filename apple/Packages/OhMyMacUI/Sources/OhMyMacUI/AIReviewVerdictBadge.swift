// 提供按 AI 审核结论语义着色的紧凑胶囊徽章组件，支持置信度展示、悬停提示与点击交互。

import SwiftUI

/// 展示 AI 审核结论图标、简短标签与可选置信度百分比的固定高度胶囊徽章。
public struct AIReviewVerdictBadge: View {
  private static let standardHeight: CGFloat = 22  // 标准模式胶囊固定高度
  private static let compactHeight: CGFloat = 20  // 紧凑模式胶囊固定高度
  private static let standardMaxLabelWidth: CGFloat = 164  // 标准模式标签默认最大宽度
  private static let compactMaxLabelWidth: CGFloat = 112  // 紧凑模式标签默认最大宽度

  public let tone: AIVerdictTone
  public let label: String
  public let confidence: Double?
  public let tooltip: String?
  public let compact: Bool
  public let maxWidth: CGFloat?
  public let onTap: (() -> Void)?

  @State private var isHovered = false
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  /// 初始化 AI 审核结论徽章的语义等级、展示文案、可选置信度、悬停说明与点击回调。
  public init(
    tone: AIVerdictTone,
    label: String,
    confidence: Double? = nil,
    tooltip: String? = nil,
    compact: Bool = false,
    maxWidth: CGFloat? = nil,
    onTap: (() -> Void)? = nil
  ) {
    self.tone = tone
    self.label = label
    self.confidence = confidence
    self.tooltip = tooltip
    self.compact = compact
    self.maxWidth = maxWidth
    self.onTap = onTap
  }

  /// 将区间在零到一之间的归一化置信度转换为四舍五入百分比整数。
  public nonisolated static func confidencePercent(from confidence: Double?) -> Int? {
    guard let confidence, confidence.isFinite else { return nil }
    let clamped = min(max(confidence, 0), 1)
    return Int((clamped * 100).rounded())
  }

  public var body: some View {
    Group {
      if let onTap {
        Button(action: onTap) {
          badgeCapsule
        }
        .buttonStyle(.plain)
        .onHover { hovering in
          if reduceMotion {
            isHovered = hovering
          } else {
            withAnimation(.easeOut(duration: 0.14)) {
              isHovered = hovering
            }
          }
        }
      } else {
        badgeCapsule
      }
    }
    .help(resolvedTooltip)
    .accessibilityLabel(accessibilityText)
  }

  private var badgeCapsule: some View {
    let percent = Self.confidencePercent(from: confidence)
    let badgeHeight = compact ? Self.compactHeight : Self.standardHeight
    let effectiveMaxWidth =
      maxWidth ?? (compact ? Self.compactMaxLabelWidth : Self.standardMaxLabelWidth)
    let interactiveHover = isHovered && onTap != nil
    let fillOpacity =
      colorScheme == .dark
      ? (interactiveHover ? 0.24 : 0.17)
      : (interactiveHover ? 0.18 : 0.13)
    let strokeOpacity =
      colorScheme == .dark
      ? (interactiveHover ? 0.46 : 0.28)
      : (interactiveHover ? 0.38 : 0.22)

    return HStack(spacing: compact ? 3.5 : 4) {
      if !compact {
        Image(systemName: "sparkles")
          .font(.system(size: 8.5, weight: .semibold))
          .frame(width: 9, height: 9)
      }

      Image(systemName: tone.systemImage)
        .font(.system(size: compact ? 9.5 : 10, weight: .semibold))
        .frame(width: compact ? 10 : 11, height: compact ? 10 : 11)

      Text(label)
        .font(.system(size: compact ? 10.5 : 11, weight: .medium))
        .lineLimit(1)
        .truncationMode(.tail)
        .frame(maxWidth: effectiveMaxWidth, alignment: .leading)

      if let percent {
        Text("· \(percent)%")
          .font(.system(size: compact ? 10 : 10.5, weight: .semibold))
          .monospacedDigit()
          .lineLimit(1)
          .fixedSize(horizontal: true, vertical: false)
      }
    }
    .padding(.horizontal, compact ? 7 : 8.5)
    .frame(height: badgeHeight)
    .fixedSize(horizontal: true, vertical: false)
    .foregroundStyle(tone.tint)
    .background(tone.tint.opacity(fillOpacity), in: Capsule())
    .overlay {
      Capsule().strokeBorder(tone.tint.opacity(strokeOpacity), lineWidth: 0.6)
    }
    .contentShape(Capsule())
  }

  private var accessibilityText: String {
    if let percent = Self.confidencePercent(from: confidence) {
      return "\(label) · \(percent)%"
    }
    return label
  }

  private var resolvedTooltip: String {
    if let tooltip, !tooltip.isEmpty {
      return tooltip
    }
    return accessibilityText
  }
}
