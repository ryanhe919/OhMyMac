// 渲染智能养护五维体检总览中的单张维度状态卡片视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示单个智能养护维度的实时状态、可释放指标与详情跳转入口的玻璃卡片。
public struct SmartCareDimensionCardView: View {
  private let card: SmartCareCard
  private let onReview: () -> Void
  @State private var isHovered = false

  /// 初始化智能养护单维度卡片视图与查看详情回调。
  public init(card: SmartCareCard, onReview: @escaping () -> Void) {
    self.card = card
    self.onReview = onReview
  }

  private var dimensionTint: Color {
    SmartCareFormatting.dimensionTint(card.dimension)
  }

  private var statusTint: Color {
    SmartCareFormatting.statusTint(card.status)
  }

  private var canReviewTarget: Bool {
    card.targetSection != "smart_care"
  }

  public var body: some View {
    GlassSurfaceCard(
      padding: 14,
      cornerRadius: 16,
      tint: card.status == .actionable ? dimensionTint : nil,
      isHighlighted: isHovered && card.status == .actionable
    ) {
      VStack(alignment: .leading, spacing: 10) {
        HStack(alignment: .center, spacing: 8) {
          ZStack {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
              .fill(dimensionTint.opacity(0.14))
              .frame(width: 30, height: 30)
            Image(systemName: card.dimension.systemImage)
              .font(.system(size: 14, weight: .semibold))
              .foregroundStyle(dimensionTint)
          }

          VStack(alignment: .leading, spacing: 1) {
            Text(card.dimension.displayName)
              .font(.system(size: 13.5, weight: .semibold))
              .foregroundStyle(Theme.ink)
              .lineLimit(1)
            Text(issueCountSubtitle)
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
              .lineLimit(1)
          }

          Spacer(minLength: 4)
          StatusBadge(card.status.displayName, tint: statusTint)
        }

        Text(card.headline)
          .font(.system(size: 16, weight: .semibold, design: .rounded))
          .monospacedDigit()
          .foregroundStyle(Theme.ink)
          .lineLimit(1)
          .truncationMode(.tail)
          .help(card.headline)

        Text(card.detail)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .lineLimit(2)
          .fixedSize(horizontal: false, vertical: true)
          .help(card.detail)

        if card.safeItemCount > 0 {
          Text(
            L10n.tr(
              "smartCare.card.safeHint",
              Int(card.safeItemCount),
              SmartCareFormatting.formatBytes(card.safeReclaimableBytes)
            )
          )
          .font(.system(size: 10.5, weight: .medium))
          .foregroundStyle(Theme.safeEmerald)
          .lineLimit(1)
          .truncationMode(.tail)
        }

        Spacer(minLength: 0)

        HStack {
          Spacer()
          if canReviewTarget {
            Button {
              onReview()
            } label: {
              HStack(spacing: 4) {
                Text(L10n.tr("smartCare.action.review"))
                Image(systemName: "chevron.right")
                  .font(.system(size: 10, weight: .semibold))
              }
            }
            .buttonStyle(MacButtonStyle(.link))
          }
        }
      }
      .frame(maxWidth: .infinity, minHeight: 142, alignment: .topLeading)
    }
    .onHover { hovering in
      isHovered = hovering
    }
  }

  private var issueCountSubtitle: String {
    if card.issueCount > 0 {
      return L10n.tr("smartCare.card.issuesCount", Int(card.issueCount))
    }
    return card.status == .clean ? L10n.tr("smartCare.card.noIssues") : card.status.displayName
  }
}
