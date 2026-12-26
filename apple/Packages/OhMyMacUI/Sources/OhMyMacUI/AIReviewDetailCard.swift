// 提供用于检查器、确认弹窗与列表行浮层的 AI 审核详情卡片及点击弹窗徽章组件。

import SwiftUI

/// 以半透明玻璃卡片形式展示单条 AI 审核结论、模型来源、摘要理由、建议操作及可选页脚按钮。
public struct AIReviewDetailCard: View {
  private static let cardPadding: CGFloat = 13  // 详情卡片内部统一边距
  private static let cardCornerRadius: CGFloat = 14  // 详情卡片圆角半径
  private static let actionRowCornerRadius: CGFloat = 9  // 建议操作高亮行圆角半径

  public let tone: AIVerdictTone
  public let verdictLabel: String
  public let confidence: Double?
  public let providerCaption: String?
  public let summary: String
  public let rationale: String
  public let suggestedAction: String?
  public let actionTitle: String?
  public let actionSystemImage: String?
  public let onAction: (() -> Void)?
  public let secondaryActionTitle: String?
  public let onSecondaryAction: (() -> Void)?
  public let refreshTooltip: String?
  public let isRefreshing: Bool
  public let onRefresh: (() -> Void)?
  public let dismissTooltip: String?
  public let onDismiss: (() -> Void)?
  public let isHighlighted: Bool
  public let elevatedBackdrop: Bool

  @Environment(\.colorScheme) private var colorScheme

  /// 初始化 AI 审核详情卡片的结论等级、文本内容、模型标识与可选交互回调。
  public init(
    tone: AIVerdictTone,
    verdictLabel: String,
    confidence: Double? = nil,
    providerCaption: String? = nil,
    summary: String,
    rationale: String,
    suggestedAction: String? = nil,
    actionTitle: String? = nil,
    actionSystemImage: String? = nil,
    onAction: (() -> Void)? = nil,
    secondaryActionTitle: String? = nil,
    onSecondaryAction: (() -> Void)? = nil,
    refreshTooltip: String? = nil,
    isRefreshing: Bool = false,
    onRefresh: (() -> Void)? = nil,
    dismissTooltip: String? = nil,
    onDismiss: (() -> Void)? = nil,
    isHighlighted: Bool = false,
    elevatedBackdrop: Bool = false
  ) {
    self.tone = tone
    self.verdictLabel = verdictLabel
    self.confidence = confidence
    self.providerCaption = providerCaption
    self.summary = summary
    self.rationale = rationale
    self.suggestedAction = suggestedAction
    self.actionTitle = actionTitle
    self.actionSystemImage = actionSystemImage
    self.onAction = onAction
    self.secondaryActionTitle = secondaryActionTitle
    self.onSecondaryAction = onSecondaryAction
    self.refreshTooltip = refreshTooltip
    self.isRefreshing = isRefreshing
    self.onRefresh = onRefresh
    self.dismissTooltip = dismissTooltip
    self.onDismiss = onDismiss
    self.isHighlighted = isHighlighted
    self.elevatedBackdrop = elevatedBackdrop
  }

  public var body: some View {
    GlassSurfaceCard(
      padding: Self.cardPadding,
      cornerRadius: Self.cardCornerRadius,
      tint: tone.tint,
      isHighlighted: isHighlighted,
      elevatedBackdrop: elevatedBackdrop
    ) {
      VStack(alignment: .leading, spacing: 10) {
        headerSection

        if !summary.isEmpty {
          TruncatedTooltipText(
            summary,
            font: .system(size: 13, weight: .semibold),
            color: OhMyMacTheme.ink,
            truncationMode: .tail
          )
          .frame(maxWidth: .infinity, alignment: .leading)
        }

        if !rationale.isEmpty {
          Text(rationale)
            .font(.system(size: 12))
            .foregroundStyle(OhMyMacTheme.detail)
            .fixedSize(horizontal: false, vertical: true)
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
        }

        if let suggestedAction, !suggestedAction.isEmpty {
          suggestedActionRow(suggestedAction)
        }

        if hasFooterActions {
          footerSection
        }
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
  }

  private var hasFooterActions: Bool {
    let hasPrimary = actionTitle != nil && !(actionTitle ?? "").isEmpty && onAction != nil
    let hasSecondary =
      secondaryActionTitle != nil && !(secondaryActionTitle ?? "").isEmpty
      && onSecondaryAction != nil
    return hasPrimary || hasSecondary
  }

  private var headerSection: some View {
    ViewThatFits(in: .horizontal) {
      HStack(spacing: 6) {
        AIReviewVerdictBadge(
          tone: tone,
          label: verdictLabel,
          confidence: confidence
        )
        if let providerCaption, !providerCaption.isEmpty {
          providerCaptionPill(providerCaption)
        }
        Spacer(minLength: 4)
        headerControlButtons
      }

      VStack(alignment: .leading, spacing: 6) {
        HStack(spacing: 6) {
          AIReviewVerdictBadge(
            tone: tone,
            label: verdictLabel,
            confidence: confidence
          )
          Spacer(minLength: 4)
          headerControlButtons
        }
        if let providerCaption, !providerCaption.isEmpty {
          providerCaptionPill(providerCaption)
        }
      }
    }
  }

  private var headerControlButtons: some View {
    HStack(spacing: 4) {
      if let onRefresh {
        compactIconButton(
          systemImage: "arrow.clockwise",
          tooltip: refreshTooltip,
          isSpinning: isRefreshing,
          action: onRefresh
        )
      }
      if let onDismiss {
        compactIconButton(
          systemImage: "xmark",
          tooltip: dismissTooltip,
          isSpinning: false,
          action: onDismiss
        )
      }
    }
    .fixedSize()
  }

  private var footerSection: some View {
    HStack(spacing: 8) {
      if let actionTitle, !actionTitle.isEmpty, let onAction {
        Button(action: onAction) {
          HStack(spacing: 5) {
            if let actionSystemImage, !actionSystemImage.isEmpty {
              Image(systemName: actionSystemImage)
                .font(.system(size: 11, weight: .semibold))
            }
            Text(actionTitle)
              .font(.system(size: 12, weight: .semibold))
              .lineLimit(1)
          }
          .foregroundStyle(tone.tint)
          .padding(.horizontal, 11)
          .frame(height: 28)
          .contentShape(Capsule())
          .ohMyMacGlassBubble(
            tint: tone.tint,
            isSelected: true,
            isInteractive: true,
            in: Capsule()
          )
        }
        .buttonStyle(.plain)
        .fixedSize()
      }

      if let secondaryActionTitle, !secondaryActionTitle.isEmpty, let onSecondaryAction {
        Button(secondaryActionTitle, action: onSecondaryAction)
          .buttonStyle(MacButtonStyle(.link))
          .fixedSize()
      }

      Spacer(minLength: 0)
    }
    .padding(.top, 2)
  }

  /// 渲染模型与服务商来源说明的轻量胶囊标签。
  private func providerCaptionPill(_ caption: String) -> some View {
    TruncatedTooltipText(
      caption,
      font: .system(size: 10.5, weight: .medium),
      color: OhMyMacTheme.detail,
      truncationMode: .tail
    )
    .padding(.horizontal, 7)
    .frame(height: 20)
    .background(
      Color.primary.opacity(colorScheme == .dark ? 0.085 : 0.055),
      in: Capsule()
    )
    .overlay {
      Capsule().strokeBorder(OhMyMacTheme.edge, lineWidth: 0.5)
    }
  }

  /// 渲染带语义着色背景与箭头图标的推荐处理动作提示行。
  private func suggestedActionRow(_ text: String) -> some View {
    let fillOpacity = colorScheme == .dark ? 0.14 : 0.085
    let strokeOpacity = colorScheme == .dark ? 0.30 : 0.22
    let shape = RoundedRectangle(cornerRadius: Self.actionRowCornerRadius, style: .continuous)

    return HStack(alignment: .top, spacing: 7) {
      Image(systemName: "arrow.right.circle.fill")
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(tone.tint)
        .padding(.top, 1)

      Text(text)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(OhMyMacTheme.ink)
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
    .padding(.horizontal, 9)
    .padding(.vertical, 7)
    .background(tone.tint.opacity(fillOpacity), in: shape)
    .overlay {
      shape.strokeBorder(tone.tint.opacity(strokeOpacity), lineWidth: 0.65)
    }
  }

  /// 渲染卡片右上角紧凑圆形刷新或关闭图标按钮。
  private func compactIconButton(
    systemImage: String,
    tooltip: String?,
    isSpinning: Bool,
    action: @escaping () -> Void
  ) -> some View {
    Button(action: action) {
      ZStack {
        if isSpinning {
          ProgressView()
            .progressViewStyle(.circular)
            .controlSize(.mini)
            .scaleEffect(0.72)
        } else {
          Image(systemName: systemImage)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(OhMyMacTheme.detail)
        }
      }
      .frame(width: 22, height: 22)
      .background(Color.primary.opacity(colorScheme == .dark ? 0.09 : 0.06), in: Circle())
      .contentShape(Circle())
    }
    .buttonStyle(.plain)
    .disabled(isSpinning)
    .help(tooltip ?? "")
    .accessibilityLabel(tooltip ?? systemImage)
  }
}

/// 将结论徽章与点击展开的详情卡片浮层合二为一的行级 AI 审核组件。
public struct AIReviewVerdictPopoverBadge: View {
  private static let defaultPopoverWidth: CGFloat = 340  // 详情浮层卡片默认宽度

  public let tone: AIVerdictTone
  public let verdictLabel: String
  public let confidence: Double?
  public let providerCaption: String?
  public let summary: String
  public let rationale: String
  public let suggestedAction: String?
  public let tooltip: String?
  public let compact: Bool
  public let maxWidth: CGFloat?
  public let popoverWidth: CGFloat
  public let arrowEdge: Edge
  public let actionTitle: String?
  public let actionSystemImage: String?
  public let closeOnAction: Bool
  public let onAction: (() -> Void)?
  public let secondaryActionTitle: String?
  public let onSecondaryAction: (() -> Void)?
  public let refreshTooltip: String?
  public let isRefreshing: Bool
  public let onRefresh: (() -> Void)?
  public let dismissTooltip: String?

  @State private var isPresented = false

  /// 初始化行级弹窗徽章的结论展示参数、浮层布局与可选操作回调。
  public init(
    tone: AIVerdictTone,
    verdictLabel: String,
    confidence: Double? = nil,
    providerCaption: String? = nil,
    summary: String,
    rationale: String,
    suggestedAction: String? = nil,
    tooltip: String? = nil,
    compact: Bool = false,
    maxWidth: CGFloat? = nil,
    popoverWidth: CGFloat = 340,
    arrowEdge: Edge = .bottom,
    actionTitle: String? = nil,
    actionSystemImage: String? = nil,
    closeOnAction: Bool = true,
    onAction: (() -> Void)? = nil,
    secondaryActionTitle: String? = nil,
    onSecondaryAction: (() -> Void)? = nil,
    refreshTooltip: String? = nil,
    isRefreshing: Bool = false,
    onRefresh: (() -> Void)? = nil,
    dismissTooltip: String? = nil
  ) {
    self.tone = tone
    self.verdictLabel = verdictLabel
    self.confidence = confidence
    self.providerCaption = providerCaption
    self.summary = summary
    self.rationale = rationale
    self.suggestedAction = suggestedAction
    self.tooltip = tooltip
    self.compact = compact
    self.maxWidth = maxWidth
    self.popoverWidth = popoverWidth > 0 ? popoverWidth : Self.defaultPopoverWidth
    self.arrowEdge = arrowEdge
    self.actionTitle = actionTitle
    self.actionSystemImage = actionSystemImage
    self.closeOnAction = closeOnAction
    self.onAction = onAction
    self.secondaryActionTitle = secondaryActionTitle
    self.onSecondaryAction = onSecondaryAction
    self.refreshTooltip = refreshTooltip
    self.isRefreshing = isRefreshing
    self.onRefresh = onRefresh
    self.dismissTooltip = dismissTooltip
  }

  public var body: some View {
    AIReviewVerdictBadge(
      tone: tone,
      label: verdictLabel,
      confidence: confidence,
      tooltip: resolvedHoverTooltip,
      compact: compact,
      maxWidth: maxWidth
    ) {
      isPresented.toggle()
    }
    .popover(isPresented: $isPresented, arrowEdge: arrowEdge) {
      AIReviewDetailCard(
        tone: tone,
        verdictLabel: verdictLabel,
        confidence: confidence,
        providerCaption: providerCaption,
        summary: summary,
        rationale: rationale,
        suggestedAction: suggestedAction,
        actionTitle: actionTitle,
        actionSystemImage: actionSystemImage,
        onAction: wrappedPrimaryAction,
        secondaryActionTitle: secondaryActionTitle,
        onSecondaryAction: wrappedSecondaryAction,
        refreshTooltip: refreshTooltip,
        isRefreshing: isRefreshing,
        onRefresh: onRefresh,
        dismissTooltip: dismissTooltip,
        onDismiss: { isPresented = false }
      )
      .frame(width: popoverWidth)
      .padding(10)
    }
  }

  private var resolvedHoverTooltip: String {
    if let tooltip, !tooltip.isEmpty {
      return tooltip
    }
    let parts = [summary, rationale].filter { !$0.isEmpty }
    return parts.isEmpty ? verdictLabel : parts.joined(separator: "\n")
  }

  private var wrappedPrimaryAction: (() -> Void)? {
    guard let onAction else { return nil }
    return {
      if closeOnAction {
        isPresented = false
      }
      onAction()
    }
  }

  private var wrappedSecondaryAction: (() -> Void)? {
    guard let onSecondaryAction else { return nil }
    return {
      if closeOnAction {
        isPresented = false
      }
      onSecondaryAction()
    }
  }
}
