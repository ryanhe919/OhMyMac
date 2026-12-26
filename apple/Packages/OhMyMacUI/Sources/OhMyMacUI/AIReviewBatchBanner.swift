// 提供挂载于列表上方的 AI 批量审核状态、统计分布与快捷操作横幅组件。

import SwiftUI

/// 展示 AI 批量审核进行中、结果统计分布或错误状态的水平玻璃质感摘要横幅。
public struct AIReviewBatchBanner: View {
  private static let bannerPadding: CGFloat = 12  // 横幅容器统一内边距
  private static let bannerCornerRadius: CGFloat = 14  // 横幅容器圆角半径
  private static let iconBoxSide: CGFloat = 28  // 左侧状态图标底框边长

  /// 表示横幅内单个审核结论统计胶囊的展示条目。
  private struct CountPillItem: Identifiable {
    let id: AIVerdictTone
    let count: Int
    let label: String?
  }

  public let safeCount: Int
  public let cautionCount: Int
  public let keepCount: Int
  public let suspiciousCount: Int
  public let uncertainCount: Int
  public let safeLabel: String?
  public let cautionLabel: String?
  public let keepLabel: String?
  public let suspiciousLabel: String?
  public let uncertainLabel: String?
  public let providerCaption: String?
  public let batchSummary: String?
  public let errorMessage: String?
  public let isReviewing: Bool
  public let progressText: String?
  public let applySafeTitle: String?
  public let onApplySafe: (() -> Void)?
  public let secondaryActionTitle: String?
  public let secondaryActionSystemImage: String?
  public let onSecondaryAction: (() -> Void)?
  public let clearTitle: String?
  public let clearTooltip: String?
  public let onClear: (() -> Void)?

  @Environment(\.colorScheme) private var colorScheme

  /// 初始化 AI 批量审核横幅的各级别计数、文案标签、进度错误状态与右侧快捷操作回调。
  public init(
    safeCount: Int = 0,
    cautionCount: Int = 0,
    keepCount: Int = 0,
    suspiciousCount: Int = 0,
    uncertainCount: Int = 0,
    safeLabel: String? = nil,
    cautionLabel: String? = nil,
    keepLabel: String? = nil,
    suspiciousLabel: String? = nil,
    uncertainLabel: String? = nil,
    providerCaption: String? = nil,
    batchSummary: String? = nil,
    errorMessage: String? = nil,
    isReviewing: Bool = false,
    progressText: String? = nil,
    applySafeTitle: String? = nil,
    onApplySafe: (() -> Void)? = nil,
    secondaryActionTitle: String? = nil,
    secondaryActionSystemImage: String? = nil,
    onSecondaryAction: (() -> Void)? = nil,
    clearTitle: String? = nil,
    clearTooltip: String? = nil,
    onClear: (() -> Void)? = nil
  ) {
    self.safeCount = max(safeCount, 0)
    self.cautionCount = max(cautionCount, 0)
    self.keepCount = max(keepCount, 0)
    self.suspiciousCount = max(suspiciousCount, 0)
    self.uncertainCount = max(uncertainCount, 0)
    self.safeLabel = safeLabel
    self.cautionLabel = cautionLabel
    self.keepLabel = keepLabel
    self.suspiciousLabel = suspiciousLabel
    self.uncertainLabel = uncertainLabel
    self.providerCaption = providerCaption
    self.batchSummary = batchSummary
    self.errorMessage = errorMessage
    self.isReviewing = isReviewing
    self.progressText = progressText
    self.applySafeTitle = applySafeTitle
    self.onApplySafe = onApplySafe
    self.secondaryActionTitle = secondaryActionTitle
    self.secondaryActionSystemImage = secondaryActionSystemImage
    self.onSecondaryAction = onSecondaryAction
    self.clearTitle = clearTitle
    self.clearTooltip = clearTooltip
    self.onClear = onClear
  }

  public var body: some View {
    GlassSurfaceCard(
      padding: Self.bannerPadding,
      cornerRadius: Self.bannerCornerRadius,
      tint: bannerTint,
      isHighlighted: hasError || isReviewing
    ) {
      HStack(alignment: .center, spacing: 11) {
        leadingStatusIcon
        summaryContentColumn
        if hasTrailingActions {
          trailingActionsRow
        }
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
  }

  private var hasError: Bool {
    guard let errorMessage else { return false }
    return !errorMessage.isEmpty
  }

  private var hasTrailingActions: Bool {
    let hasApply = applySafeTitle != nil && !(applySafeTitle ?? "").isEmpty && onApplySafe != nil
    let hasSecondary =
      secondaryActionTitle != nil && !(secondaryActionTitle ?? "").isEmpty
      && onSecondaryAction != nil
    return hasApply || hasSecondary || onClear != nil
  }

  private var countPillItems: [CountPillItem] {
    [
      CountPillItem(id: .safe, count: safeCount, label: safeLabel),
      CountPillItem(id: .caution, count: cautionCount, label: cautionLabel),
      CountPillItem(id: .keep, count: keepCount, label: keepLabel),
      CountPillItem(id: .suspicious, count: suspiciousCount, label: suspiciousLabel),
      CountPillItem(id: .uncertain, count: uncertainCount, label: uncertainLabel),
    ]
    .filter { $0.count > 0 }
  }

  private var bannerTint: Color {
    if hasError {
      return OhMyMacTheme.dangerCoral
    }
    if isReviewing {
      return OhMyMacTheme.storeIndigo
    }
    if suspiciousCount > 0 {
      return OhMyMacTheme.dangerCoral
    }
    if cautionCount > 0 {
      return OhMyMacTheme.brewAmber
    }
    if safeCount > 0 {
      return OhMyMacTheme.safeEmerald
    }
    return OhMyMacTheme.storeIndigo
  }

  private var leadingStatusIcon: some View {
    ZStack {
      if isReviewing {
        ProgressView()
          .progressViewStyle(.circular)
          .controlSize(.small)
          .scaleEffect(0.76)
          .tint(bannerTint)
      } else {
        Image(systemName: hasError ? "exclamationmark.triangle.fill" : "sparkles")
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(bannerTint)
      }
    }
    .frame(width: Self.iconBoxSide, height: Self.iconBoxSide)
    .background(
      bannerTint.opacity(colorScheme == .dark ? 0.19 : 0.13),
      in: RoundedRectangle(cornerRadius: 8, style: .continuous)
    )
  }

  private var summaryContentColumn: some View {
    VStack(alignment: .leading, spacing: 5) {
      if isReviewing, let progressText, !progressText.isEmpty {
        TruncatedTooltipText(
          progressText,
          font: .system(size: 12.5, weight: .semibold),
          color: OhMyMacTheme.ink,
          truncationMode: .tail
        )
      } else if hasError, let errorMessage {
        TruncatedTooltipText(
          errorMessage,
          font: .system(size: 12.5, weight: .medium),
          color: OhMyMacTheme.dangerCoral,
          truncationMode: .tail
        )
      }

      if !countPillItems.isEmpty || (providerCaption != nil && !(providerCaption ?? "").isEmpty) {
        HStack(spacing: 6) {
          ForEach(countPillItems) { item in
            countPill(item)
          }
          if let providerCaption, !providerCaption.isEmpty {
            providerPill(providerCaption)
          }
        }
      }

      if !hasError, let batchSummary, !batchSummary.isEmpty {
        TruncatedTooltipText(
          batchSummary,
          font: .system(size: 11.5),
          color: OhMyMacTheme.detail,
          truncationMode: .tail
        )
      }
    }
    .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
  }

  private var trailingActionsRow: some View {
    HStack(spacing: 7) {
      if let applySafeTitle, !applySafeTitle.isEmpty, let onApplySafe {
        applySafeButton(title: applySafeTitle, action: onApplySafe)
      }

      if let secondaryActionTitle, !secondaryActionTitle.isEmpty, let onSecondaryAction {
        secondaryButton(title: secondaryActionTitle, action: onSecondaryAction)
      }

      if let onClear {
        clearButton(action: onClear)
      }
    }
    .fixedSize()
  }

  /// 渲染单个结论等级对应的计数胶囊视图。
  private func countPill(_ item: CountPillItem) -> some View {
    let text = pillDisplayText(item)
    return HStack(spacing: 3.5) {
      Image(systemName: item.id.systemImage)
        .font(.system(size: 9.5, weight: .semibold))
      Text(text)
        .font(.system(size: 10.5, weight: .semibold))
        .monospacedDigit()
        .lineLimit(1)
    }
    .foregroundStyle(item.id.tint)
    .padding(.horizontal, 7)
    .frame(height: 20)
    .fixedSize(horizontal: true, vertical: false)
    .background(
      item.id.tint.opacity(colorScheme == .dark ? 0.18 : 0.13),
      in: Capsule()
    )
    .overlay {
      Capsule().strokeBorder(
        item.id.tint.opacity(colorScheme == .dark ? 0.30 : 0.22),
        lineWidth: 0.55
      )
    }
    .help(text)
  }

  /// 组合计数胶囊内的可选标签与数字展示文案。
  private func pillDisplayText(_ item: CountPillItem) -> String {
    if let label = item.label, !label.isEmpty {
      return "\(label) \(item.count)"
    }
    return "\(item.count)"
  }

  /// 渲染横幅内可选的模型与服务商来源胶囊。
  private func providerPill(_ caption: String) -> some View {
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

  /// 渲染仅在安全项计数大于零且非审核中时启用的主操作胶囊按钮。
  private func applySafeButton(title: String, action: @escaping () -> Void) -> some View {
    let isEnabled = safeCount > 0 && !isReviewing
    return Button(action: action) {
      HStack(spacing: 5) {
        Image(systemName: "checkmark.circle.fill")
          .font(.system(size: 11, weight: .semibold))
        Text(title)
          .font(.system(size: 12, weight: .semibold))
          .lineLimit(1)
      }
      .foregroundStyle(OhMyMacTheme.safeEmerald)
      .padding(.horizontal, 10)
      .frame(height: 28)
      .contentShape(Capsule())
      .ohMyMacGlassBubble(
        tint: OhMyMacTheme.safeEmerald,
        isSelected: isEnabled,
        isInteractive: isEnabled,
        in: Capsule()
      )
      .opacity(isEnabled ? 1.0 : 0.48)
    }
    .buttonStyle(.plain)
    .disabled(!isEnabled)
    .help(title)
  }

  /// 渲染右侧可选的配置模型或次级辅助按钮。
  private func secondaryButton(title: String, action: @escaping () -> Void) -> some View {
    Button(action: action) {
      HStack(spacing: 4.5) {
        if let secondaryActionSystemImage, !secondaryActionSystemImage.isEmpty {
          Image(systemName: secondaryActionSystemImage)
            .font(.system(size: 11, weight: .semibold))
        }
        Text(title)
          .font(.system(size: 12, weight: .medium))
          .lineLimit(1)
      }
      .foregroundStyle(OhMyMacTheme.ink)
      .padding(.horizontal, 10)
      .frame(height: 28)
      .contentShape(Capsule())
      .ohMyMacGlassBubble(
        isSelected: false,
        isInteractive: true,
        in: Capsule()
      )
    }
    .buttonStyle(.plain)
    .help(title)
  }

  /// 渲染右侧清除或收起横幅按钮，支持纯图标或带文案两种样式。
  private func clearButton(action: @escaping () -> Void) -> some View {
    let hasClearText = !(clearTitle ?? "").isEmpty
    let resolvedHelp = clearTooltip ?? clearTitle ?? ""
    return Button(action: action) {
      HStack(spacing: 4) {
        Image(systemName: "xmark")
          .font(.system(size: 10, weight: .semibold))
        if hasClearText, let clearTitle {
          Text(clearTitle)
            .font(.system(size: 11.5, weight: .medium))
            .lineLimit(1)
        }
      }
      .foregroundStyle(OhMyMacTheme.detail)
      .padding(.horizontal, hasClearText ? 9 : 0)
      .frame(width: hasClearText ? nil : 26, height: 26)
      .background(
        Color.primary.opacity(colorScheme == .dark ? 0.085 : 0.055),
        in: Capsule()
      )
      .contentShape(Capsule())
    }
    .buttonStyle(.plain)
    .help(resolvedHelp)
    .accessibilityLabel(resolvedHelp.isEmpty ? "xmark" : resolvedHelp)
  }
}
