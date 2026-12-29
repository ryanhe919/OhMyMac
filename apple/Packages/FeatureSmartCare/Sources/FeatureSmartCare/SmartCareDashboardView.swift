// 智能养护主工作区视图，呈现 Liquid Glass 健康总览、五维状态卡片、安全一键清理与评分因子。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载五合一智能养护扫描、安全一键清理及跨模块详情跳转的主视图。
public struct SmartCareDashboardView: View {
  @Bindable private var store: SmartCareStore
  private let onNavigateSection: (String) -> Void
  private let onOpenAssistant: () -> Void
  @State private var showAIUnconfiguredNotice = false
  @State private var pendingAIReviewCount = 0
  @Environment(\.macLayout) private var layout
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  /// 初始化智能养护工作区视图及导航与助手回调。
  public init(
    store: SmartCareStore,
    onNavigateSection: @escaping (String) -> Void,
    onOpenAssistant: @escaping () -> Void
  ) {
    self.store = store
    self.onNavigateSection = onNavigateSection
    self.onOpenAssistant = onOpenAssistant
  }

  public var body: some View {
    let reviewTargets =
      aiCoordinator != nil ? SmartCareAIReviewSupport.reviewTargets(from: store.report) : []
    VStack(spacing: 0) {
      toolbar
      OhMyMacScrollView {
        VStack(alignment: .leading, spacing: 18) {
          heroCard(reviewTargets: reviewTargets)
          if let aiCoordinator {
            SmartCareAIBatchBannerView(
              targets: reviewTargets,
              coordinator: aiCoordinator,
              configActions: aiConfigActions,
              pendingReviewCount: pendingAIReviewCount,
              showUnconfiguredNotice: $showAIUnconfiguredNotice,
              secondaryButtonTitle: L10n.tr("smartCare.action.openAssistant"),
              onSecondaryButton: onOpenAssistant
            )
          }
          if let error = store.lastError {
            errorBanner(error)
          }
          if let summary = store.lastExecutionSummary {
            executionBanner(summary)
          }
          dimensionsSection
          healthFactorsSection
        }
        .padding(.vertical, 6)
        .padding(.bottom, 16)
      }
    }
  }

  private var toolbar: some View {
    MacToolbar(L10n.tr("smartCare.title")) {
      FixedStatusPill(mode: statusPillMode)
      Spacer(minLength: 8)
      HStack(spacing: 8) {
        GlassBubbleButton(
          L10n.tr("smartCare.action.openAssistant"),
          systemImage: "sparkle",
          tint: Theme.caskViolet
        ) {
          onOpenAssistant()
        }

        if store.isScanning {
          GlassBubbleButton(
            L10n.tr("smartCare.action.cancel"),
            systemImage: "xmark.circle",
            tint: Theme.dangerCoral
          ) {
            store.cancelScan()
          }
        } else {
          GlassBubbleButton(
            store.report == nil
              ? L10n.tr("smartCare.action.scan") : L10n.tr("smartCare.action.rescan"),
            systemImage: "wand.and.stars",
            tint: Theme.accentBlue,
            isProminent: true,
            isDisabled: store.isExecutingSafeCleanup
          ) {
            Task {
              await store.runScan()
            }
          }
        }
      }
    }
  }

  /// 渲染智能养护顶部健康总览卡片与核心操作入口。
  private func heroCard(reviewTargets: [SmartCareAIReviewTarget]) -> some View {
    GlassSurfaceCard(
      padding: layout.narrow ? 16 : 20,
      cornerRadius: 20,
      tint: SmartCareFormatting.gradeTint(store.healthScore.grade),
      isHighlighted: true
    ) {
      VStack(alignment: .leading, spacing: 14) {
        HStack(alignment: .center, spacing: layout.narrow ? 16 : 22) {
          SmartCareHealthRingView(
            healthScore: store.healthScore,
            diameter: layout.narrow ? 94 : 108
          )

          VStack(alignment: .leading, spacing: 8) {
            Text(L10n.tr("smartCare.hero.title"))
              .font(.system(size: layout.narrow ? 17 : 19, weight: .semibold))
              .foregroundStyle(Theme.ink)
              .lineLimit(1)

            Text(
              store.healthScore.summary.isEmpty
                ? L10n.tr("smartCare.hero.subtitle")
                : store.healthScore.summary
            )
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
            .lineLimit(2)
            .fixedSize(horizontal: false, vertical: true)

            heroMetricsRow

            heroActionsRow(reviewTargets: reviewTargets)
          }
          Spacer(minLength: 0)
        }

        if store.isScanning, let progress = store.scanProgress {
          VStack(alignment: .leading, spacing: 5) {
            ProgressView(value: progress.fractionCompleted)
              .tint(Theme.accentBlue)
            Text(progress.message)
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.detail)
              .lineLimit(1)
              .truncationMode(.tail)
          }
        } else if store.isExecutingSafeCleanup, let status = store.executionStatusText {
          HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text(status)
              .font(.system(size: 12))
              .foregroundStyle(Theme.detail)
          }
        }
      }
    }
  }

  private var heroMetricsRow: some View {
    let totalReclaimable = store.report?.totalReclaimableBytes ?? 0
    let safeReclaimable = store.safeExecutableBytes
    let issueCount = Int(store.report?.totalIssueCount ?? 0)
    return HStack(spacing: layout.narrow ? 12 : 18) {
      heroMetricBadge(
        title: L10n.tr("smartCare.metric.reclaimable"),
        value: SmartCareFormatting.formatBytes(totalReclaimable),
        tint: Theme.accentBlue
      )
      heroMetricBadge(
        title: L10n.tr("smartCare.metric.safeReclaimable"),
        value: SmartCareFormatting.formatBytes(safeReclaimable),
        tint: Theme.safeEmerald
      )
      heroMetricBadge(
        title: L10n.tr("smartCare.metric.issues"),
        value: "\(issueCount)",
        tint: Theme.brewAmber
      )
    }
  }

  /// 渲染顶部卡片内的安全清理、AI 复核与智能助手操作按钮行。
  private func heroActionsRow(reviewTargets: [SmartCareAIReviewTarget]) -> some View {
    let safeCount = store.safeExecutableItems.count
    return HStack(spacing: 10) {
      if safeCount > 0 {
        Button {
          Task {
            _ = await store.executeSafeCleanup()
          }
        } label: {
          HStack(spacing: 6) {
            Image(systemName: "sparkles")
            Text(
              store.isExecutingSafeCleanup
                ? L10n.tr("smartCare.action.running")
                : L10n.tr("smartCare.action.runSafe", safeCount)
            )
          }
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(store.isScanning || store.isExecutingSafeCleanup)
      } else {
        Button {
          Task {
            await store.runScan()
          }
        } label: {
          HStack(spacing: 6) {
            Image(systemName: "wand.and.stars")
            Text(
              store.report == nil
                ? L10n.tr("smartCare.action.scan") : L10n.tr("smartCare.action.rescan")
            )
          }
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(store.isScanning || store.isExecutingSafeCleanup)
      }

      if let aiCoordinator, !reviewTargets.isEmpty {
        AIReviewActionButton(
          L10n.tr("ai.w2b.smartCare.reviewSkippedButton"),
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: aiCoordinator.isReviewing(domain: .smartCareSummary),
          isCompact: false,
          isDisabled: store.isScanning || store.isExecutingSafeCleanup
        ) {
          triggerSkippedItemsAIReview(targets: reviewTargets, coordinator: aiCoordinator)
        }
      }

      if !store.recommendations.isEmpty {
        Button {
          onOpenAssistant()
        } label: {
          Label(L10n.tr("smartCare.action.openAssistant"), systemImage: "sparkle")
        }
        .buttonStyle(MacButtonStyle(.secondary))
      }
    }
    .padding(.top, 2)
  }

  /// 对智能养护报告中跳过的待复核条目发起统一 AI 审核并在未配置时打开快捷配置。
  private func triggerSkippedItemsAIReview(
    targets: [SmartCareAIReviewTarget],
    coordinator: AIReviewCoordinator
  ) {
    guard !targets.isEmpty else { return }
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showAIUnconfiguredNotice = true
      }
      return
    }
    showAIUnconfiguredNotice = false
    pendingAIReviewCount = targets.count
    let inputs = targets.map(\.input)
    Task {
      await coordinator.review(domain: .smartCareSummary, items: inputs)
      pendingAIReviewCount = 0
    }
  }

  private var dimensionsSection: some View {
    let columnCount = layout.narrow ? 2 : 3
    let columns = Array(repeating: GridItem(.flexible(), spacing: 12), count: columnCount)
    return VStack(alignment: .leading, spacing: 10) {
      MacSectionTitle(L10n.tr("smartCare.cards.sectionTitle"))
      LazyVGrid(columns: columns, spacing: 12) {
        ForEach(store.displayCards) { card in
          SmartCareDimensionCardView(card: card) {
            onNavigateSection(card.targetSection)
          }
        }
      }
    }
  }

  private var healthFactorsSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack {
        MacSectionTitle(L10n.tr("smartCare.factors.sectionTitle"))
        Spacer()
        Button(L10n.tr("smartCare.factors.viewActivity")) {
          onNavigateSection("my_activity")
        }
        .buttonStyle(MacButtonStyle(.link))
      }

      MacGroup {
        ForEach(Array(store.healthScore.factors.enumerated()), id: \.element.id) { index, factor in
          if index > 0 {
            MacRule()
          }
          HealthScoreFactorRow(factor: factor)
        }
      }
    }
  }

  /// 渲染顶部卡片内的单个紧凑指标项。
  private func heroMetricBadge(title: String, value: String, tint: Color) -> some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(title)
        .font(.system(size: 10.5, weight: .medium))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      Text(value)
        .font(.system(size: 14.5, weight: .semibold, design: .rounded))
        .monospacedDigit()
        .foregroundStyle(tint)
        .lineLimit(1)
    }
  }

  /// 按清理终态区分成功、部分失败、全失败与全跳过渲染结果横幅与关闭按钮。
  private func executionBanner(_ summary: SmartCareExecutionSummary) -> some View {
    let presentation = executionBannerPresentation(for: summary)
    return GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: presentation.tint) {
      HStack(spacing: 10) {
        Image(systemName: presentation.symbol)
          .foregroundStyle(presentation.tint)
        Text(presentation.text)
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(Theme.ink)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.dismissExecutionSummary()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 解析清理执行摘要对应的横幅图标、强调色与提示文案。
  private func executionBannerPresentation(
    for summary: SmartCareExecutionSummary
  ) -> (symbol: String, tint: Color, text: String) {
    if summary.succeededCount == 0 && summary.failedCount == 0 && summary.alreadyGoneCount > 0 {
      return (
        "info.circle.fill",
        Theme.accentBlue,
        L10n.tr("sync.alreadyGone.only", Int64(summary.alreadyGoneCount))
      )
    }
    if summary.succeededCount == 0 && summary.failedCount > 0 {
      return (
        "xmark.octagon.fill",
        Theme.dangerCoral,
        L10n.tr("smartCare.exec.bannerAllFailed", summary.failedCount)
      )
    }
    if summary.succeededCount == 0 && summary.skippedUnsafeCount > 0 {
      return (
        "exclamationmark.shield.fill",
        Theme.brewAmber,
        L10n.tr("smartCare.exec.bannerAllSkipped", summary.skippedUnsafeCount)
      )
    }
    let alreadySuffix =
      summary.alreadyGoneCount > 0
      ? L10n.tr("sync.alreadyGone.suffix", Int64(summary.alreadyGoneCount)) : ""
    let base =
      L10n.tr(
        "smartCare.exec.bannerTitle",
        summary.succeededCount,
        SmartCareFormatting.formatBytes(summary.freedBytes)
      ) + alreadySuffix
    if summary.failedCount > 0 {
      return (
        "exclamationmark.triangle.fill",
        Theme.brewAmber,
        base + L10n.tr("smartCare.exec.bannerFailedSuffix", summary.failedCount)
      )
    }
    return ("checkmark.circle.fill", Theme.safeEmerald, base)
  }

  /// 渲染扫描或操作错误提示卡片。
  private func errorBanner(_ message: String) -> some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.dangerCoral) {
      HStack(spacing: 10) {
        Image(systemName: "exclamationmark.triangle.fill")
          .foregroundStyle(Theme.dangerCoral)
        Text(message)
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.ink)
          .lineLimit(2)
        Spacer()
      }
    }
  }

  private var statusPillMode: FixedStatusPill.Mode {
    if store.isScanning {
      return .busy(
        message: store.scanProgress?.message ?? L10n.tr("smartCare.status.scanning"),
        fraction: store.scanProgress?.fractionCompleted ?? 0.15
      )
    }
    if store.isExecutingSafeCleanup {
      return .busy(
        message: store.executionStatusText ?? L10n.tr("smartCare.action.running"),
        fraction: 0.5
      )
    }
    if let err = store.lastError {
      return .error(message: err)
    }
    if let report = store.report {
      return .idle(
        text: L10n.tr(
          "smartCare.status.scanned",
          Int(store.healthScore.score),
          SmartCareFormatting.formatBytes(report.totalReclaimableBytes)
        ),
        tint: SmartCareFormatting.gradeTint(store.healthScore.grade)
      )
    }
    return .idle(text: L10n.tr("smartCare.status.idle"), tint: Theme.accentBlue)
  }
}
