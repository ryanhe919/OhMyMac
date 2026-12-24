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
  @Environment(\.macLayout) private var layout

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
    VStack(spacing: 0) {
      toolbar
      OhMyMacScrollView {
        VStack(alignment: .leading, spacing: 18) {
          heroCard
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

  private var heroCard: some View {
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

            heroActionsRow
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

  private var heroActionsRow: some View {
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
          healthFactorRow(factor)
        }
      }
    }
  }

  /// 渲染单条健康评分影响因子与带符号分值胶囊。
  private func healthFactorRow(_ factor: HealthScoreFactor) -> some View {
    let tint: Color =
      factor.impact == 0
      ? Theme.safeEmerald
      : (factor.impact <= -15 ? Theme.dangerCoral : Theme.brewAmber)
    let impactLabel = factor.impact == 0 ? "0" : "\(factor.impact)"
    return HStack(spacing: 10) {
      VStack(alignment: .leading, spacing: 2) {
        Text(factor.title)
          .font(.system(size: 13, weight: .medium))
          .foregroundStyle(Theme.ink)
        Text(factor.detail)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .lineLimit(2)
      }
      Spacer(minLength: 8)
      Text(impactLabel)
        .font(.system(size: 11.5, weight: .semibold, design: .rounded))
        .monospacedDigit()
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(tint.opacity(0.14), in: Capsule())
    }
    .padding(.vertical, 9)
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

  /// 渲染安全一键清理完成后的结果横幅与关闭按钮。
  private func executionBanner(_ summary: SmartCareExecutionSummary) -> some View {
    let base = L10n.tr(
      "smartCare.exec.bannerTitle",
      summary.succeededCount,
      SmartCareFormatting.formatBytes(summary.freedBytes)
    )
    let text =
      summary.failedCount > 0
      ? base + L10n.tr("smartCare.exec.bannerFailedSuffix", summary.failedCount)
      : base
    return GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.safeEmerald) {
      HStack(spacing: 10) {
        Image(systemName: "checkmark.circle.fill")
          .foregroundStyle(Theme.safeEmerald)
        Text(text)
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
          Int(report.healthScore.score),
          SmartCareFormatting.formatBytes(report.totalReclaimableBytes)
        ),
        tint: SmartCareFormatting.gradeTint(report.healthScore.grade)
      )
    }
    return .idle(text: L10n.tr("smartCare.status.idle"), tint: Theme.accentBlue)
  }
}
