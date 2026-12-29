// 智能助手侧滑建议抽屉视图，按优先级展示基于真实扫描发现的可执行养护建议。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示按优先级排序的智能养护建议并支持一键跳转对应工作区的侧边抽屉视图。
public struct AssistantDrawerView: View {
  @Bindable private var store: SmartCareStore
  private let onNavigateSection: (String) -> Void
  private let onClose: () -> Void
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  /// 初始化智能助手抽屉视图及导航和关闭回调。
  public init(
    store: SmartCareStore,
    onNavigateSection: @escaping (String) -> Void,
    onClose: @escaping () -> Void
  ) {
    self.store = store
    self.onNavigateSection = onNavigateSection
    self.onClose = onClose
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      header
      MacRule()
      OhMyMacScrollView {
        VStack(alignment: .leading, spacing: 12) {
          healthSummaryStrip
          if let aiCoordinator {
            AssistantAIReviewSection(
              report: store.report,
              coordinator: aiCoordinator,
              configActions: aiConfigActions,
              onNavigateSection: onNavigateSection,
              onClose: onClose
            )
          }
          if store.recommendations.isEmpty {
            emptyState
          } else {
            ForEach(store.recommendations) { rec in
              recommendationCard(rec)
            }
          }
        }
        .padding(16)
      }
    }
    .frame(width: 344)
    .frame(maxHeight: .infinity)
    .background {
      let shape = RoundedRectangle(cornerRadius: 20, style: .continuous)
      if reduceTransparency {
        shape.fill(Theme.panel)
      } else {
        ZStack {
          shape.fill(.regularMaterial)
          shape.fill(Theme.panel.opacity(colorScheme == .dark ? 0.90 : 0.94))
        }
      }
    }
    .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
    .overlay {
      RoundedRectangle(cornerRadius: 20, style: .continuous)
        .strokeBorder(Theme.edge, lineWidth: 1)
    }
    .shadow(color: .black.opacity(0.26), radius: 22, y: 8)
  }

  private var header: some View {
    HStack(spacing: 10) {
      ZStack {
        Circle()
          .fill(Theme.caskViolet.opacity(0.16))
          .frame(width: 30, height: 30)
        Image(systemName: "sparkle")
          .font(.system(size: 13.5, weight: .semibold))
          .foregroundStyle(Theme.caskViolet)
      }
      VStack(alignment: .leading, spacing: 1) {
        Text(L10n.tr("assistant.title"))
          .font(.system(size: 14.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("assistant.subtitle"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
      }
      Spacer(minLength: 4)
      MacIconButton(L10n.tr("assistant.action.rescan"), symbol: "arrow.clockwise", style: .quiet) {
        Task {
          await store.runScan()
        }
      }
      .disabled(store.isScanning || store.isExecutingSafeCleanup)
      MacIconButton(L10n.tr("common.close"), symbol: "xmark", style: .close) {
        onClose()
      }
    }
    .padding(.horizontal, 16)
    .padding(.vertical, 14)
  }

  private var healthSummaryStrip: some View {
    GlassSurfaceCard(
      padding: 12,
      cornerRadius: 14,
      tint: SmartCareFormatting.gradeTint(store.healthScore.grade)
    ) {
      HStack(spacing: 12) {
        SmartCareHealthRingView(healthScore: store.healthScore, diameter: 58)
        VStack(alignment: .leading, spacing: 3) {
          Text(
            "\(L10n.tr("smartCare.score.label")) · \(store.healthScore.grade.displayName)"
          )
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
          Text(
            store.healthScore.summary.isEmpty
              ? L10n.tr("smartCare.prescan.hint") : store.healthScore.summary
          )
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .lineLimit(3)
        }
        Spacer(minLength: 0)
      }
    }
  }

  private var emptyState: some View {
    GlassSurfaceCard(padding: 18, cornerRadius: 16) {
      VStack(spacing: 8) {
        Image(systemName: "checkmark.seal")
          .font(.system(size: 26, weight: .light))
          .foregroundStyle(Theme.safeEmerald)
        Text(L10n.tr("assistant.empty.title"))
          .font(.system(size: 13.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("assistant.empty.subtitle"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .multilineTextAlignment(.center)
      }
      .frame(maxWidth: .infinity)
    }
  }

  /// 渲染单条带优先级徽章与跳转按钮的建议卡片。
  private func recommendationCard(_ rec: SmartCareRecommendation) -> some View {
    let tint = SmartCareFormatting.priorityTint(rec.priority)
    return GlassSurfaceCard(padding: 13, cornerRadius: 14, tint: tint) {
      VStack(alignment: .leading, spacing: 8) {
        HStack(spacing: 6) {
          StatusBadge(rec.priority.displayName, tint: tint)
          Spacer()
          Button {
            onNavigateSection(rec.targetSection)
            onClose()
          } label: {
            HStack(spacing: 3) {
              Text(L10n.tr("assistant.action.go"))
              Image(systemName: "arrow.right")
                .font(.system(size: 10, weight: .semibold))
            }
          }
          .buttonStyle(MacButtonStyle(.link))
        }

        Text(rec.title)
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(rec.detail)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }
}
