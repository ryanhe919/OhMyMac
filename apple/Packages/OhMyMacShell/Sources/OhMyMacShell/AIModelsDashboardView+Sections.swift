// AI 模型配置中心的隐私边界策略卡与最近复核会话历史分区扩展视图。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension AIModelsDashboardView {
  private static let batchSizePresets: [Int] = [5, 8, 10, 12, 15, 20, 25]  // 单批审核条目上限可选档位
  private static let maxVisibleSessions = 12  // 页面默认展示的最近复核会话最大条数

  var privacyPolicySection: some View {
    VStack(alignment: .leading, spacing: 8) {
      MacSectionTitle(L10n.tr("ai.shell.privacyPolicySectionTitle"))

      MacGroup {
        VStack(alignment: .leading, spacing: 0) {
          policyNoticeRow(
            icon: "lock.shield.fill",
            tint: Theme.safeEmerald,
            text: AIReviewLabels.privacyMetadataOnlyNotice
          )
          MacRule()
          policyNoticeRow(
            icon: "exclamationmark.shield.fill",
            tint: Theme.brewAmber,
            text: AIReviewLabels.safetyAdvisoryNotice
          )
          MacRule()
          thumbnailOptInRow
          MacRule()
          languageModeRow
          MacRule()
          batchSizeRow
        }
      }
    }
  }

  var recentSessionsSection: some View {
    let visibleSessions = Array(coordinator.recentSessions.prefix(Self.maxVisibleSessions))
    let canClear = !coordinator.verdictsByKey.isEmpty || !coordinator.recentSessions.isEmpty
    return VStack(alignment: .leading, spacing: 8) {
      HStack {
        MacSectionTitle(AIReviewLabels.recentSessionsTitle)
        Spacer()
        Button(AIReviewLabels.clearVerdictsButton) {
          coordinator.clearVerdicts()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(!canClear)
      }

      MacGroup {
        if visibleSessions.isEmpty {
          HStack(spacing: 10) {
            Image(systemName: "sparkles")
              .font(.system(size: 14, weight: .semibold))
              .foregroundStyle(Theme.detail)
            Text(AIReviewLabels.noRecentSessionsMessage)
              .font(.system(size: 12))
              .foregroundStyle(Theme.detail)
              .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
          }
          .padding(.vertical, 16)
        } else {
          VStack(spacing: 0) {
            ForEach(visibleSessions) { session in
              if session.id != visibleSessions.first?.id {
                MacRule()
              }
              sessionRow(session)
            }
          }
        }
      }
    }
  }

  private var thumbnailOptInRow: some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(AIReviewLabels.allowThumbnailsLabel)
          .fontWeight(.medium)
          .foregroundStyle(Theme.ink)
        Text(AIReviewLabels.privacyThumbnailOptInNotice)
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Toggle(
        AIReviewLabels.allowThumbnailsLabel,
        isOn: Binding(
          get: { coordinator.config.allowSimilarImageThumbnails },
          set: { enabled in
            coordinator.updateConfig { $0.allowSimilarImageThumbnails = enabled }
          }
        )
      )
      .labelsHidden()
      .toggleStyle(.switch)
    }
    .padding(.vertical, 10)
  }

  private var languageModeRow: some View {
    HStack(spacing: 12) {
      Text(AIReviewLabels.languageModeLabel)
        .fontWeight(.medium)
        .foregroundStyle(Theme.ink)
      Spacer(minLength: 8)
      Picker(
        AIReviewLabels.languageModeLabel,
        selection: Binding(
          get: { coordinator.config.responseLanguageMode },
          set: { mode in
            coordinator.updateConfig { $0.responseLanguageMode = mode }
          }
        )
      ) {
        ForEach(AIResponseLanguageMode.allCases) { mode in
          Text(mode.displayName).tag(mode)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 170)
    }
    .padding(.vertical, 9)
  }

  private var batchSizeRow: some View {
    let current = coordinator.config.maxBatchSize
    let options =
      Self.batchSizePresets.contains(current)
      ? Self.batchSizePresets : (Self.batchSizePresets + [current]).sorted()
    return HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("ai.shell.batchSizeLabel"))
          .fontWeight(.medium)
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("ai.shell.batchSizeHint"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Picker(
        L10n.tr("ai.shell.batchSizeLabel"),
        selection: Binding(
          get: { coordinator.config.maxBatchSize },
          set: { count in
            coordinator.updateConfig { $0.maxBatchSize = count }
          }
        )
      ) {
        ForEach(options, id: \.self) { count in
          Text(L10n.tr("ai.shell.batchSizeUnit", Int64(count))).tag(count)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 120)
    }
    .padding(.vertical, 9)
  }

  /// 渲染隐私承诺或只读安全提醒的单条说明行。
  private func policyNoticeRow(icon: String, tint: Color, text: String) -> some View {
    HStack(alignment: .top, spacing: 10) {
      Image(systemName: icon)
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(tint)
        .padding(.top, 1)
      Text(text)
        .font(.system(size: 12))
        .foregroundStyle(Theme.ink)
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 0)
    }
    .padding(.vertical, 10)
  }

  /// 渲染单条历史 AI 复核会话记录的域标签、结论计数分布与摘要信息。
  private func sessionRow(_ session: AIReviewSessionRecord) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack(spacing: 8) {
        StatusBadge(session.domain.displayName, tint: Theme.storeIndigo, maxWidth: 180)
        Text(L10n.tr("ai.shell.sessionItemCount", Int64(session.itemCount)))
          .font(.system(size: 11.5, weight: .medium))
          .foregroundStyle(Theme.detail)
        Text("· \(session.provider.displayName) · \(session.modelID)")
          .font(.system(size: 11, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.middle)
        Spacer(minLength: 6)
        Text(formattedEpoch(session.reviewedAtEpochSecs))
          .font(.system(size: 11, design: .monospaced))
          .foregroundStyle(Theme.detail)
      }

      HStack(spacing: 6) {
        sessionVerdictPill(
          count: session.safeCount,
          kind: .safeToProceed,
          tone: .safe
        )
        sessionVerdictPill(
          count: session.cautionCount,
          kind: .reviewCarefully,
          tone: .caution
        )
        sessionVerdictPill(
          count: session.keepCount,
          kind: .recommendKeep,
          tone: .keep
        )
        sessionVerdictPill(
          count: session.suspiciousCount,
          kind: .suspicious,
          tone: .suspicious
        )
      }

      if let summary = session.summary, !summary.isEmpty {
        TruncatedTooltipText(
          summary,
          font: .system(size: 11.5),
          color: Theme.detail,
          truncationMode: .tail
        )
      }
    }
    .padding(.vertical, 10)
  }

  /// 在计数大于零时渲染单个审阅结论等级的语义计数胶囊。
  @ViewBuilder
  private func sessionVerdictPill(
    count: Int,
    kind: AIReviewVerdictKind,
    tone: AIVerdictTone
  ) -> some View {
    if count > 0 {
      StatusBadge(
        "\(kind.shortBadgeLabel) \(count)",
        systemImage: tone.systemImage,
        tint: tone.tint,
        maxWidth: 110
      )
    }
  }
}
