// 软件检查器的客观代码签名、Team ID、Apple 公证状态与旧架构展示模块。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension SoftwareInspector {
  var architectureDisplayText: String {
    if item.isLegacy32Bit {
      return L10n.tr("inspector.arch.legacy32Bit")
    }
    #if arch(arm64)
      if item.architecture == .intel {
        return L10n.tr("inspector.arch.intelRosetta")
      }
    #endif
    return item.architecture == .unknown
      ? L10n.tr("common.unknown")
      : item.architecture.displayName
  }

  var architectureHighlightColor: Color? {
    if item.isLegacy32Bit {
      return Theme.dangerCoral
    }
    #if arch(arm64)
      if item.architecture == .intel {
        return Theme.brewAmber
      }
    #endif
    return nil
  }

  @ViewBuilder
  var securityMetadataSection: some View {
    if item.isAppBundleCandidate {
      VStack(alignment: .leading, spacing: 7) {
        HStack(spacing: 6) {
          Label(L10n.tr("inspector.security.section"), systemImage: "checkmark.shield")
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Spacer()
          if isEnrichingSecurity && item.codeSignStatus == .unknown {
            HStack(spacing: 4) {
              ProgressView().controlSize(.mini)
              Text(L10n.tr("inspector.security.checking"))
                .font(.system(size: 10.5))
                .foregroundStyle(Theme.detail)
            }
          } else if let aiCoordinator {
            let hasVerdict = aiCoordinator.verdict(for: item.id, in: .softwareSecurity) != nil
            AIReviewActionButton(
              hasVerdict ? AIReviewLabels.reReviewButton : AIReviewLabels.reviewButton,
              loadingTitle: AIReviewLabels.reviewingButton,
              tooltip: L10n.tr("ai.w2b.reviewSingleTooltip"),
              isLoading: aiCoordinator.isReviewing(domain: .softwareSecurity),
              isCompact: true
            ) {
              triggerSecurityAIReview(coordinator: aiCoordinator)
            }
          }
        }

        HStack(spacing: 8) {
          Text(L10n.tr("inspector.security.codeSign"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
          Spacer(minLength: 4)
          securityBadge(
            text: codeSignBadgeText,
            symbol: codeSignBadgeSymbol,
            tint: codeSignBadgeTint
          )
        }

        if let teamID = item.signingTeamID, !teamID.isEmpty {
          HStack(spacing: 8) {
            Text(L10n.tr("inspector.security.teamId"))
              .font(.system(size: 12))
              .foregroundStyle(Theme.detail)
            Spacer(minLength: 4)
            Text(teamID)
              .font(.system(size: 11.5, design: .monospaced))
              .foregroundStyle(Theme.ink)
              .textSelection(.enabled)
          }
        }

        HStack(spacing: 8) {
          Text(L10n.tr("inspector.security.notarization"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
          Spacer(minLength: 4)
          securityBadge(
            text: notarizationBadgeText,
            symbol: notarizationBadgeSymbol,
            tint: notarizationBadgeTint
          )
        }

        if let aiCoordinator {
          securityAIReviewContent(coordinator: aiCoordinator)
        }
      }
      .padding(.vertical, 10)
    }
  }

  /// 渲染应用安全签名的 AI 评估详情卡片或未配置引导提示。
  @ViewBuilder
  private func securityAIReviewContent(coordinator: AIReviewCoordinator) -> some View {
    if showSecurityAIUnconfigured && !coordinator.isActiveProviderConfigured {
      Text(AIReviewLabels.unconfiguredBannerMessage)
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.brewAmber)
        .fixedSize(horizontal: false, vertical: true)
    }
    if let verdict = coordinator.verdict(for: item.id, in: .softwareSecurity) {
      AIReviewDetailCard(
        tone: SoftwareAIReviewSupport.tone(for: verdict.verdict),
        verdictLabel: verdict.verdict.displayName,
        confidence: verdict.confidence,
        providerCaption: SoftwareAIReviewSupport.providerCaption(for: verdict),
        summary: verdict.summary,
        rationale: verdict.rationale,
        suggestedAction: verdict.suggestedAction,
        refreshTooltip: AIReviewLabels.reReviewButton,
        isRefreshing: coordinator.isReviewing(domain: .softwareSecurity),
        onRefresh: {
          triggerSecurityAIReview(coordinator: coordinator)
        }
      )
      .padding(.top, 4)
    } else if let errorMessage = coordinator.domainErrors[.softwareSecurity], !errorMessage.isEmpty
    {
      Text(errorMessage)
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.dangerCoral)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  /// 发起当前软件包的签名与公证可信度 AI 评估，未配置提供商时打开快捷配置。
  private func triggerSecurityAIReview(coordinator: AIReviewCoordinator) {
    guard coordinator.isActiveProviderConfigured else {
      if let aiConfigActions {
        aiConfigActions.openQuickSetup()
      } else {
        showSecurityAIUnconfigured = true
      }
      return
    }
    showSecurityAIUnconfigured = false
    let input = SoftwareAIReviewSupport.makeSoftwareSecurityInput(from: item)
    Task {
      await coordinator.review(domain: .softwareSecurity, items: [input])
    }
  }

  private var isEnrichingSecurity: Bool {
    store?.isEnrichingSecurityMetadata ?? false
  }

  private var codeSignBadgeText: String {
    if item.codeSignStatus == .unknown && isEnrichingSecurity {
      return L10n.tr("inspector.security.checking")
    }
    return item.codeSignStatus.displayName
  }

  private var codeSignBadgeSymbol: String {
    switch item.codeSignStatus {
    case .signedValid: "checkmark.seal.fill"
    case .adHoc: "person.badge.shield.checkmark"
    case .unsigned: "shield.slash"
    case .brokenSignature: "exclamationmark.shield.fill"
    case .unknown: "questionmark.circle"
    }
  }

  private var codeSignBadgeTint: Color {
    switch item.codeSignStatus {
    case .signedValid: Theme.safeEmerald
    case .adHoc: Theme.brewAmber
    case .unsigned, .brokenSignature: Theme.dangerCoral
    case .unknown: Theme.detail
    }
  }

  private var notarizationBadgeText: String {
    if item.notarizationStatus == .unknown && isEnrichingSecurity {
      return L10n.tr("inspector.security.checking")
    }
    return item.notarizationStatus.displayName
  }

  private var notarizationBadgeSymbol: String {
    switch item.notarizationStatus {
    case .notarized: "checkmark.shield.fill"
    case .systemBuiltIn: "apple.logo"
    case .notNotarized: "exclamationmark.triangle.fill"
    case .unknown: "questionmark.circle"
    }
  }

  private var notarizationBadgeTint: Color {
    switch item.notarizationStatus {
    case .notarized: Theme.safeEmerald
    case .systemBuiltIn: Theme.detail
    case .notNotarized: Theme.brewAmber
    case .unknown: Theme.detail
    }
  }

  /// 渲染带图标与语义色背景的客观安全状态胶囊徽章。
  private func securityBadge(text: String, symbol: String, tint: Color) -> some View {
    HStack(spacing: 4) {
      Image(systemName: symbol)
        .font(.system(size: 10, weight: .semibold))
      Text(text)
        .font(.system(size: 11, weight: .semibold))
        .lineLimit(1)
    }
    .foregroundStyle(tint)
    .padding(.horizontal, 8)
    .padding(.vertical, 3)
    .background(tint.opacity(0.12), in: Capsule())
  }
}
