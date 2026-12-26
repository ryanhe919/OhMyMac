// 渲染浏览器隐私分组卡片、系统最近记录分组卡片、Wi-Fi 历史卡片与带运行态锁定的单条隐私行。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 按浏览器分组展示各类隐私痕迹、运行态锁定徽章与白名单保护数量的可折叠玻璃卡片。
struct PrivacyBrowserGroupCard: View {
  let group: PrivacyBrowserGroup
  let isExpanded: Bool
  let selectedIDs: Set<String>
  let isLocked: Bool
  let onToggleExpand: () -> Void
  let onToggleFinding: (PrivacyFinding) -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator

  var body: some View {
    GlassSurfaceCard(
      padding: 0,
      cornerRadius: 16,
      tint: group.isRunning ? Theme.brewAmber : nil
    ) {
      VStack(spacing: 0) {
        headerRow
        if isExpanded {
          MacRule()
          LazyVStack(spacing: 0) {
            ForEach(Array(group.findings.enumerated()), id: \.element.id) { index, finding in
              if index > 0 {
                MacRule()
              }
              PrivacyFindingRow(
                finding: finding,
                isSelected: selectedIDs.contains(finding.id),
                isLocked: isLocked,
                onToggle: { onToggleFinding(finding) }
              )
            }
          }
        }
      }
    }
  }

  private var headerRow: some View {
    let accent = group.isRunning ? Theme.brewAmber : Theme.accentBlue
    return Button(action: onToggleExpand) {
      HStack(spacing: 10) {
        Image(systemName: group.browser.systemImage)
          .font(.system(size: 14, weight: .semibold))
          .foregroundStyle(accent)
          .frame(width: 30, height: 30)
          .background(
            accent.opacity(0.14),
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 2) {
          HStack(spacing: 6) {
            Text(group.browser.displayName)
              .font(.system(size: 13.5, weight: .semibold))
              .foregroundStyle(Theme.ink)
              .lineLimit(1)

            if group.isRunning {
              StatusBadge(
                L10n.tr("privacy.badge.runningLocked"),
                systemImage: "lock.fill",
                tint: Theme.brewAmber,
                maxWidth: 140
              )
            }

            if let aiCoordinator,
              let groupVerdict = ProtectionAIReviewSupport.groupHighlightVerdict(
                for: group.findings,
                coordinator: aiCoordinator
              )
            {
              ProtectionAIVerdictBadge(verdict: groupVerdict, compact: true)
            }
          }

          Text(
            group.findings.count == 1
              ? L10n.tr(
                "privacy.group.browserSubSingle",
                ProtectionFormatting.formatBytes(group.totalBytes)
              )
              : L10n.tr(
                "privacy.group.browserSub",
                Int64(group.findings.count),
                ProtectionFormatting.formatBytes(group.totalBytes)
              )
          )
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
        }

        Spacer(minLength: 6)

        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
          .font(.system(size: 11, weight: .semibold))
          .foregroundStyle(Theme.detail)
      }
      .padding(.horizontal, 14)
      .padding(.vertical, 11)
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
  }
}

/// 展示系统最近记录或 Wi-Fi 历史记录分组的可折叠玻璃卡片。
struct PrivacySectionGroupCard: View {
  let title: String
  let subtitle: String
  let systemImage: String
  let tint: Color
  let findings: [PrivacyFinding]
  let isExpanded: Bool
  let selectedIDs: Set<String>
  let isLocked: Bool
  let onToggleExpand: () -> Void
  let onToggleFinding: (PrivacyFinding) -> Void

  var body: some View {
    GlassSurfaceCard(padding: 0, cornerRadius: 16) {
      VStack(spacing: 0) {
        Button(action: onToggleExpand) {
          HStack(spacing: 10) {
            Image(systemName: systemImage)
              .font(.system(size: 14, weight: .semibold))
              .foregroundStyle(tint)
              .frame(width: 30, height: 30)
              .background(
                tint.opacity(0.14),
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
              )

            VStack(alignment: .leading, spacing: 2) {
              HStack(spacing: 6) {
                Text(title)
                  .font(.system(size: 13.5, weight: .semibold))
                  .foregroundStyle(Theme.ink)
                StatusBadge(
                  L10n.tr("privacy.badge.itemCount", Int64(findings.count)),
                  tint: tint,
                  maxWidth: 96
                )
              }
              Text(subtitle)
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.detail)
            }

            Spacer(minLength: 6)

            Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
              .font(.system(size: 11, weight: .semibold))
              .foregroundStyle(Theme.detail)
          }
          .padding(.horizontal, 14)
          .padding(.vertical, 11)
          .contentShape(Rectangle())
        }
        .buttonStyle(.plain)

        if isExpanded {
          MacRule()
          LazyVStack(spacing: 0) {
            ForEach(Array(findings.enumerated()), id: \.element.id) { index, finding in
              if index > 0 {
                MacRule()
              }
              PrivacyFindingRow(
                finding: finding,
                isSelected: selectedIDs.contains(finding.id),
                isLocked: isLocked,
                onToggle: { onToggleFinding(finding) }
              )
            }
          }
        }
      }
    }
  }
}

/// 渲染单条隐私痕迹记录行，包含运行态安全锁复选框、白名单登录态保护徽章与占用体积。
struct PrivacyFindingRow: View {
  let finding: PrivacyFinding
  let isSelected: Bool
  let isLocked: Bool
  let onToggle: () -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    let blockedByRunning = finding.browserRunning || !finding.isSelectable
    return HStack(spacing: 10) {
      checkboxButton(blockedByRunning: blockedByRunning)

      Image(systemName: finding.category.systemImage)
        .font(.system(size: 12.5, weight: .medium))
        .foregroundStyle(blockedByRunning ? Theme.brewAmber : Theme.accentBlue)
        .frame(width: 24, height: 24)
        .background(
          (blockedByRunning ? Theme.brewAmber : Theme.accentBlue).opacity(0.12),
          in: RoundedRectangle(cornerRadius: 6, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          Text(
            finding.category.isBrowserCategory
              ? finding.category.displayName
              : finding.title
          )
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(blockedByRunning ? Theme.detail : Theme.ink)
          .lineLimit(1)

          if finding.whitelistedCookieCount > 0 {
            StatusBadge(
              L10n.tr("privacy.badge.whitelistedPreserved", Int64(finding.whitelistedCookieCount)),
              systemImage: "checkmark.shield.fill",
              tint: Theme.safeEmerald,
              maxWidth: 195
            )
          }

          if finding.requiresFda {
            StatusBadge(
              L10n.tr("privacy.badge.fda"),
              systemImage: "lock.shield",
              tint: Theme.storeIndigo,
              maxWidth: 80
            )
          }

          if let aiCoordinator,
            let verdict = aiCoordinator.verdict(
              for: ProtectionAIReviewSupport.privacyFindingItemID(for: finding),
              in: .protectionPrivacy
            )
          {
            ProtectionAIVerdictBadge(
              verdict: verdict,
              compact: true,
              isRefreshing: aiCoordinator.isReviewing(domain: .protectionPrivacy)
            ) {
              ProtectionAIReviewSupport.triggerReview(
                coordinator: aiCoordinator,
                configActions: aiConfigActions,
                domain: .protectionPrivacy,
                items: [ProtectionAIReviewSupport.makePrivacyFindingInput(finding)],
                contextHint: "Single privacy trace clearing impact review"
              )
            }
          }
        }

        TruncatedTooltipText(
          finding.subtitle,
          font: .system(size: 11, design: .monospaced),
          color: Theme.detail
        )
      }

      Spacer(minLength: 8)

      HStack(spacing: 8) {
        if finding.itemCount > 0 {
          Text(L10n.tr("privacy.badge.itemCount", Int64(finding.itemCount)))
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(Theme.detail)
            .monospacedDigit()
        }

        if finding.sizeBytes > 0 {
          Text(ProtectionFormatting.formatBytes(finding.sizeBytes))
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.ink)
            .monospacedDigit()
            .frame(minWidth: 66, alignment: .trailing)
        }
      }
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 9)
    .opacity(blockedByRunning ? 0.72 : 1.0)
  }

  /// 渲染带运行态禁用保护与退出浏览器悬停提示的复选框按钮。
  private func checkboxButton(blockedByRunning: Bool) -> some View {
    let iconName =
      blockedByRunning
      ? "lock.circle.fill"
      : (isSelected ? "checkmark.circle.fill" : "circle")
    let iconTint =
      blockedByRunning
      ? Theme.brewAmber
      : (isSelected ? Theme.accentBlue : Theme.detail.opacity(0.6))
    let browserName = finding.browser?.displayName ?? finding.title

    return Button(action: onToggle) {
      Image(systemName: iconName)
        .font(.system(size: 16, weight: .medium))
        .foregroundStyle(iconTint)
        .frame(width: 22, height: 22)
    }
    .buttonStyle(.plain)
    .disabled(isLocked || blockedByRunning)
    .help(blockedByRunning ? L10n.tr("privacy.tooltip.quitBrowser", browserName) : "")
  }
}
