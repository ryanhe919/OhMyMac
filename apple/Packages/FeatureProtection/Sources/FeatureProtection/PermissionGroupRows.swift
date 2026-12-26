// 渲染按权限类型分组与按应用程序分组的可折叠玻璃卡片、风险徽章与单条/批量撤销控件。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 按系统隐私权限服务类型分组展示全机授权应用的可折叠玻璃卡片。
struct PermissionServiceGroupCard: View {
  let group: TccServicePermissionGroup
  let isExpanded: Bool
  let isActionDisabled: Bool
  let revokingEntryIDs: Set<String>
  let onToggleExpand: () -> Void
  let onRevokeEntry: (TccAuditEntry) -> Void
  let onOpenSettings: (URL?) -> Void

  var body: some View {
    let riskTint = ProtectionFormatting.riskTint(group.riskLevel)
    GlassSurfaceCard(
      padding: 0,
      cornerRadius: 16,
      tint: group.riskLevel == .critical ? riskTint : nil
    ) {
      VStack(spacing: 0) {
        headerRow(riskTint: riskTint)
        if isExpanded {
          MacRule()
          LazyVStack(spacing: 0) {
            ForEach(Array(group.entries.enumerated()), id: \.element.id) { index, entry in
              if index > 0 {
                MacRule()
              }
              PermissionServiceEntryRow(
                entry: entry,
                isActionDisabled: isActionDisabled,
                isEntryRevoking: revokingEntryIDs.contains(entry.id),
                onRevoke: { onRevokeEntry(entry) },
                onOpenSettings: { onOpenSettings(entry.settingsURL) }
              )
            }
          }
        }
      }
    }
  }

  /// 渲染权限服务分组卡片的标题行、风险标签、系统设置深链及折叠开关。
  private func headerRow(riskTint: Color) -> some View {
    HStack(spacing: 10) {
      Button(action: onToggleExpand) {
        HStack(spacing: 10) {
          Image(systemName: group.symbolName)
            .font(.system(size: 14, weight: .semibold))
            .foregroundStyle(riskTint)
            .frame(width: 30, height: 30)
            .background(
              riskTint.opacity(0.14),
              in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )

          VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
              Text(group.displayName)
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(Theme.ink)
                .lineLimit(1)

              StatusBadge(
                group.riskLevel.displayName,
                systemImage: group.riskLevel.systemImage,
                tint: riskTint,
                maxWidth: 110
              )

              StatusBadge(
                L10n.tr("protection.group.allowedCount", group.allowedCount),
                tint: Theme.accentBlue,
                maxWidth: 110
              )

              if group.orphanCount > 0 {
                StatusBadge(
                  L10n.tr("protection.group.orphanSuffix", group.orphanCount),
                  systemImage: "app.dashed",
                  tint: Theme.brewAmber,
                  maxWidth: 110
                )
              }
            }

            TruncatedTooltipText(
              group.service,
              font: .system(size: 11, design: .monospaced),
              color: Theme.detail
            )
          }

          Spacer(minLength: 6)

          Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(Theme.detail)
        }
        .contentShape(Rectangle())
      }
      .buttonStyle(.plain)

      if let settingsURL = group.settingsURL {
        GlassBubbleButton(
          nil,
          systemImage: "gearshape",
          tooltip: L10n.tr("protection.action.openSystemSettings")
        ) {
          onOpenSettings(settingsURL)
        }
        .fixedSize()
      }
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 11)
  }
}

/// 渲染按权限类型分组卡片内的单条应用授权行与单项撤销或系统设置跳转控件。
private struct PermissionServiceEntryRow: View {
  let entry: TccAuditEntry
  let isActionDisabled: Bool
  let isEntryRevoking: Bool
  let onRevoke: () -> Void
  let onOpenSettings: () -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator

  var body: some View {
    HStack(alignment: .center, spacing: 11) {
      entryIconView
      metadataColumn
      Spacer(minLength: 8)
      entryActionView
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 9.5)
  }

  @ViewBuilder
  private var entryIconView: some View {
    if let path = entry.installPath, entry.isInstalled {
      Image(nsImage: AppIconCache.shared.icon(forPath: path))
        .resizable()
        .interpolation(.high)
        .scaledToFit()
        .frame(width: 26, height: 26)
        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
    } else {
      let tint = entry.isLeftoverOrphan ? Theme.brewAmber : Theme.detail
      Image(systemName: entry.clientType == .executablePath ? "terminal" : "app.dashed")
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(tint)
        .frame(width: 26, height: 26)
        .background(tint.opacity(0.13), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
    }
  }

  private var metadataColumn: some View {
    VStack(alignment: .leading, spacing: 3) {
      HStack(spacing: 6) {
        TruncatedTooltipText(
          entry.clientDisplayName,
          font: .system(size: 13, weight: .semibold),
          color: Theme.ink
        )

        StatusBadge(
          entry.allowed
            ? L10n.tr("protection.badge.allowed")
            : L10n.tr("protection.badge.denied"),
          tint: entry.allowed ? Theme.safeEmerald : Theme.detail,
          maxWidth: 90
        )

        StatusBadge(
          entry.scope.displayName,
          tint: ProtectionFormatting.scopeTint(entry.scope),
          maxWidth: 80
        )

        if entry.isLeftoverOrphan {
          StatusBadge(
            L10n.tr("protection.badge.orphan"),
            systemImage: "exclamationmark.triangle.fill",
            tint: Theme.brewAmber,
            maxWidth: 110
          )
        }

        if entry.isUnsignedOrBrokenSignature {
          StatusBadge(
            L10n.tr("protection.badge.unsigned"),
            systemImage: "signature",
            tint: Theme.dangerCoral,
            maxWidth: 115
          )
        }

        if entry.isAppleSystemApp {
          StatusBadge(
            L10n.tr("protection.badge.appleSystem"),
            systemImage: "lock.shield.fill",
            tint: Theme.detail,
            maxWidth: 110
          )
        } else if !entry.canRevokeViaTccutil && entry.allowed {
          StatusBadge(
            L10n.tr("protection.badge.settingsOnly"),
            tint: Theme.detail,
            maxWidth: 115
          )
        }

        if let aiCoordinator,
          let verdict = aiCoordinator.verdict(
            for: ProtectionAIReviewSupport.permissionAppItemID(
              forClientBundleID: entry.clientBundleID
            ),
            in: .protectionPermissions
          )
        {
          ProtectionAIVerdictBadge(verdict: verdict, compact: true)
        }
      }

      HStack(spacing: 6) {
        TruncatedTooltipText(
          entry.clientBundleID,
          font: .system(size: 11, design: .monospaced),
          color: Theme.detail
        )
        Text("· \(entry.clientType.displayName)")
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail.opacity(0.85))
          .lineLimit(1)
      }
    }
  }

  @ViewBuilder
  private var entryActionView: some View {
    HStack(spacing: 6) {
      if entry.canRevokeViaTccutil && entry.allowed {
        if isEntryRevoking {
          ProgressView().controlSize(.small).frame(width: 56)
        } else {
          GlassBubbleButton(
            L10n.tr("protection.action.revoke"),
            systemImage: "xmark.shield",
            tint: Theme.dangerCoral,
            isDisabled: isActionDisabled
          ) {
            onRevoke()
          }
          .fixedSize()
        }
      } else if entry.settingsURL != nil {
        GlassBubbleButton(
          L10n.tr("protection.action.openSystemSettings"),
          systemImage: "arrow.up.forward.app",
          tooltip: L10n.tr("protection.action.openSystemSettings")
        ) {
          onOpenSettings()
        }
        .fixedSize()
      }
    }
  }
}

/// 按应用程序聚合展示其全部权限、高危权限组合警示与批量撤销操作的可折叠玻璃卡片。
struct PermissionAppGroupCard: View {
  let app: TccAppPermissionSummary
  let isExpanded: Bool
  let isActionDisabled: Bool
  let revokingEntryIDs: Set<String>
  let onToggleExpand: () -> Void
  let onRevokeEntry: (TccAuditEntry) -> Void
  let onRequestBatchRevoke: (TccAppPermissionSummary) -> Void
  let onOpenSettings: (URL?) -> Void
  let onRevealFinder: (String) -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    let highlightTint: Color? =
      app.hasHighRiskCombo || app.isUnsignedOrBrokenSignature
      ? Theme.dangerCoral
      : (app.isLeftoverOrphan ? Theme.brewAmber : nil)

    GlassSurfaceCard(padding: 0, cornerRadius: 16, tint: highlightTint) {
      VStack(spacing: 0) {
        appHeaderRow
        if isExpanded {
          if app.hasHighRiskCombo && !app.highRiskComboReasons.isEmpty {
            MacRule()
            comboWarningRow
          }
          MacRule()
          LazyVStack(spacing: 0) {
            ForEach(Array(app.entries.enumerated()), id: \.element.id) { index, entry in
              if index > 0 {
                MacRule()
              }
              PermissionAppEntryRow(
                entry: entry,
                isActionDisabled: isActionDisabled,
                isEntryRevoking: revokingEntryIDs.contains(entry.id),
                onRevoke: { onRevokeEntry(entry) },
                onOpenSettings: { onOpenSettings(entry.settingsURL) }
              )
            }
          }
        }
      }
    }
  }

  private var appHeaderRow: some View {
    HStack(spacing: 10) {
      Button(action: onToggleExpand) {
        HStack(spacing: 10) {
          appIconView

          VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
              TruncatedTooltipText(
                app.displayName,
                font: .system(size: 13.5, weight: .semibold),
                color: Theme.ink
              )

              StatusBadge(
                L10n.tr("protection.group.allowedCount", app.allowedCount),
                tint: Theme.accentBlue,
                maxWidth: 105
              )

              if app.hasHighRiskCombo {
                StatusBadge(
                  L10n.tr("protection.badge.highRiskCombo"),
                  systemImage: "exclamationmark.shield.fill",
                  tint: Theme.dangerCoral,
                  maxWidth: 120
                )
              }

              if app.isLeftoverOrphan {
                StatusBadge(
                  L10n.tr("protection.badge.orphan"),
                  systemImage: "app.dashed",
                  tint: Theme.brewAmber,
                  maxWidth: 110
                )
              }

              if app.isUnsignedOrBrokenSignature {
                StatusBadge(
                  L10n.tr("protection.badge.unsigned"),
                  systemImage: "signature",
                  tint: Theme.dangerCoral,
                  maxWidth: 115
                )
              }

              if app.isAppleSystemApp {
                StatusBadge(
                  L10n.tr("protection.badge.appleSystem"),
                  systemImage: "lock.shield.fill",
                  tint: Theme.detail,
                  maxWidth: 110
                )
              }

              if let aiCoordinator,
                let verdict = aiCoordinator.verdict(
                  for: ProtectionAIReviewSupport.permissionAppItemID(for: app),
                  in: .protectionPermissions
                )
              {
                ProtectionAIVerdictBadge(
                  verdict: verdict,
                  compact: true,
                  isRefreshing: aiCoordinator.isReviewing(domain: .protectionPermissions)
                ) {
                  ProtectionAIReviewSupport.triggerReview(
                    coordinator: aiCoordinator,
                    configActions: aiConfigActions,
                    domain: .protectionPermissions,
                    items: [ProtectionAIReviewSupport.makePermissionAppInput(app)],
                    contextHint: "Single application TCC permission audit"
                  )
                }
              }
            }

            TruncatedTooltipText(
              app.clientBundleID,
              font: .system(size: 11, design: .monospaced),
              color: Theme.detail
            )
          }

          Spacer(minLength: 6)

          Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(Theme.detail)
        }
        .contentShape(Rectangle())
      }
      .buttonStyle(.plain)

      if let path = app.installPath, app.isInstalled {
        GlassBubbleButton(
          nil,
          systemImage: "folder",
          tooltip: L10n.tr("protection.action.revealFinder")
        ) {
          onRevealFinder(path)
        }
        .fixedSize()
      }

      if !app.revokableEntries.isEmpty {
        GlassBubbleButton(
          L10n.tr("protection.action.revokeAll"),
          systemImage: "trash.slash",
          tint: Theme.dangerCoral,
          isDisabled: isActionDisabled
        ) {
          onRequestBatchRevoke(app)
        }
        .fixedSize()
      }
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 11)
  }

  @ViewBuilder
  private var appIconView: some View {
    if let path = app.installPath, app.isInstalled {
      Image(nsImage: AppIconCache.shared.icon(forPath: path))
        .resizable()
        .interpolation(.high)
        .scaledToFit()
        .frame(width: 30, height: 30)
        .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
    } else {
      let tint = app.isLeftoverOrphan ? Theme.brewAmber : Theme.detail
      Image(systemName: app.clientType == .executablePath ? "terminal" : "app.dashed")
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(tint)
        .frame(width: 30, height: 30)
        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
    }
  }

  private var comboWarningRow: some View {
    let summary = app.highRiskComboReasons.joined(separator: " · ")
    return HStack(spacing: 8) {
      Image(systemName: "exclamationmark.triangle.fill")
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(Theme.dangerCoral)
      Text(L10n.tr("protection.app.comboWarning", summary))
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.dangerCoral)
        .lineLimit(2)
      Spacer()
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 7.5)
    .background(Theme.dangerCoral.opacity(0.08))
  }
}

/// 渲染按应用分组卡片内的单条权限明细行与撤销或系统设置按钮。
private struct PermissionAppEntryRow: View {
  let entry: TccAuditEntry
  let isActionDisabled: Bool
  let isEntryRevoking: Bool
  let onRevoke: () -> Void
  let onOpenSettings: () -> Void

  var body: some View {
    let riskTint = ProtectionFormatting.riskTint(entry.riskLevel)
    HStack(spacing: 10) {
      Image(systemName: entry.symbolName)
        .font(.system(size: 12.5, weight: .semibold))
        .foregroundStyle(riskTint)
        .frame(width: 24, height: 24)
        .background(
          riskTint.opacity(0.13), in: RoundedRectangle(cornerRadius: 6, style: .continuous))

      HStack(spacing: 6) {
        Text(entry.serviceDisplayName)
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(Theme.ink)
          .lineLimit(1)

        StatusBadge(
          entry.riskLevel.displayName,
          tint: riskTint,
          maxWidth: 95
        )

        StatusBadge(
          entry.scope.displayName,
          tint: ProtectionFormatting.scopeTint(entry.scope),
          maxWidth: 75
        )

        StatusBadge(
          entry.allowed
            ? L10n.tr("protection.badge.allowed")
            : L10n.tr("protection.badge.denied"),
          tint: entry.allowed ? Theme.safeEmerald : Theme.detail,
          maxWidth: 85
        )
      }

      Spacer(minLength: 6)

      HStack(spacing: 6) {
        if entry.settingsURL != nil {
          GlassBubbleButton(
            nil,
            systemImage: "gearshape",
            tooltip: L10n.tr("protection.action.openSystemSettings")
          ) {
            onOpenSettings()
          }
          .fixedSize()
        }

        if entry.canRevokeViaTccutil && entry.allowed {
          if isEntryRevoking {
            ProgressView().controlSize(.small).frame(width: 52)
          } else {
            GlassBubbleButton(
              L10n.tr("protection.action.revoke"),
              systemImage: "xmark.shield",
              tint: Theme.dangerCoral,
              isDisabled: isActionDisabled
            ) {
              onRevoke()
            }
            .fixedSize()
          }
        }
      }
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 8.5)
  }
}
