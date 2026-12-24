// 软件检查器的后台启动项、隐私权限治理与底部操作区视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension SoftwareInspector {
  var governanceSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      VStack(alignment: .leading, spacing: 6) {
        HStack {
          Label(L10n.tr("inspector.backgroundItems"), systemImage: "bolt.circle")
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Spacer()
          if isLoadingLaunchItems {
            ProgressView().controlSize(.mini)
          } else {
            Text(L10n.tr("common.itemsCount", launchItems.count))
              .font(.system(size: 11).monospacedDigit())
              .foregroundStyle(Theme.detail)
          }
        }

        if launchItems.isEmpty && !isLoadingLaunchItems {
          Text(L10n.tr("inspector.backgroundEmpty"))
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail)
        } else {
          VStack(spacing: 6) {
            ForEach(launchItems) { record in
              launchItemRow(record)
            }
          }
        }
      }

      VStack(alignment: .leading, spacing: 6) {
        HStack {
          Label(L10n.tr("inspector.privacy"), systemImage: "hand.raised")
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Spacer()
          if isLoadingTcc {
            ProgressView().controlSize(.mini)
          } else if let perms = tccResult?.permissions {
            Text(L10n.tr("common.itemsCount", perms.count))
              .font(.system(size: 11).monospacedDigit())
              .foregroundStyle(Theme.detail)
          }
        }

        if let tccResult {
          if !tccResult.permissions.isEmpty {
            VStack(spacing: 5) {
              ForEach(tccResult.permissions) { perm in
                tccRow(perm)
              }
            }
          } else if tccResult.isPartiallyRestricted {
            Text(L10n.tr("inspector.privacyRestricted"))
              .font(.system(size: 11))
              .foregroundStyle(Theme.brewAmber)
              .fixedSize(horizontal: false, vertical: true)
          } else {
            Text(L10n.tr("inspector.privacyEmpty"))
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
          }

          if !tccResult.permissions.isEmpty && tccResult.isPartiallyRestricted {
            Text(L10n.tr("inspector.privacyPartialNote"))
              .font(.system(size: 10.5))
              .foregroundStyle(Theme.detail)
          }

          if tccResult.isPartiallyRestricted {
            HStack(spacing: 8) {
              if let fdaActions {
                Button {
                  fdaActions.startCoach()
                } label: {
                  Label(L10n.tr("fda.coachButton"), systemImage: "checkmark.shield")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(Theme.accentBlue)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3.5)
                    .background(Theme.accentBlue.opacity(0.11), in: Capsule())
                }
                .buttonStyle(.plain)
                .help(L10n.tr("fda.coachTooltip"))

                Button(L10n.tr("fda.illustratedGuide")) {
                  fdaActions.openGuide()
                }
                .buttonStyle(.plain)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(Theme.detail)
                .help(L10n.tr("fda.illustratedGuideTooltip"))
              } else {
                Button(L10n.tr("fda.openSettings")) {
                  MacOSHostServices.openFullDiskAccessSettings()
                }
                .buttonStyle(.plain)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(Theme.accentBlue)
              }
              Spacer(minLength: 0)
            }
            .padding(.top, 2)
          }
        }
      }
    }
    .padding(.vertical, 10)
  }

  /// 渲染单条后台启动项的状态指示与启停控制行。
  private func launchItemRow(_ record: LaunchItemRecord) -> some View {
    let isEnabled = !record.isDisabled
    let stateText =
      record.isLoaded
      ? L10n.tr("inspector.launch.running")
      : (record.isDisabled
        ? L10n.tr("inspector.launch.disabled") : L10n.tr("inspector.launch.unloaded"))
    return HStack(spacing: 7) {
      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 4) {
          Circle()
            .fill(
              record.isLoaded
                ? Theme.safeEmerald
                : (record.isDisabled ? Theme.detail.opacity(0.4) : Theme.brewAmber)
            )
            .frame(width: 6, height: 6)
          Text(record.label)
            .font(.system(size: 11, design: .monospaced))
            .lineLimit(1)
            .truncationMode(.middle)
            .help("\(record.label)\n\(record.plistPath)")
        }
        Text("\(record.scope.displayName) · \(stateText)")
          .font(.system(size: 10))
          .foregroundStyle(Theme.detail)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      if record.scope != .loginItem, let store {
        Button(
          isEnabled ? L10n.tr("inspector.launch.disable") : L10n.tr("inspector.launch.enable")
        ) {
          store.requestToggleLaunchItem(app: item, record: record, enabled: !isEnabled)
        }
        .buttonStyle(.plain)
        .font(.system(size: 10.5, weight: .semibold))
        .foregroundStyle(isEnabled ? Theme.dangerCoral : Theme.accentBlue)
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background((isEnabled ? Theme.dangerCoral : Theme.accentBlue).opacity(0.11), in: Capsule())
        .disabled(store.isExecutingGovernanceAction)
        .help(L10n.tr("inspector.launch.toggleTooltip"))
      } else {
        Button(L10n.tr("inspector.launch.locate")) {
          MacOSHostServices.revealInFinder(path: record.plistPath)
        }
        .buttonStyle(.plain)
        .font(.system(size: 10.5, weight: .medium))
        .foregroundStyle(Theme.accentBlue)
      }
    }
    .padding(.horizontal, 8)
    .padding(.vertical, 6)
    .background(
      Theme.field.opacity(0.65), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
  }

  /// 渲染单条隐私授权记录与系统设置跳转或重置控件。
  private func tccRow(_ perm: TccPermissionRecord) -> some View {
    HStack(spacing: 7) {
      Image(systemName: perm.symbolName)
        .font(.system(size: 11))
        .foregroundStyle(perm.allowed ? Theme.safeEmerald : Theme.detail)
        .frame(width: 15)

      VStack(alignment: .leading, spacing: 1) {
        Text(perm.displayName)
          .font(.system(size: 11.5, weight: .medium))
          .lineLimit(1)
        Text(
          "\(perm.allowed ? L10n.tr("inspector.privacyAllowed") : L10n.tr("inspector.privacyDenied")) · \(perm.scope.displayName)"
        )
        .font(.system(size: 10))
        .foregroundStyle(perm.allowed ? Theme.safeEmerald : Theme.detail)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      if let url = perm.settingsURL {
        Button {
          MacOSHostServices.openExternalURL(url)
        } label: {
          Image(systemName: "gearshape")
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail)
        }
        .buttonStyle(.plain)
        .help(L10n.tr("inspector.privacySettingsTooltip", perm.displayName))
      }

      if perm.tccutilServiceName != nil, let store {
        Button(L10n.tr("common.reset")) {
          store.requestResetTccPermission(app: item, permission: perm)
        }
        .buttonStyle(.plain)
        .font(.system(size: 10.5, weight: .semibold))
        .foregroundStyle(Theme.dangerCoral)
        .padding(.horizontal, 6.5)
        .padding(.vertical, 2.5)
        .background(Theme.dangerCoral.opacity(0.10), in: Capsule())
        .disabled(store.isExecutingGovernanceAction)
        .help(L10n.tr("inspector.privacyResetTooltip"))
      }
    }
    .padding(.horizontal, 8)
    .padding(.vertical, 5.5)
    .background(
      Theme.field.opacity(0.65), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
  }

  var bottomActionStack: some View {
    VStack(spacing: 8) {
      if safeCacheBytes > 0, let store {
        let formatted = ByteCountFormatter.string(
          fromByteCount: Int64(clamping: safeCacheBytes), countStyle: .file)
        Button {
          store.requestTrash(
            artifacts: safeCacheArtifacts,
            title: L10n.tr("inspector.cleanCacheTitle", item.name),
            subtitle: L10n.tr("inspector.cleanCacheSubtitle"),
            isDestructiveUninstall: false,
            relatedApps: [item]
          )
        } label: {
          HStack(spacing: 6) {
            Image(systemName: "sparkles")
            Text(L10n.tr("inspector.cleanCacheButton", formatted))
          }
        }
        .buttonStyle(MacButtonStyle(.primary, wide: true))
      } else {
        Button {
          MacOSHostServices.revealInFinder(path: item.installPath)
        } label: {
          HStack(spacing: 6) {
            Image(systemName: "folder")
            Text(L10n.tr("common.showInFinder"))
          }
        }
        .buttonStyle(MacButtonStyle(.primary, wide: true))
      }

      HStack(spacing: 8) {
        if case .updateAvailable(_, _, _, _, let url, let execution) = updateStatus {
          Button {
            if execution.supportsInAppUpgrade, let store {
              store.focusedUpdateAppID = item.id
              store.requestUpgradeConfirmation(for: [item])
            } else if let url {
              MacOSHostServices.openExternalURL(url)
            } else {
              store?.focusedUpdateAppID = item.id
              store?.mode = .updates
            }
          } label: {
            let buttonTitle: String =
              switch execution {
              case .brewUpgrade: L10n.tr("inspector.action.upgrade")
              case .brewCaskAdopt: L10n.tr("inspector.action.adoptUpgrade")
              case .masUpgrade: L10n.tr("inspector.action.update")
              case .sparkleDirect: L10n.tr("inspector.action.directUpdate")
              case .openExternal: L10n.tr("inspector.action.openUpdate")
              }
            Text(buttonTitle)
              .font(.system(size: 12, weight: .medium))
              .frame(maxWidth: .infinity)
          }
          .buttonStyle(MacButtonStyle(.secondary, wide: true))
        } else if let adoptToken = updateStatus.adoptableCaskToken, let store,
          store.isHomebrewInstalled
        {
          Button {
            store.requestAdoptUpToDateCask(for: item, token: adoptToken)
          } label: {
            Text(L10n.tr("inspector.action.adopt"))
              .font(.system(size: 12, weight: .medium))
              .frame(maxWidth: .infinity)
          }
          .buttonStyle(MacButtonStyle(.secondary, wide: true))
          .help(L10n.tr("inspector.action.adoptTooltip", adoptToken))
        } else {
          Button {
            store?.openDeepFileCleaner(for: item, preset: .cachesOnly)
          } label: {
            Text(L10n.tr("inspector.action.files"))
              .font(.system(size: 12, weight: .medium))
              .frame(maxWidth: .infinity)
          }
          .buttonStyle(MacButtonStyle(.secondary, wide: true))
        }

        Button {
          MacOSHostServices.revealInFinder(path: item.installPath)
        } label: {
          Text(L10n.tr("common.showInFinder"))
            .font(.system(size: 12, weight: .medium))
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(MacButtonStyle(.secondary, wide: true))
      }

      if !item.isProtected && item.source != .system, let store {
        HStack(spacing: 14) {
          if item.source != .homebrewFormula {
            Button {
              Task { await store.requestResetApp(item) }
            } label: {
              HStack(spacing: 4) {
                Image(systemName: "arrow.counterclockwise")
                  .font(.system(size: 11, weight: .semibold))
                Text(L10n.tr("inspector.action.reset"))
              }
              .font(.system(size: 12, weight: .medium))
              .foregroundStyle(Theme.brewAmber)
            }
            .buttonStyle(.plain)
            .help(L10n.tr("inspector.action.resetTooltip"))

            Text("·").foregroundStyle(Theme.detail)
          }

          Button {
            store.openDeepFileCleaner(for: item, preset: .fullUninstall)
          } label: {
            Text(L10n.tr("inspector.action.uninstall"))
              .font(.system(size: 12, weight: .medium))
              .foregroundStyle(Theme.dangerCoral)
          }
          .buttonStyle(.plain)
          .help(L10n.tr("inspector.action.uninstallTooltip"))
        }
        .padding(.top, 2)
      }
    }
  }
}
