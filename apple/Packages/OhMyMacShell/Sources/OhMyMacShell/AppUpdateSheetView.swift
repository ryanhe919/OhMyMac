import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// Liquid Glass modal sheet presenting software update details, `.dmg` download progress,
/// SHA-256 verification status, and one-click installer launch.
public struct AppUpdateSheetView: View {
  @Bindable private var updateManager: AppUpdateManager
  private let onClose: () -> Void

  public init(
    updateManager: AppUpdateManager,
    onClose: @escaping () -> Void
  ) {
    self.updateManager = updateManager
    self.onClose = onClose
  }

  public var body: some View {
    ZStack {
      UnifiedAppBackdrop()

      VStack(spacing: 0) {
        headerBar

        OhMyMacScrollView(trailingInset: 4) {
          VStack(alignment: .leading, spacing: 14) {
            statusCard
            if let release = displayedRelease {
              releaseNotesCard(release: release)
            }
          }
          .padding(.horizontal, 20)
          .padding(.top, 4)
          .padding(.bottom, 16)
        }

        footerBar
      }
    }
    .ignoresSafeArea(.container, edges: .top)
  }

  private var displayedRelease: UpdateReleaseInfo? {
    switch updateManager.status {
    case .updateAvailable(let release),
      .downloading(let release, _, _, _),
      .verifying(let release),
      .readyToInstall(let release, _, _):
      return release
    default:
      return updateManager.availableRelease
    }
  }

  // MARK: - Header

  private var headerBar: some View {
    HStack(spacing: 12) {
      Image(systemName: headerIcon)
        .font(.system(size: 16, weight: .semibold))
        .foregroundStyle(headerTint)
        .frame(width: 34, height: 34)
        .ohMyMacGlassBubble(
          tint: headerTint,
          isSelected: true,
          isInteractive: false,
          in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 8) {
          Text(L10n.tr("updater.title"))
            .font(.system(size: 16.5, weight: .semibold, design: .rounded))
            .lineLimit(1)

          StatusBadge(
            L10n.tr("updater.currentBadge", updateManager.currentVersion.description),
            tint: .secondary,
            maxWidth: 140
          )
        }

        Text(L10n.tr("updater.source", updateManager.repository))
          .font(.system(size: 11.5))
          .foregroundStyle(.secondary)
          .lineLimit(1)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      GlassBubbleButton(
        systemImage: "xmark",
        tooltip: L10n.tr("common.close"),
        fixedWidth: 30,
        action: onClose
      )
    }
    .padding(.horizontal, 20)
    .padding(.top, 8)
    .frame(height: 68)
  }

  private var headerIcon: String {
    switch updateManager.status {
    case .readyToInstall: "checkmark.seal.fill"
    case .failed: "exclamationmark.triangle.fill"
    case .updateAvailable, .downloading, .verifying: "arrow.down.app.fill"
    default: "sparkles"
    }
  }

  private var headerTint: Color {
    switch updateManager.status {
    case .readyToInstall, .upToDate: OhMyMacTheme.safeEmerald
    case .failed: OhMyMacTheme.dangerCoral
    default: OhMyMacTheme.accentBlue
    }
  }

  // MARK: - Status Content Card

  @ViewBuilder
  private var statusCard: some View {
    switch updateManager.status {
    case .idle:
      GlassSurfaceCard(padding: 16, cornerRadius: 16) {
        HStack(spacing: 12) {
          Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
            .font(.system(size: 24))
            .foregroundStyle(OhMyMacTheme.accentBlue)
          VStack(alignment: .leading, spacing: 3) {
            Text(L10n.tr("updater.idle.title"))
              .font(.system(size: 14, weight: .semibold))
            Text(L10n.tr("updater.idle.subtitle"))
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
          }
          Spacer(minLength: 8)
          GlassBubbleButton(
            L10n.tr("settings.checkNow"),
            systemImage: "arrow.clockwise",
            tint: OhMyMacTheme.accentBlue,
            isProminent: true
          ) {
            Task { await updateManager.checkForUpdates(userInitiated: true) }
          }
        }
      }

    case .checking:
      GlassSurfaceCard(padding: 18, cornerRadius: 16, tint: OhMyMacTheme.accentBlue) {
        HStack(spacing: 12) {
          ProgressView()
            .controlSize(.small)
          VStack(alignment: .leading, spacing: 3) {
            Text(L10n.tr("updater.checking.title"))
              .font(.system(size: 14, weight: .semibold))
            Text(L10n.tr("updater.checking.subtitle"))
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
          }
          Spacer()
        }
      }

    case .upToDate(let currentVersion, let checkedAt):
      GlassSurfaceCard(
        padding: 16,
        cornerRadius: 16,
        tint: OhMyMacTheme.safeEmerald,
        isHighlighted: true
      ) {
        HStack(spacing: 12) {
          Image(systemName: "checkmark.circle.fill")
            .font(.system(size: 24))
            .foregroundStyle(OhMyMacTheme.safeEmerald)
          VStack(alignment: .leading, spacing: 3) {
            Text(L10n.tr("updater.upToDate.title", currentVersion.description))
              .font(.system(size: 14, weight: .semibold))
            Text(L10n.tr("settings.lastChecked", Self.formatTimestamp(checkedAt)))
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
          }
          Spacer(minLength: 8)
          GlassBubbleButton(
            L10n.tr("updater.upToDate.checkAgain"),
            systemImage: "arrow.clockwise"
          ) {
            Task { await updateManager.checkForUpdates(userInitiated: true) }
          }
        }
      }

    case .updateAvailable(let release):
      GlassSurfaceCard(
        padding: 16,
        cornerRadius: 16,
        tint: OhMyMacTheme.accentBlue,
        isHighlighted: true
      ) {
        VStack(alignment: .leading, spacing: 12) {
          HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
              HStack(spacing: 7) {
                Text(L10n.tr("updater.available.title", release.version.description))
                  .font(.system(size: 15, weight: .semibold))
                if release.isPrerelease {
                  StatusBadge(
                    L10n.tr("updater.available.prerelease"), tint: OhMyMacTheme.brewAmber)
                }
              }
              TruncatedTooltipText(
                release.title,
                font: .system(size: 12),
                color: .secondary
              )
            }
            Spacer(minLength: 8)
            if let asset = release.dmgAsset {
              StatusBadge(
                ByteCountFormatter.string(fromByteCount: asset.sizeBytes, countStyle: .file),
                systemImage: "internaldrive",
                tint: OhMyMacTheme.accentBlue
              )
            }
          }

          HStack(spacing: 8) {
            if release.dmgAsset != nil {
              GlassBubbleButton(
                L10n.tr("updater.available.download"),
                systemImage: "arrow.down.circle.fill",
                tint: OhMyMacTheme.accentBlue,
                isProminent: true
              ) {
                Task { await updateManager.downloadAvailableUpdate() }
              }
            }

            GlassBubbleButton(
              L10n.tr("updater.available.releasePage"),
              systemImage: "safari"
            ) {
              updateManager.openReleasePage()
            }

            Spacer()

            GlassBubbleButton(
              L10n.tr("updater.available.skip"),
              systemImage: "forward.end",
              tooltip: L10n.tr("updater.available.skipTooltip", release.version.description)
            ) {
              updateManager.skipAvailableVersion()
              onClose()
            }
          }
        }
      }

    case .downloading(let release, let progress, let receivedBytes, let totalBytes):
      GlassSurfaceCard(padding: 16, cornerRadius: 16, tint: OhMyMacTheme.accentBlue) {
        VStack(alignment: .leading, spacing: 10) {
          HStack {
            Text(L10n.tr("updater.downloading.title", release.dmgAsset?.name ?? release.tagName))
              .font(.system(size: 13.5, weight: .semibold))
              .lineLimit(1)
              .truncationMode(.middle)
            Spacer()
            Text("\(Int((progress * 100).rounded()))%")
              .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
              .foregroundStyle(OhMyMacTheme.accentBlue)
          }

          ProgressView(value: progress)
            .progressViewStyle(.linear)
            .tint(OhMyMacTheme.accentBlue)

          HStack {
            let receivedText = ByteCountFormatter.string(
              fromByteCount: receivedBytes,
              countStyle: .file
            )
            let totalText =
              totalBytes > 0
              ? ByteCountFormatter.string(fromByteCount: totalBytes, countStyle: .file)
              : L10n.tr("updater.downloading.calculating")
            Text("\(receivedText) / \(totalText)")
              .font(.system(size: 11.5))
              .monospacedDigit()
              .foregroundStyle(.secondary)
            Spacer()
            GlassBubbleButton(
              L10n.tr("common.cancel"),
              systemImage: "xmark.circle"
            ) {
              updateManager.cancelDownload()
            }
          }
        }
      }

    case .verifying:
      GlassSurfaceCard(padding: 16, cornerRadius: 16, tint: OhMyMacTheme.accentBlue) {
        HStack(spacing: 12) {
          ProgressView()
            .controlSize(.small)
          VStack(alignment: .leading, spacing: 3) {
            Text(L10n.tr("updater.verifying.title"))
              .font(.system(size: 13.5, weight: .semibold))
            Text(L10n.tr("updater.verifying.subtitle"))
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
          }
          Spacer()
        }
      }

    case .readyToInstall(let release, let localDMGURL, let sha256Verified):
      GlassSurfaceCard(
        padding: 16,
        cornerRadius: 16,
        tint: OhMyMacTheme.safeEmerald,
        isHighlighted: true
      ) {
        VStack(alignment: .leading, spacing: 11) {
          HStack(spacing: 10) {
            Image(systemName: "checkmark.seal.fill")
              .font(.system(size: 22))
              .foregroundStyle(OhMyMacTheme.safeEmerald)
            VStack(alignment: .leading, spacing: 2) {
              HStack(spacing: 6) {
                Text(L10n.tr("updater.ready.title", release.version.description))
                  .font(.system(size: 14, weight: .semibold))
                StatusBadge(
                  sha256Verified
                    ? L10n.tr("updater.ready.verified")
                    : L10n.tr("updater.ready.downloaded"),
                  systemImage: sha256Verified ? "checkmark.shield" : "doc.zipper",
                  tint: OhMyMacTheme.safeEmerald
                )
              }
              TruncatedTooltipText(
                localDMGURL.path,
                font: .system(size: 11, design: .monospaced),
                color: .secondary,
                truncationMode: .middle
              )
            }
            Spacer()
          }

          Text(L10n.tr("updater.ready.hint"))
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)

          HStack(spacing: 8) {
            GlassBubbleButton(
              L10n.tr("updater.ready.openDmg"),
              systemImage: "arrow.up.right.square.fill",
              tint: OhMyMacTheme.safeEmerald,
              isProminent: true
            ) {
              updateManager.openDownloadedInstaller()
            }

            GlassBubbleButton(
              L10n.tr("common.showInFinder"),
              systemImage: "folder"
            ) {
              updateManager.revealDownloadedInstallerInFinder()
            }
          }
        }
      }

    case .failed(let message):
      GlassSurfaceCard(padding: 16, cornerRadius: 16, tint: OhMyMacTheme.dangerCoral) {
        VStack(alignment: .leading, spacing: 10) {
          HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
              .foregroundStyle(OhMyMacTheme.dangerCoral)
            Text(L10n.tr("updater.failed.title"))
              .font(.system(size: 14, weight: .semibold))
          }
          Text(message)
            .font(.system(size: 12))
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
          HStack(spacing: 8) {
            GlassBubbleButton(
              L10n.tr("common.retry"),
              systemImage: "arrow.clockwise",
              tint: OhMyMacTheme.accentBlue,
              isProminent: true
            ) {
              Task { await updateManager.checkForUpdates(userInitiated: true) }
            }
            GlassBubbleButton(
              L10n.tr("updater.available.releasePage"),
              systemImage: "safari"
            ) {
              updateManager.openReleasePage()
            }
          }
        }
      }
    }
  }

  // MARK: - Release Notes Card

  private func releaseNotesCard(release: UpdateReleaseInfo) -> some View {
    GlassSurfaceCard(padding: 15, cornerRadius: 16) {
      VStack(alignment: .leading, spacing: 9) {
        HStack {
          Text(L10n.tr("updater.notes.title", release.tagName))
            .font(.system(size: 13.5, weight: .semibold))
          Spacer()
          if let publishedAt = release.publishedAt {
            Text(Self.formatTimestamp(publishedAt))
              .font(.system(size: 11))
              .foregroundStyle(.secondary)
          }
        }

        let notes = release.releaseNotes.trimmingCharacters(in: .whitespacesAndNewlines)
        Text(notes.isEmpty ? L10n.tr("updater.notes.empty") : notes)
          .font(.system(size: 12))
          .foregroundStyle(.secondary)
          .textSelection(.enabled)
          .frame(maxWidth: .infinity, alignment: .leading)
      }
    }
  }

  // MARK: - Footer

  private var footerBar: some View {
    HStack {
      Text(
        updateManager.automaticallyChecksForUpdates
          ? L10n.tr("updater.footer.autoOn", updateManager.checkInterval.displayName)
          : L10n.tr("updater.footer.autoOff")
      )
      .font(.system(size: 11.5))
      .foregroundStyle(.secondary)

      Spacer()

      GlassBubbleButton(
        L10n.tr("common.later"),
        systemImage: "clock"
      ) {
        updateManager.dismissUpdateBanner()
        onClose()
      }
    }
    .padding(.horizontal, 20)
    .padding(.vertical, 12)
  }

  private static func formatTimestamp(_ date: Date) -> String {
    let formatter = DateFormatter()
    formatter.dateFormat = "yyyy-MM-dd HH:mm"
    return formatter.string(from: date)
  }
}
