// 应用内软件更新弹窗视图，展示更新状态、下载校验、就绪提醒与自动替换重启入口。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 展示应用更新详情、下载校验状态与自动替换重启入口的模态面板视图。
public struct AppUpdateSheetView: View {
  @Bindable private var updateManager: AppUpdateManager
  private let hasActiveOperations: Bool
  private let onClose: () -> Void

  /// 初始化应用更新弹窗视图。
  public init(
    updateManager: AppUpdateManager,
    hasActiveOperations: Bool = false,
    onClose: @escaping () -> Void
  ) {
    self.updateManager = updateManager
    self.hasActiveOperations = hasActiveOperations
    self.onClose = onClose
  }

  public var body: some View {
    ZStack {
      UnifiedAppBackdrop()

      VStack(spacing: 0) {
        headerBar

        OhMyMacScrollView(trailingInset: 4) {
          VStack(alignment: .leading, spacing: 14) {
            if let installedVersion = updateManager.recentlyInstalledVersion {
              recentlyInstalledBanner(version: installedVersion)
            }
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
      .preparingInstall(let release),
      .readyToInstall(let release, _),
      .installing(let release):
      return release
    default:
      return updateManager.availableRelease
    }
  }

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
      .disabled(updateManager.isInstalling)
    }
    .padding(.horizontal, 20)
    .padding(.top, 8)
    .frame(height: 68)
  }

  private var headerIcon: String {
    switch updateManager.status {
    case .readyToInstall: "checkmark.seal.fill"
    case .installing: "arrow.triangle.2.circlepath.circle.fill"
    case .failed: "exclamationmark.triangle.fill"
    case .updateAvailable, .downloading, .verifying, .preparingInstall: "arrow.down.app.fill"
    default: "sparkles"
    }
  }

  private var headerTint: Color {
    switch updateManager.status {
    case .readyToInstall, .upToDate, .installing: OhMyMacTheme.safeEmerald
    case .failed: OhMyMacTheme.dangerCoral
    default: OhMyMacTheme.accentBlue
    }
  }

  @ViewBuilder
  private var statusCard: some View {
    switch updateManager.status {
    case .idle:
      idleCard
    case .checking:
      progressCard(
        title: L10n.tr("updater.checking.title"),
        subtitle: L10n.tr("updater.checking.subtitle"),
        tint: OhMyMacTheme.accentBlue
      )
    case .upToDate(let currentVersion, let checkedAt):
      upToDateCard(currentVersion: currentVersion, checkedAt: checkedAt)
    case .updateAvailable(let release):
      updateAvailableCard(release: release)
    case .downloading(let release, let progress, let receivedBytes, let totalBytes):
      downloadingCard(
        release: release,
        progress: progress,
        receivedBytes: receivedBytes,
        totalBytes: totalBytes
      )
    case .verifying:
      progressCard(
        title: L10n.tr("updater.verifying.title"),
        subtitle: L10n.tr("updater.verifying.subtitle"),
        tint: OhMyMacTheme.accentBlue
      )
    case .preparingInstall:
      progressCard(
        title: L10n.tr("updater.preparing.title"),
        subtitle: L10n.tr("updater.preparing.subtitle"),
        tint: OhMyMacTheme.accentBlue
      )
    case .readyToInstall(let release, let prepared):
      readyToInstallCard(release: release, prepared: prepared)
    case .installing(let release):
      progressCard(
        title: L10n.tr("updater.installing.title", release.version.description),
        subtitle: L10n.tr("updater.installing.subtitle"),
        tint: OhMyMacTheme.safeEmerald
      )
    case .failed(let message):
      failedCard(message: message)
    }
  }

  private var idleCard: some View {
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
  }

  /// 渲染重启后成功升级到新版本的确认横幅。
  private func recentlyInstalledBanner(version: String) -> some View {
    GlassSurfaceCard(
      padding: 12,
      cornerRadius: 14,
      tint: OhMyMacTheme.safeEmerald,
      isHighlighted: true
    ) {
      HStack(spacing: 10) {
        Image(systemName: "checkmark.circle.fill")
          .foregroundStyle(OhMyMacTheme.safeEmerald)
        Text(L10n.tr("updater.recentlyInstalled.banner", version))
          .font(.system(size: 12.5, weight: .medium))
        Spacer(minLength: 8)
        GlassBubbleButton(
          systemImage: "xmark",
          tooltip: L10n.tr("common.close"),
          fixedWidth: 26
        ) {
          updateManager.dismissRecentlyInstalledNotice()
        }
      }
    }
  }

  /// 渲染通用处理中进度状态卡片。
  private func progressCard(title: String, subtitle: String, tint: Color) -> some View {
    GlassSurfaceCard(padding: 16, cornerRadius: 16, tint: tint) {
      HStack(spacing: 12) {
        ProgressView()
          .controlSize(.small)
        VStack(alignment: .leading, spacing: 3) {
          Text(title)
            .font(.system(size: 13.5, weight: .semibold))
          Text(subtitle)
            .font(.system(size: 12))
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer()
      }
    }
  }

  /// 渲染当前已是最新版本的提示卡片。
  private func upToDateCard(currentVersion: SemanticVersion, checkedAt: Date) -> some View {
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
  }

  /// 渲染发现新版本时的下载与跳过操作卡片。
  private func updateAvailableCard(release: UpdateReleaseInfo) -> some View {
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
  }

  /// 渲染下载中的实时字节统计与取消按钮卡片。
  private func downloadingCard(
    release: UpdateReleaseInfo,
    progress: Double,
    receivedBytes: Int64,
    totalBytes: Int64
  ) -> some View {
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
  }

  /// 渲染更新已就绪提醒与一键自动关闭替换重启（或手动降级）卡片。
  private func readyToInstallCard(
    release: UpdateReleaseInfo,
    prepared: PreparedAppUpdate
  ) -> some View {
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
                prepared.sha256Verified
                  ? L10n.tr("updater.ready.verified")
                  : L10n.tr("updater.ready.downloaded"),
                systemImage: prepared.sha256Verified ? "checkmark.shield" : "doc.zipper",
                tint: OhMyMacTheme.safeEmerald
              )
            }
            TruncatedTooltipText(
              prepared.canAutoInstall ? prepared.targetAppURL.path : prepared.localDMGURL.path,
              font: .system(size: 11, design: .monospaced),
              color: .secondary,
              truncationMode: .middle
            )
          }
          Spacer()
        }

        Text(readyHintText(for: prepared))
          .font(.system(size: 11.5))
          .foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)

        if hasActiveOperations && prepared.canAutoInstall {
          HStack(spacing: 7) {
            Image(systemName: "exclamationmark.triangle.fill")
              .font(.system(size: 11.5))
              .foregroundStyle(OhMyMacTheme.brewAmber)
            Text(L10n.tr("updater.ready.activeOpsWarning"))
              .font(.system(size: 11.5))
              .foregroundStyle(OhMyMacTheme.brewAmber)
              .fixedSize(horizontal: false, vertical: true)
          }
        }

        readyActionButtons(for: prepared)
      }
    }
  }

  /// 生成待安装状态下的自动替换说明或手动降级原因文案。
  private func readyHintText(for prepared: PreparedAppUpdate) -> String {
    if prepared.canAutoInstall {
      return L10n.tr("updater.ready.hint")
    }
    if let reason = prepared.autoInstallUnavailableReason, !reason.isEmpty {
      return "\(reason)\n\(L10n.tr("updater.ready.manualFallbackHint"))"
    }
    return L10n.tr("updater.ready.manualFallbackHint")
  }

  /// 渲染更新就绪卡片底部的自动重启替换或手动打开安装包按钮行。
  private func readyActionButtons(for prepared: PreparedAppUpdate) -> some View {
    HStack(spacing: 8) {
      if prepared.canAutoInstall {
        GlassBubbleButton(
          L10n.tr("updater.ready.installAndRestart"),
          systemImage: "arrow.triangle.2.circlepath.circle.fill",
          tint: OhMyMacTheme.safeEmerald,
          isProminent: true
        ) {
          Task { _ = await updateManager.installPreparedUpdateAndRestart() }
        }

        GlassBubbleButton(
          L10n.tr("updater.ready.openDmg"),
          systemImage: "arrow.up.right.square"
        ) {
          updateManager.openDownloadedInstaller()
        }
      } else {
        GlassBubbleButton(
          L10n.tr("updater.ready.openDmg"),
          systemImage: "arrow.up.right.square.fill",
          tint: OhMyMacTheme.safeEmerald,
          isProminent: true
        ) {
          updateManager.openDownloadedInstaller()
        }
      }

      GlassBubbleButton(
        L10n.tr("common.showInFinder"),
        systemImage: "folder"
      ) {
        updateManager.revealDownloadedInstallerInFinder()
      }
    }
  }

  /// 渲染更新检查、下载校验或替换失败时的重试卡片。
  private func failedCard(message: String) -> some View {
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

  /// 渲染目标发行版本的更新说明卡片。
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
        if !updateManager.isReadyToInstall {
          updateManager.dismissUpdateBanner()
        }
        onClose()
      }
      .disabled(updateManager.isInstalling)
    }
    .padding(.horizontal, 20)
    .padding(.vertical, 12)
  }

  /// 将时间格式化为可读的日期时间文本。
  private static func formatTimestamp(_ date: Date) -> String {
    let formatter = DateFormatter()
    formatter.dateFormat = "yyyy-MM-dd HH:mm"
    return formatter.string(from: date)
  }
}
