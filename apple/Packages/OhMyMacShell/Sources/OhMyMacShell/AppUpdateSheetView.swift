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
          Text("OhMyMac 软件更新")
            .font(.system(size: 16.5, weight: .semibold, design: .rounded))
            .lineLimit(1)

          StatusBadge(
            "当前 v\(updateManager.currentVersion.description)",
            tint: .secondary,
            maxWidth: 130
          )
        }

        Text("发布源：\(updateManager.repository)")
          .font(.system(size: 11.5))
          .foregroundStyle(.secondary)
          .lineLimit(1)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      GlassBubbleButton(
        systemImage: "xmark",
        tooltip: "关闭更新窗口",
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
            Text("准备检查更新")
              .font(.system(size: 14, weight: .semibold))
            Text("点击下方按钮从 GitHub Releases 检测最新发布的 .dmg 安装包。")
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
          }
          Spacer(minLength: 8)
          GlassBubbleButton(
            "立即检查",
            systemImage: "arrow.clockwise",
            tint: OhMyMacTheme.accentBlue,
            isProminent: true,
            fixedWidth: 108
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
            Text("正在检查新版本…")
              .font(.system(size: 14, weight: .semibold))
            Text("正在向 GitHub Releases 查询最新版本与 .dmg 资产。")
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
            Text("当前已是最新版本 (v\(currentVersion.description))")
              .font(.system(size: 14, weight: .semibold))
            Text("上次检查时间：\(Self.formatTimestamp(checkedAt))")
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
          }
          Spacer(minLength: 8)
          GlassBubbleButton(
            "重新检查",
            systemImage: "arrow.clockwise",
            fixedWidth: 104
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
                Text("发现新版本 v\(release.version.description)")
                  .font(.system(size: 15, weight: .semibold))
                if release.isPrerelease {
                  StatusBadge("Pre-release", tint: OhMyMacTheme.brewAmber)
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
                "下载 .dmg 安装包",
                systemImage: "arrow.down.circle.fill",
                tint: OhMyMacTheme.accentBlue,
                isProminent: true
              ) {
                Task { await updateManager.downloadAvailableUpdate() }
              }
            }

            GlassBubbleButton(
              "前往 Release 页面",
              systemImage: "safari"
            ) {
              updateManager.openReleasePage()
            }

            Spacer()

            GlassBubbleButton(
              "跳过此版本",
              systemImage: "forward.end",
              tooltip: "不再自动提醒升级到 v\(release.version.description)"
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
            Text("正在下载 \(release.dmgAsset?.name ?? release.tagName)…")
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
              : "计算中"
            Text("\(receivedText) / \(totalText)")
              .font(.system(size: 11.5))
              .monospacedDigit()
              .foregroundStyle(.secondary)
            Spacer()
            GlassBubbleButton(
              "取消下载",
              systemImage: "xmark.circle",
              fixedWidth: 100
            ) {
              updateManager.cancelDownload()
            }
          }
        }
      }

    case .verifying(let release):
      GlassSurfaceCard(padding: 16, cornerRadius: 16, tint: OhMyMacTheme.accentBlue) {
        HStack(spacing: 12) {
          ProgressView()
            .controlSize(.small)
          VStack(alignment: .leading, spacing: 3) {
            Text("正在校验安装包完整性…")
              .font(.system(size: 13.5, weight: .semibold))
            Text("正在核对 \(release.dmgAsset?.name ?? release.tagName) 的 SHA-256 摘要。")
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
                Text("v\(release.version.description) 安装包已就绪")
                  .font(.system(size: 14, weight: .semibold))
                StatusBadge(
                  sha256Verified ? "SHA-256 校验通过" : "已下载到本地",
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

          Text("点击“打开 .dmg 安装包”挂载镜像后，将 OhMyMac.app 拖入 Applications 覆盖即可完成更新。")
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)

          HStack(spacing: 8) {
            GlassBubbleButton(
              "打开 .dmg 安装包",
              systemImage: "arrow.up.right.square.fill",
              tint: OhMyMacTheme.safeEmerald,
              isProminent: true
            ) {
              updateManager.openDownloadedInstaller()
            }

            GlassBubbleButton(
              "在 Finder 中显示",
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
            Text("检查或下载更新失败")
              .font(.system(size: 14, weight: .semibold))
          }
          Text(message)
            .font(.system(size: 12))
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
          HStack(spacing: 8) {
            GlassBubbleButton(
              "重试检查",
              systemImage: "arrow.clockwise",
              tint: OhMyMacTheme.accentBlue,
              isProminent: true
            ) {
              Task { await updateManager.checkForUpdates(userInitiated: true) }
            }
            GlassBubbleButton(
              "打开 Releases 页面",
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
          Text("更新日志 (\(release.tagName))")
            .font(.system(size: 13.5, weight: .semibold))
          Spacer()
          if let publishedAt = release.publishedAt {
            Text(Self.formatTimestamp(publishedAt))
              .font(.system(size: 11))
              .foregroundStyle(.secondary)
          }
        }

        let notes = release.releaseNotes.trimmingCharacters(in: .whitespacesAndNewlines)
        Text(notes.isEmpty ? "该版本未填写更新说明，可前往 GitHub Release 页面查看详细提交记录。" : notes)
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
          ? "自动检查：\(updateManager.checkInterval.displayName)"
          : "自动检查更新已关闭"
      )
      .font(.system(size: 11.5))
      .foregroundStyle(.secondary)

      Spacer()

      GlassBubbleButton(
        "稍后",
        systemImage: "clock",
        fixedWidth: 84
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
