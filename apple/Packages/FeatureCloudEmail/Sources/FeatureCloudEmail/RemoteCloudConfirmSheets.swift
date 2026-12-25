// 提供第三方云盘“移入云端回收站（可逆）”与“断开并吊销授权”双确认弹窗。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示冻结选区中待移入云端回收站文件清单及可逆安全保障说明的确认弹窗。
public struct RemoteCloudTrashConfirmSheet: View {
  let confirmation: RemoteCloudTrashConfirmation
  let isMutating: Bool
  let errorMessage: String?
  let onConfirm: () -> Void
  let onCancel: () -> Void

  /// 初始化移入云端回收站确认弹窗视图。
  public init(
    confirmation: RemoteCloudTrashConfirmation,
    isMutating: Bool,
    errorMessage: String?,
    onConfirm: @escaping () -> Void,
    onCancel: @escaping () -> Void
  ) {
    self.confirmation = confirmation
    self.isMutating = isMutating
    self.errorMessage = errorMessage
    self.onConfirm = onConfirm
    self.onCancel = onCancel
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 12) {
        Image(systemName: "arrow.uturn.backward.circle.fill")
          .font(.system(size: 20, weight: .semibold))
          .foregroundStyle(Theme.safeEmerald)
          .frame(width: 40, height: 40)
          .background(
            Theme.safeEmerald.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("cloud.direct.confirmTrash.title"))
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(
            L10n.tr(
              "cloud.direct.confirmTrash.subtitle",
              Int64(confirmation.items.count),
              CloudFormatting.formatBytes(confirmation.totalBytes)
            )
          )
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.detail)
        }
      }

      GlassSurfaceCard(padding: 12, cornerRadius: 13, tint: Theme.safeEmerald) {
        HStack(alignment: .top, spacing: 10) {
          Image(systemName: "checkmark.shield.fill")
            .foregroundStyle(Theme.safeEmerald)
          Text(L10n.tr("cloud.direct.confirmTrash.guarantee"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.ink)
            .fixedSize(horizontal: false, vertical: true)
        }
      }

      ScrollView {
        MacGroup(cornerRadius: 12, horizontalPadding: 10) {
          ForEach(Array(confirmation.items.enumerated()), id: \.element.id) { index, file in
            if index > 0 {
              MacRule()
            }
            HStack(spacing: 8) {
              Image(systemName: file.provider.systemImage)
                .font(.system(size: 12.5))
                .foregroundStyle(file.provider.remoteThemeTint)

              VStack(alignment: .leading, spacing: 2) {
                TruncatedTooltipText(
                  file.name,
                  font: .system(size: 12.5, weight: .medium),
                  color: Theme.ink
                )
                TruncatedTooltipText(
                  "\(file.provider.displayName) · \(file.pathDisplay)",
                  font: .system(size: 11),
                  color: Theme.detail,
                  truncationMode: .middle
                )
              }
              .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

              Text(CloudFormatting.formatBytes(file.sizeBytes))
                .font(.system(size: 12, weight: .medium).monospacedDigit())
                .foregroundStyle(Theme.detail)
            }
            .padding(.vertical, 6)
          }
        }
      }
      .frame(maxHeight: 220)

      if let errorMessage {
        GlassSurfaceCard(padding: 10, cornerRadius: 12, tint: Theme.dangerCoral) {
          HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
              .foregroundStyle(Theme.dangerCoral)
            Text(errorMessage)
              .font(.system(size: 12))
              .foregroundStyle(Theme.ink)
              .fixedSize(horizontal: false, vertical: true)
          }
        }
      }

      HStack {
        Spacer()
        Button(L10n.tr("common.cancel")) {
          onCancel()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(isMutating)

        Button(
          isMutating
            ? L10n.tr("cloud.direct.confirmTrash.executing")
            : L10n.tr("cloud.direct.confirmTrash.confirm", Int64(confirmation.items.count))
        ) {
          onConfirm()
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(isMutating || confirmation.items.isEmpty)
      }
    }
    .padding(20)
    .frame(width: 540)
    .macSheetSurface()
    .interactiveDismissDisabled(isMutating)
  }
}

/// 确认断开第三方云盘 OAuth 授权、吊销远端令牌并彻底清空本机钥匙串与内存缓存的弹窗。
public struct RemoteCloudDisconnectConfirmSheet: View {
  let provider: RemoteCloudProvider
  let isMutating: Bool
  let onConfirm: () -> Void
  let onCancel: () -> Void

  /// 初始化断开授权与吊销确认弹窗视图。
  public init(
    provider: RemoteCloudProvider,
    isMutating: Bool,
    onConfirm: @escaping () -> Void,
    onCancel: @escaping () -> Void
  ) {
    self.provider = provider
    self.isMutating = isMutating
    self.onConfirm = onConfirm
    self.onCancel = onCancel
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 12) {
        Image(systemName: "key.slash.fill")
          .font(.system(size: 20, weight: .semibold))
          .foregroundStyle(Theme.dangerCoral)
          .frame(width: 40, height: 40)
          .background(
            Theme.dangerCoral.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("cloud.direct.confirmDisconnect.title", provider.displayName))
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("cloud.direct.confirmDisconnect.subtitle"))
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
      }

      GlassSurfaceCard(padding: 12, cornerRadius: 13, tint: Theme.brewAmber) {
        HStack(alignment: .top, spacing: 10) {
          Image(systemName: "shield.lefthalf.filled")
            .foregroundStyle(Theme.brewAmber)
          Text(
            provider.supportsServerRevocation
              ? L10n.tr("cloud.direct.confirmDisconnect.revokeDetail")
              : L10n.tr("cloud.direct.confirmDisconnect.localOnlyDetail")
          )
          .font(.system(size: 12))
          .foregroundStyle(Theme.ink)
          .fixedSize(horizontal: false, vertical: true)
        }
      }

      HStack {
        Spacer()
        Button(L10n.tr("common.cancel")) {
          onCancel()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(isMutating)

        Button(
          isMutating
            ? L10n.tr("cloud.direct.confirmDisconnect.executing")
            : L10n.tr("cloud.direct.confirmDisconnect.confirm")
        ) {
          onConfirm()
        }
        .buttonStyle(MacButtonStyle(.destructive))
        .disabled(isMutating)
      }
    }
    .padding(20)
    .frame(width: 480)
    .macSheetSurface()
    .interactiveDismissDisabled(isMutating)
  }
}
