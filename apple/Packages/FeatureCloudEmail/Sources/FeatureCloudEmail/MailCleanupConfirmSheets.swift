// 提供邮箱清理三大确认弹窗：可逆归档/移入废纸篓确认、RFC 8058 一键安全退订确认与断开抹除钥匙串确认。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示冻结选区中待归档或移入邮箱废纸篓邮件清单及 100% 可逆安全保障的确认弹窗。
public struct MailCleanupActionConfirmSheet: View {
  let confirmation: MailCleanupConfirmation
  let isMutating: Bool
  let errorMessage: String?
  let onConfirm: () -> Void
  let onCancel: () -> Void

  /// 初始化可逆邮箱清理动作确认弹窗视图。
  public init(
    confirmation: MailCleanupConfirmation,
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
    let isArchive = confirmation.action == .archive
    let tint = isArchive ? Theme.safeEmerald : Theme.accentBlue

    return VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 12) {
        Image(systemName: isArchive ? "archivebox.fill" : "arrow.uturn.backward.circle.fill")
          .font(.system(size: 20, weight: .semibold))
          .foregroundStyle(tint)
          .frame(width: 40, height: 40)
          .background(
            tint.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(
            isArchive
              ? L10n.tr("mail.confirm.archiveTitle")
              : L10n.tr("mail.confirm.trashTitle")
          )
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.ink)
          Text(
            L10n.tr(
              "mail.confirm.actionSubtitle",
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
          Text(
            isArchive
              ? L10n.tr("mail.confirm.archiveGuarantee")
              : L10n.tr("mail.confirm.trashGuarantee")
          )
          .font(.system(size: 12))
          .foregroundStyle(Theme.ink)
          .fixedSize(horizontal: false, vertical: true)
        }
      }

      ScrollView {
        MacGroup(cornerRadius: 12, horizontalPadding: 10) {
          ForEach(Array(confirmation.items.enumerated()), id: \.element.id) { index, item in
            if index > 0 {
              MacRule()
            }
            HStack(spacing: 8) {
              Image(systemName: item.provider.systemImage)
                .font(.system(size: 12.5))
                .foregroundStyle(item.provider.mailThemeTint)

              VStack(alignment: .leading, spacing: 2) {
                TruncatedTooltipText(
                  item.message.subject.isEmpty
                    ? L10n.tr("mail.message.noSubject")
                    : item.message.subject,
                  font: .system(size: 12.5, weight: .medium),
                  color: Theme.ink
                )
                TruncatedTooltipText(
                  "\(item.message.senderEmail) · \(item.message.mailbox)",
                  font: .system(size: 11),
                  color: Theme.detail,
                  truncationMode: .middle
                )
              }
              .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

              Text(CloudFormatting.formatBytes(item.message.sizeBytes))
                .font(.system(size: 12, weight: .medium).monospacedDigit())
                .foregroundStyle(Theme.detail)
            }
            .padding(.vertical, 6)
          }
        }
      }
      .frame(maxHeight: 200)

      if let errorMessage {
        errorInlineCard(errorMessage)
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
            ? L10n.tr("mail.confirm.executing")
            : (isArchive
              ? L10n.tr("mail.confirm.archiveButton", Int64(confirmation.items.count))
              : L10n.tr("mail.confirm.trashButton", Int64(confirmation.items.count)))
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

  /// 渲染确认弹窗内的红色脱敏错误提示卡片。
  private func errorInlineCard(_ message: String) -> some View {
    GlassSurfaceCard(padding: 10, cornerRadius: 12, tint: Theme.dangerCoral) {
      HStack(spacing: 8) {
        Image(systemName: "exclamationmark.triangle.fill")
          .foregroundStyle(Theme.dangerCoral)
        Text(message)
          .font(.system(size: 12))
          .foregroundStyle(Theme.ink)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }
}

/// 展示发件人经 SSRF 校验的 RFC 8058 一键安全 HTTPS POST 退订目标与防重定向保障的确认弹窗。
public struct MailUnsubscribeConfirmSheet: View {
  let confirmation: MailUnsubscribeConfirmation
  let isMutating: Bool
  let errorMessage: String?
  let onConfirm: () -> Void
  let onCancel: () -> Void

  /// 初始化 RFC 8058 一键安全退订确认弹窗视图。
  public init(
    confirmation: MailUnsubscribeConfirmation,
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
        Image(systemName: "envelope.badge.minus")
          .font(.system(size: 20, weight: .semibold))
          .foregroundStyle(Theme.brewAmber)
          .frame(width: 40, height: 40)
          .background(
            Theme.brewAmber.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("mail.confirmUnsub.title"))
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(
            L10n.tr(
              "mail.confirmUnsub.subtitle",
              confirmation.senderName,
              confirmation.senderEmail
            )
          )
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.detail)
        }
      }

      GlassSurfaceCard(padding: 12, cornerRadius: 13, tint: Theme.safeEmerald) {
        VStack(alignment: .leading, spacing: 6) {
          HStack(spacing: 8) {
            Image(systemName: "checkmark.shield.fill")
              .foregroundStyle(Theme.safeEmerald)
            Text(L10n.tr("mail.confirmUnsub.ssrfGuarantee"))
              .font(.system(size: 12, weight: .medium))
              .foregroundStyle(Theme.ink)
              .fixedSize(horizontal: false, vertical: true)
          }
          Text(confirmation.target.httpsURL)
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(Theme.detail)
            .lineLimit(2)
            .truncationMode(.middle)
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.field, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
      }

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
            ? L10n.tr("mail.confirmUnsub.executing")
            : L10n.tr("mail.confirmUnsub.confirm")
        ) {
          onConfirm()
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(isMutating)
      }
    }
    .padding(20)
    .frame(width: 520)
    .macSheetSurface()
    .interactiveDismissDisabled(isMutating)
  }
}

/// 确认断开邮箱账号并彻底抹除 macOS 钥匙串凭据及内存扫描缓存的弹窗。
public struct MailDisconnectConfirmSheet: View {
  let account: MailAccountSnapshot
  let isMutating: Bool
  let onConfirm: () -> Void
  let onCancel: () -> Void

  /// 初始化断开邮箱账号确认弹窗视图。
  public init(
    account: MailAccountSnapshot,
    isMutating: Bool,
    onConfirm: @escaping () -> Void,
    onCancel: @escaping () -> Void
  ) {
    self.account = account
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
          Text(L10n.tr("mail.confirmDisconnect.title", account.profile.email))
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("mail.confirmDisconnect.subtitle"))
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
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
            ? L10n.tr("mail.confirmDisconnect.executing")
            : L10n.tr("mail.confirmDisconnect.confirm")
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
