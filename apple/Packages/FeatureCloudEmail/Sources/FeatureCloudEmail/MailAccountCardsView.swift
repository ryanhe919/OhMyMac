// 渲染已连接通用 IMAPS 993 / Gmail BYO OAuth 邮箱账号状态卡、TLS 徽章与扫描/断开操作按钮。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示多邮箱账号连接卡片、可清理估算空间、TLS 安全标识及扫描/抹除钥匙串操作入口。
struct MailAccountCardsView: View {
  let accounts: [MailAccountSnapshot]
  let selectedAccountID: String?
  let scanningAccountIDs: Set<String>
  let isLocked: Bool
  let onSelectAccount: (String) -> Void
  let onScanAccount: (String) -> Void
  let onDisconnectAccount: (MailAccountSnapshot) -> Void

  @Environment(\.macLayout) private var layout

  var body: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 1 : min(max(accounts.count, 1), 3)
    )
    LazyVGrid(columns: columns, spacing: 10) {
      ForEach(accounts) { account in
        accountCard(account)
      }
    }
  }

  /// 渲染单个已连接邮箱账号的液态玻璃卡片。
  private func accountCard(_ account: MailAccountSnapshot) -> some View {
    let isSelected = selectedAccountID == account.id
    let tint = account.profile.provider.mailThemeTint
    let isAccountScanning = scanningAccountIDs.contains(account.id)

    return GlassSurfaceCard(
      padding: 12,
      cornerRadius: 15,
      tint: isSelected ? tint : nil,
      isHighlighted: isSelected
    ) {
      VStack(alignment: .leading, spacing: 9) {
        HStack(alignment: .center, spacing: 8) {
          Image(systemName: account.profile.provider.systemImage)
            .font(.system(size: 13.5, weight: .semibold))
            .foregroundStyle(tint)
            .frame(width: 28, height: 28)
            .background(
              tint.opacity(0.14),
              in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )

          VStack(alignment: .leading, spacing: 1) {
            TruncatedTooltipText(
              account.profile.provider.displayName,
              font: .system(size: 12.5, weight: .semibold),
              color: Theme.ink
            )
            TruncatedTooltipText(
              account.profile.email,
              font: .system(size: 10.5),
              color: Theme.detail
            )
          }
          .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

          StatusBadge(
            account.profile.authKind.badgeTitle,
            systemImage: "lock.fill",
            tint: Theme.safeEmerald,
            maxWidth: 112
          )
        }

        HStack(spacing: 8) {
          Text(
            L10n.tr(
              "mail.account.stats",
              Int64(account.scannedMessageCount),
              CloudFormatting.formatBytes(account.reclaimableBytes)
            )
          )
          .font(.system(size: 11, weight: .medium).monospacedDigit())
          .foregroundStyle(Theme.ink)
          .lineLimit(1)

          Spacer(minLength: 4)

          Text("\(account.profile.imapHost):\(account.profile.imapPort)")
            .font(.system(size: 10, design: .monospaced))
            .foregroundStyle(Theme.detail)
            .lineLimit(1)
            .truncationMode(.middle)
        }

        HStack(spacing: 8) {
          GlassBubbleButton(
            L10n.tr("mail.action.scan"),
            systemImage: "arrow.clockwise",
            tint: tint,
            isSpinning: isAccountScanning,
            isDisabled: isLocked || isAccountScanning
          ) {
            onScanAccount(account.id)
          }
          .fixedSize()

          Spacer(minLength: 4)

          GlassBubbleButton(
            L10n.tr("mail.action.disconnect"),
            systemImage: "key.slash",
            tint: Theme.dangerCoral,
            isDisabled: isLocked || isAccountScanning
          ) {
            onDisconnectAccount(account)
          }
          .fixedSize()
        }
      }
    }
    .contentShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
    .onTapGesture {
      onSelectAccount(account.id)
    }
  }
}
