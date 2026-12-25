// 渲染 Google Drive、Microsoft OneDrive 与 Dropbox 直连账号状态、配额条与授权操作卡片。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示三大第三方云盘连接状态、认证模式徽章、云端存储配额进度条及扫描/断开操作入口。
struct RemoteCloudAccountCardsView: View {
  let accounts: [RemoteCloudAccountSnapshot]
  let selectedFilter: RemoteCloudProviderFilter
  let scanningProviders: Set<RemoteCloudProvider>
  let connectingProvider: RemoteCloudProvider?
  let isLocked: Bool
  let onSelectProvider: (RemoteCloudProvider) -> Void
  let onConnectDirect: (RemoteCloudProvider) -> Void
  let onConnectOrSetup: (RemoteCloudProvider) -> Void
  let onScanProvider: (RemoteCloudProvider) -> Void
  let onDisconnectProvider: (RemoteCloudProvider) -> Void

  @Environment(\.macLayout) private var layout

  var body: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 1 : 3
    )
    LazyVGrid(columns: columns, spacing: 10) {
      ForEach(accounts) { account in
        accountCard(account)
      }
    }
  }

  /// 根据窗口宽度渲染桌面三列卡片或窄屏单列紧凑卡片，避免任何按钮或文字截断重叠。
  private func accountCard(_ account: RemoteCloudAccountSnapshot) -> some View {
    let isSelected = selectedFilter == RemoteCloudProviderFilter.from(account.provider)
    let tint = account.provider.remoteThemeTint

    return GlassSurfaceCard(
      padding: 12,
      cornerRadius: 15,
      tint: isSelected ? tint : nil,
      isHighlighted: isSelected
    ) {
      VStack(alignment: .leading, spacing: 9) {
        headerRow(account, tint: tint)
        if account.isConnected {
          quotaProgressSection(account, tint: tint)
          connectedActionsRow(account, tint: tint)
        } else {
          disconnectedBody(account, tint: tint)
        }
      }
    }
    .contentShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
    .onTapGesture {
      if account.isConnected {
        onSelectProvider(account.provider)
      }
    }
  }

  /// 渲染卡片顶部的云盘图标、账号名称/邮箱与认证来源徽章。
  private func headerRow(_ account: RemoteCloudAccountSnapshot, tint: Color) -> some View {
    HStack(alignment: .center, spacing: 8) {
      Image(systemName: account.provider.systemImage)
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(account.isConnected ? tint : Theme.detail)
        .frame(width: 28, height: 28)
        .background(
          (account.isConnected ? tint : Theme.detail).opacity(0.14),
          in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 1) {
        TruncatedTooltipText(
          account.provider.displayName,
          font: .system(size: 12.5, weight: .semibold),
          color: Theme.ink
        )
        TruncatedTooltipText(
          account.isConnected
            ? (account.accountEmail.isEmpty
              ? L10n.tr("cloud.direct.account.connected")
              : account.accountEmail)
            : L10n.tr("cloud.direct.account.disconnected"),
          font: .system(size: 10.5),
          color: Theme.detail
        )
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      StatusBadge(
        account.authMode.badgeTitle,
        systemImage: account.isConnected ? "checkmark.shield.fill" : "key.fill",
        tint: badgeTint(for: account),
        maxWidth: 112
      )
    }
  }

  /// 渲染已连接账号的云端已用/总容量配额进度条与回收站空间占用提示。
  private func quotaProgressSection(
    _ account: RemoteCloudAccountSnapshot,
    tint: Color
  ) -> some View {
    let quota = account.quota
    let fraction = CGFloat(quota?.usageFraction ?? 0)
    let usedText = CloudFormatting.formatBytes(quota?.usedBytes ?? 0)
    let totalBytes = quota?.totalBytes ?? 0
    let trashBytes = quota?.trashBytes ?? 0

    return VStack(alignment: .leading, spacing: 5) {
      GeometryReader { proxy in
        let barWidth = max(proxy.size.width * fraction, fraction > 0 ? 4 : 0)
        ZStack(alignment: .leading) {
          Capsule().fill(Theme.line)
          Capsule()
            .fill(fraction > 0.85 ? Theme.dangerCoral : tint)
            .frame(width: barWidth)
        }
      }
      .frame(height: 5)

      HStack(spacing: 6) {
        Text(
          totalBytes > 0
            ? L10n.tr(
              "cloud.direct.account.quotaUsed",
              usedText,
              CloudFormatting.formatBytes(totalBytes)
            )
            : L10n.tr("cloud.direct.account.quotaUnknown", usedText)
        )
        .font(.system(size: 11, weight: .medium).monospacedDigit())
        .foregroundStyle(Theme.ink)
        .lineLimit(1)

        Spacer(minLength: 4)

        Text(L10n.tr("cloud.direct.account.trashQuota", CloudFormatting.formatBytes(trashBytes)))
          .font(.system(size: 10.5).monospacedDigit())
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
      }
    }
  }

  /// 渲染已连接账号底部的扫描与断开吊销操作按钮。
  private func connectedActionsRow(
    _ account: RemoteCloudAccountSnapshot,
    tint: Color
  ) -> some View {
    let isProviderScanning = scanningProviders.contains(account.provider)
    return HStack(spacing: 8) {
      GlassBubbleButton(
        L10n.tr("cloud.direct.action.scan"),
        systemImage: "arrow.clockwise",
        tint: tint,
        isProminent: false,
        isSpinning: isProviderScanning,
        isDisabled: isLocked || isProviderScanning
      ) {
        onScanProvider(account.provider)
      }
      .fixedSize()

      Spacer(minLength: 4)

      GlassBubbleButton(
        L10n.tr("cloud.direct.action.disconnect"),
        systemImage: "person.crop.circle.badge.xmark",
        tint: Theme.dangerCoral,
        isDisabled: isLocked || isProviderScanning
      ) {
        onDisconnectProvider(account.provider)
      }
      .fixedSize()
    }
  }

  /// 渲染未连接账号的配置提示文本与连接/配置 BYO 操作按钮。
  private func disconnectedBody(
    _ account: RemoteCloudAccountSnapshot,
    tint: Color
  ) -> some View {
    let isReady = account.clientConfig.effectiveMode != .unconfigured
    let isConnecting = connectingProvider == account.provider
    return VStack(alignment: .leading, spacing: 8) {
      Text(
        isReady
          ? L10n.tr("cloud.direct.account.readyToConnect")
          : L10n.tr("cloud.direct.account.needsClientID")
      )
      .font(.system(size: 11))
      .foregroundStyle(Theme.detail)
      .lineLimit(1)

      HStack(spacing: 8) {
        GlassBubbleButton(
          isReady
            ? L10n.tr("cloud.direct.action.connect")
            : L10n.tr("cloud.direct.action.configureBYO"),
          systemImage: isReady ? "person.crop.circle.badge.checkmark" : "key.fill",
          tint: tint,
          isProminent: isReady,
          isSpinning: isConnecting,
          isDisabled: isLocked || isConnecting
        ) {
          if isReady {
            onConnectDirect(account.provider)
          } else {
            onConnectOrSetup(account.provider)
          }
        }
        .fixedSize()

        if isReady {
          MacIconButton(
            L10n.tr("cloud.direct.action.editOAuthSetup"),
            symbol: "key.fill",
            style: .quiet
          ) {
            onConnectOrSetup(account.provider)
          }
          .disabled(isLocked || isConnecting)
        }

        Spacer(minLength: 0)
      }
    }
  }

  /// 计算账号认证模式徽章所使用的语义高亮色。
  private func badgeTint(for account: RemoteCloudAccountSnapshot) -> Color {
    if account.isConnected {
      return Theme.safeEmerald
    }
    switch account.authMode {
    case .official: return Theme.accentBlue
    case .byo: return Theme.storeIndigo
    case .unconfigured: return Theme.brewAmber
    }
  }
}
