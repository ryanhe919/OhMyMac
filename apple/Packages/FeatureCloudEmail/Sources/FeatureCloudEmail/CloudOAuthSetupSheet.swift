// 第三方云盘 OAuth 2.0 PKCE 官方凭证槽位与自备公开 BYO Client ID 配置弹窗。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 提供提供方切换、官方槽位状态、BYO 公开 Client ID 编辑、回调 URI 复制及浏览器 PKCE 登录的配置弹窗。
public struct CloudOAuthSetupSheet: View {
  let initialProvider: RemoteCloudProvider
  let statusProvider: (RemoteCloudProvider) -> RemoteCloudClientConfigStatus
  let isConnecting: Bool
  let errorMessage: String?
  let onSaveBYO: (String, RemoteCloudProvider) -> Bool
  let onClearBYO: (RemoteCloudProvider) -> Void
  let onConnect: (RemoteCloudProvider) -> Void
  let onProviderChanged: () -> Void
  let onClose: () -> Void

  @State private var selectedProvider: RemoteCloudProvider
  @State private var byoInput: String
  @State private var didCopyURI = false

  /// 初始化第三方云盘 OAuth 2.0 PKCE 配置弹窗视图。
  public init(
    initialProvider: RemoteCloudProvider,
    statusProvider: @escaping (RemoteCloudProvider) -> RemoteCloudClientConfigStatus,
    isConnecting: Bool,
    errorMessage: String?,
    onSaveBYO: @escaping (String, RemoteCloudProvider) -> Bool,
    onClearBYO: @escaping (RemoteCloudProvider) -> Void,
    onConnect: @escaping (RemoteCloudProvider) -> Void,
    onProviderChanged: @escaping () -> Void = {},
    onClose: @escaping () -> Void
  ) {
    self.initialProvider = initialProvider
    self.statusProvider = statusProvider
    self.isConnecting = isConnecting
    self.errorMessage = errorMessage
    self.onSaveBYO = onSaveBYO
    self.onClearBYO = onClearBYO
    self.onConnect = onConnect
    self.onProviderChanged = onProviderChanged
    self.onClose = onClose
    _selectedProvider = State(initialValue: initialProvider)
    _byoInput = State(initialValue: statusProvider(initialProvider).byoClientID ?? "")
  }

  private var currentStatus: RemoteCloudClientConfigStatus {
    statusProvider(selectedProvider)
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      headerSection
      providerSelectorSection
      officialSlotCard
      byoInputSection
      redirectURISection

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

      footerButtons
    }
    .padding(20)
    .frame(width: 540)
    .macSheetSurface()
    .interactiveDismissDisabled(isConnecting)
    .onChange(of: selectedProvider) { _, next in
      byoInput = statusProvider(next).byoClientID ?? ""
      didCopyURI = false
      onProviderChanged()
    }
  }

  private var headerSection: some View {
    HStack(spacing: 12) {
      Image(systemName: "key.horizontal.fill")
        .font(.system(size: 19, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
        .frame(width: 40, height: 40)
        .background(
          Theme.accentBlue.opacity(0.15),
          in: RoundedRectangle(cornerRadius: 12, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 3) {
        Text(L10n.tr("cloud.direct.setup.title"))
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("cloud.direct.setup.subtitle"))
          .font(.system(size: 12))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var providerSelectorSection: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(L10n.tr("cloud.direct.setup.providerLabel"))
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(Theme.ink)

      GlassSegmentedBar(
        selection: $selectedProvider,
        options: RemoteCloudProvider.allCases,
        compact: false,
        title: \.displayName,
        icon: \.systemImage
      )
      .disabled(isConnecting)
    }
  }

  private var officialSlotCard: some View {
    let isReady = currentStatus.effectiveMode != .unconfigured
    let tint = isReady ? Theme.safeEmerald : Theme.brewAmber
    let subtitle: String =
      if currentStatus.byoClientID != nil {
        L10n.tr("cloud.direct.setup.byoConfigured")
      } else if currentStatus.officialClientID != nil {
        L10n.tr("cloud.direct.setup.officialConfigured")
      } else {
        L10n.tr("cloud.direct.setup.officialPending")
      }

    return GlassSurfaceCard(padding: 11, cornerRadius: 13, tint: tint) {
      HStack(spacing: 10) {
        Image(systemName: isReady ? "checkmark.seal.fill" : "wrench.and.screwdriver.fill")
          .foregroundStyle(tint)
        VStack(alignment: .leading, spacing: 2) {
          Text(L10n.tr("cloud.direct.setup.officialSlotTitle"))
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(subtitle)
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer(minLength: 4)
        StatusBadge(
          currentStatus.effectiveMode.badgeTitle,
          systemImage: "shield.fill",
          tint: tint,
          maxWidth: 125
        )
      }
    }
  }

  private var byoInputSection: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(L10n.tr("cloud.direct.setup.byoLabel"))
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(Theme.ink)

      HStack(spacing: 8) {
        TextField(L10n.tr("cloud.direct.setup.byoPlaceholder"), text: $byoInput)
          .textFieldStyle(.roundedBorder)
          .font(.system(size: 12.5, design: .monospaced))
          .disabled(isConnecting)

        Button(L10n.tr("cloud.direct.setup.saveBYO")) {
          _ = onSaveBYO(byoInput, selectedProvider)
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(isConnecting || byoInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        .fixedSize()

        if currentStatus.byoClientID != nil {
          Button(L10n.tr("cloud.direct.setup.clearBYO")) {
            onClearBYO(selectedProvider)
            byoInput = ""
          }
          .buttonStyle(MacButtonStyle(.link))
          .disabled(isConnecting)
          .fixedSize()
        }
      }

      Text(L10n.tr("cloud.direct.setup.byoHint"))
        .font(.system(size: 11))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  private var redirectURISection: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(L10n.tr("cloud.direct.setup.redirectLabel"))
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(Theme.ink)

      HStack(spacing: 8) {
        Text(currentStatus.redirectURI)
          .font(.system(size: 11.5, design: .monospaced))
          .foregroundStyle(Theme.ink)
          .lineLimit(1)
          .truncationMode(.middle)
          .padding(.horizontal, 10)
          .padding(.vertical, 7)
          .frame(maxWidth: .infinity, alignment: .leading)
          .background(
            Theme.field,
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
          )

        Button(
          didCopyURI
            ? L10n.tr("cloud.direct.setup.copied")
            : L10n.tr("cloud.direct.setup.copyURI")
        ) {
          NSPasteboard.general.clearContents()
          NSPasteboard.general.setString(currentStatus.redirectURI, forType: .string)
          didCopyURI = true
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .fixedSize()
      }

      Text(
        selectedProvider == .googleDrive
          ? L10n.tr("cloud.direct.setup.googleLoopbackHint")
          : L10n.tr("cloud.direct.setup.customSchemeHint")
      )
      .font(.system(size: 11))
      .foregroundStyle(Theme.detail)
      .fixedSize(horizontal: false, vertical: true)
    }
  }

  private var footerButtons: some View {
    let canConnect = currentStatus.effectiveClientID != nil
    return HStack {
      Spacer()
      Button(L10n.tr("common.close")) {
        onClose()
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(isConnecting)

      Button(
        isConnecting
          ? L10n.tr("cloud.direct.setup.signingIn")
          : L10n.tr("cloud.direct.setup.signInBrowser")
      ) {
        onConnect(selectedProvider)
      }
      .buttonStyle(MacButtonStyle(.primary))
      .disabled(isConnecting || !canConnect)
    }
  }
}
