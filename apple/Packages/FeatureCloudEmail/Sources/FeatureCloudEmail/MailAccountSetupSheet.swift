// 新增通用 IMAPS 993 / 可选 Gmail BYO OAuth 2.0 邮箱账号配置弹窗（凭据仅存本机钥匙串）。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 提供 7 组邮箱服务商预设选择、应用专用密码安全输入与可选 Gmail BYO OAuth / 自定义 IMAPS 参数配置弹窗。
public struct MailAccountSetupSheet: View {
  let initialPreset: MailProviderPresetKind
  let presets: [MailServerPreset]
  let isConnecting: Bool
  let errorMessage: String?
  let onSubmit: (MailServerConfig, String?, String?) -> Void
  let onPresetChanged: () -> Void
  let onClose: () -> Void

  @State private var selectedPreset: MailProviderPresetKind
  @State private var emailInput: String
  @State private var appPasswordInput: String
  @State private var oauthClientIDInput: String
  @State private var customHostInput: String
  @State private var customPortInput: String

  /// 初始化新增邮箱账号配置弹窗视图。
  public init(
    initialPreset: MailProviderPresetKind = .iCloud,
    presets: [MailServerPreset] = [],
    isConnecting: Bool,
    errorMessage: String?,
    onSubmit: @escaping (MailServerConfig, String?, String?) -> Void,
    onPresetChanged: @escaping () -> Void = {},
    onClose: @escaping () -> Void
  ) {
    self.initialPreset = initialPreset
    self.presets = presets
    self.isConnecting = isConnecting
    self.errorMessage = errorMessage
    self.onSubmit = onSubmit
    self.onPresetChanged = onPresetChanged
    self.onClose = onClose
    _selectedPreset = State(initialValue: initialPreset)
    _emailInput = State(initialValue: "")
    _appPasswordInput = State(initialValue: "")
    _oauthClientIDInput = State(initialValue: "")
    _customHostInput = State(initialValue: initialPreset.defaultIMAPHost)
    _customPortInput = State(initialValue: "993")
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 13) {
      headerSection
      presetSelectorGrid
      credentialsFormSection
      serverSecurityBanner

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
    .frame(width: 560)
    .macSheetSurface()
    .interactiveDismissDisabled(isConnecting)
    .onChange(of: selectedPreset) { _, next in
      customHostInput = next.defaultIMAPHost
      customPortInput = "993"
      onPresetChanged()
    }
  }

  private var headerSection: some View {
    HStack(spacing: 12) {
      Image(systemName: "envelope.badge.shield.half.filled")
        .font(.system(size: 19, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
        .frame(width: 40, height: 40)
        .background(
          Theme.accentBlue.opacity(0.15),
          in: RoundedRectangle(cornerRadius: 12, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 3) {
        Text(L10n.tr("mail.setup.title"))
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("mail.setup.subtitle"))
          .font(.system(size: 12))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var presetSelectorGrid: some View {
    let columns = Array(repeating: GridItem(.flexible(), spacing: 7), count: 3)
    return VStack(alignment: .leading, spacing: 6) {
      Text(L10n.tr("mail.setup.providerLabel"))
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(Theme.ink)

      LazyVGrid(columns: columns, spacing: 7) {
        ForEach(MailProviderPresetKind.allCases) { kind in
          let isSelected = selectedPreset == kind
          let tint = kind.mailThemeTint
          Button {
            selectedPreset = kind
          } label: {
            HStack(spacing: 6) {
              Image(systemName: kind.systemImage)
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundStyle(isSelected ? tint : Theme.detail)
              Text(kind.displayName)
                .font(.system(size: 11.5, weight: isSelected ? .semibold : .medium))
                .lineLimit(1)
                .truncationMode(.tail)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 9)
            .padding(.vertical, 6.5)
            .foregroundStyle(isSelected ? Theme.ink : Theme.detail)
            .background(
              RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(isSelected ? tint.opacity(0.14) : Theme.field)
            )
            .overlay(
              RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(isSelected ? tint.opacity(0.55) : Theme.line, lineWidth: 1)
            )
          }
          .buttonStyle(.plain)
          .disabled(isConnecting)
        }
      }
    }
  }

  private var credentialsFormSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      VStack(alignment: .leading, spacing: 4) {
        Text(L10n.tr("mail.setup.emailLabel"))
          .font(.system(size: 12, weight: .semibold))
          .foregroundStyle(Theme.ink)
        TextField(L10n.tr("mail.setup.emailPlaceholder"), text: $emailInput)
          .textFieldStyle(.roundedBorder)
          .font(.system(size: 12.5))
          .disabled(isConnecting)
      }

      if selectedPreset.usesGmailOAuthBYO {
        VStack(alignment: .leading, spacing: 4) {
          Text(L10n.tr("mail.setup.byoClientIDLabel"))
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.ink)
          TextField(
            L10n.tr("mail.setup.byoClientIDPlaceholder"),
            text: $oauthClientIDInput
          )
          .textFieldStyle(.roundedBorder)
          .font(.system(size: 12.5, design: .monospaced))
          .disabled(isConnecting)
          Text(L10n.tr("mail.setup.byoOAuthHint"))
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
      } else {
        VStack(alignment: .leading, spacing: 4) {
          Text(L10n.tr("mail.setup.passwordLabel"))
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Theme.ink)
          SecureField(
            L10n.tr("mail.setup.passwordPlaceholder"),
            text: $appPasswordInput
          )
          .textFieldStyle(.roundedBorder)
          .font(.system(size: 12.5))
          .disabled(isConnecting)
          Text(selectedPreset.localizedAppPasswordHelpHint)
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
      }

      if selectedPreset == .customImap {
        HStack(spacing: 10) {
          VStack(alignment: .leading, spacing: 4) {
            Text(L10n.tr("mail.setup.customHostLabel"))
              .font(.system(size: 11.5, weight: .semibold))
              .foregroundStyle(Theme.ink)
            TextField("imap.example.com", text: $customHostInput)
              .textFieldStyle(.roundedBorder)
              .font(.system(size: 12, design: .monospaced))
              .disabled(isConnecting)
          }

          VStack(alignment: .leading, spacing: 4) {
            Text(L10n.tr("mail.setup.customPortLabel"))
              .font(.system(size: 11.5, weight: .semibold))
              .foregroundStyle(Theme.ink)
            TextField("993", text: $customPortInput)
              .textFieldStyle(.roundedBorder)
              .font(.system(size: 12, design: .monospaced))
              .frame(width: 84)
              .disabled(isConnecting)
          }
        }
      }
    }
  }

  private var serverSecurityBanner: some View {
    let hostDisplay =
      selectedPreset == .customImap
      ? (customHostInput.isEmpty ? "imap.example.com" : customHostInput)
      : selectedPreset.defaultIMAPHost
    let portDisplay = selectedPreset == .customImap ? customPortInput : "993"
    return GlassSurfaceCard(padding: 10, cornerRadius: 12, tint: Theme.safeEmerald) {
      HStack(spacing: 9) {
        Image(systemName: "lock.shield.fill")
          .foregroundStyle(Theme.safeEmerald)
        VStack(alignment: .leading, spacing: 2) {
          Text(L10n.tr("mail.setup.tlsSummary", hostDisplay, portDisplay))
            .font(.system(size: 11.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("mail.setup.keychainNotice"))
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer(minLength: 0)
      }
    }
  }

  private var footerButtons: some View {
    let hasEmail = !emailInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    let hasCredential =
      selectedPreset.usesGmailOAuthBYO
      ? !oauthClientIDInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      : !appPasswordInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    let canSubmit = hasEmail && hasCredential && !isConnecting

    let submitTitle =
      isConnecting
      ? L10n.tr("mail.setup.connecting")
      : (selectedPreset.usesGmailOAuthBYO
        ? L10n.tr("mail.setup.connectOAuth")
        : L10n.tr("mail.setup.connectIMAP"))

    return HStack {
      Spacer()
      Button(L10n.tr("common.cancel")) {
        onClose()
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(isConnecting)

      Button {
        let port = UInt16(customPortInput.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let config = MailServerConfig(
          preset: selectedPreset,
          email: emailInput.trimmingCharacters(in: .whitespacesAndNewlines),
          imapHost: selectedPreset == .customImap
            ? customHostInput.trimmingCharacters(in: .whitespacesAndNewlines)
            : selectedPreset.defaultIMAPHost,
          imapPort: selectedPreset == .customImap ? port : 993,
          tlsRequired: true,
          archiveMailbox: selectedPreset.defaultArchiveMailbox,
          trashMailbox: selectedPreset.defaultTrashMailbox
        )
        onSubmit(
          config,
          selectedPreset.usesGmailOAuthBYO ? nil : appPasswordInput,
          selectedPreset.usesGmailOAuthBYO ? oauthClientIDInput : nil
        )
      } label: {
        Text(submitTitle)
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(canSubmit ? Color.white : Theme.detail)
          .lineLimit(1)
          .padding(.horizontal, 16)
          .frame(height: 34)
          .background(
            Capsule().fill(canSubmit ? Theme.accentBlue : Theme.field)
          )
          .overlay(
            Capsule().strokeBorder(
              canSubmit ? Color.white.opacity(0.24) : Theme.line,
              lineWidth: 0.9
            )
          )
      }
      .buttonStyle(.plain)
      .disabled(!canSubmit)
    }
  }
}
