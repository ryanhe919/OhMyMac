// 业务工作区内联呼出的 AI 提供商快捷接入弹窗，支持即时保存密钥、连接测试与 Codex OAuth 一键登录。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 在任意扫描页未配置 AI 模型时弹出的紧凑型提供商快捷接入模态表单。
public struct AIProviderQuickSetupSheet: View {
  public static let sheetWidth: CGFloat = 520  // 快捷配置弹窗固定逻辑宽度

  @Bindable private var coordinator: AIReviewCoordinator
  private let onOpenFullPage: () -> Void
  private let onClose: () -> Void

  @State private var selectedProvider: AIProviderKind
  @State private var apiKeyInput = ""
  @State private var feedbackMessage: String?
  @State private var feedbackIsError = false
  @Environment(\.colorScheme) private var colorScheme

  /// 使用共享 AI 复核协调器、跳转完整配置页回调与关闭回调初始化快捷接入弹窗。
  public init(
    coordinator: AIReviewCoordinator,
    onOpenFullPage: @escaping () -> Void,
    onClose: @escaping () -> Void
  ) {
    self.coordinator = coordinator
    self.onOpenFullPage = onOpenFullPage
    self.onClose = onClose
    _selectedProvider = State(initialValue: coordinator.config.activeProvider)
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      headerBar
      providerPickerBar
      providerQuickFormCard
      if let message = resolvedFeedbackMessage {
        feedbackStrip(message: message.text, isError: message.isError)
      }
      privacyNoticeStrip
      footerActions
    }
    .padding(20)
    .frame(width: Self.sheetWidth)
    .macSheetSurface()
    .onChange(of: selectedProvider) { _, _ in
      apiKeyInput = ""
      feedbackMessage = nil
    }
  }

  private var headerBar: some View {
    HStack(spacing: 12) {
      Image(systemName: "sparkles")
        .font(.system(size: 16, weight: .semibold))
        .foregroundStyle(Theme.storeIndigo)
        .frame(width: 36, height: 36)
        .ohMyMacGlassBubble(
          tint: Theme.storeIndigo,
          isSelected: true,
          isInteractive: false,
          in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("ai.shell.quickSetupTitle"))
          .font(.system(size: 16, weight: .semibold, design: .rounded))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("ai.shell.quickSetupSubtitle"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      MacIconButton(L10n.tr("common.close"), symbol: "xmark", style: .close) {
        onClose()
      }
      .keyboardShortcut(.cancelAction)
    }
  }

  private var providerPickerBar: some View {
    GlassSegmentedBar(
      selection: $selectedProvider,
      options: AIProviderKind.allCases,
      compact: true,
      title: { $0.displayName }
    )
    .frame(maxWidth: .infinity, alignment: .center)
  }

  private var providerQuickFormCard: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 11) {
        HStack {
          Text(selectedProvider.displayName)
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Spacer()
          statusBadge(for: coordinator.status(for: selectedProvider))
        }

        if selectedProvider == .openAICodexOAuth {
          codexQuickControls
        } else {
          apiKeyQuickControls(for: selectedProvider)
        }
      }
    }
  }

  private var codexQuickControls: some View {
    let status = coordinator.status(for: .openAICodexOAuth)
    return VStack(alignment: .leading, spacing: 10) {
      codexQuickStatusLine(status)

      if coordinator.isSigningInCodex {
        HStack(spacing: 8) {
          ProgressView().controlSize(.small)
          Text(L10n.tr("ai.shell.codexOAuthSigningIn"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.accentBlue)
        }
      }

      HStack(spacing: 8) {
        Button {
          signInCodexQuickly()
        } label: {
          Label(AIReviewLabels.signInCodexButton, systemImage: "safari.fill")
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(coordinator.isSigningInCodex)

        Button {
          importCodexCLIQuickly()
        } label: {
          Label(AIReviewLabels.importCodexCLIButton, systemImage: "terminal")
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(coordinator.isSigningInCodex)
      }
    }
  }

  private var privacyNoticeStrip: some View {
    HStack(alignment: .top, spacing: 8) {
      Image(systemName: "lock.shield.fill")
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(Theme.safeEmerald)
        .padding(.top, 1)
      Text(AIReviewLabels.privacyMetadataOnlyNotice)
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
    .padding(.horizontal, 11)
    .padding(.vertical, 9)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Theme.soft, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
  }

  private var footerActions: some View {
    HStack(spacing: 10) {
      Button(L10n.tr("ai.shell.quickSetupOpenFullPage")) {
        onOpenFullPage()
      }
      .buttonStyle(MacButtonStyle(.secondary))

      Spacer(minLength: 8)

      Button(L10n.tr("ai.shell.quickSetupDone")) {
        onClose()
      }
      .buttonStyle(MacButtonStyle(.primary))
    }
  }

  private var resolvedFeedbackMessage: (text: String, isError: Bool)? {
    if let feedbackMessage, !feedbackMessage.isEmpty {
      return (feedbackMessage, feedbackIsError)
    }
    if let testResult = coordinator.lastConnectionTest, testResult.provider == selectedProvider {
      return (testResult.message, !testResult.succeeded)
    }
    if let authError = coordinator.authErrorMessage, !authError.isEmpty {
      return (authError, true)
    }
    return nil
  }

  /// 渲染 API Key 提供商的内联输入、模型选择与保存测试按钮。
  private func apiKeyQuickControls(for provider: AIProviderKind) -> some View {
    let status = coordinator.status(for: provider)
    return VStack(alignment: .leading, spacing: 10) {
      if case .apiKeyConfigured(let maskedHint, _) = status {
        Text(L10n.tr("ai.shell.keyConfiguredHint", maskedHint))
          .font(.system(size: 11.5, design: .monospaced))
          .foregroundStyle(Theme.safeEmerald)
      }

      SecureField(
        L10n.tr("ai.shell.apiKeyPlaceholder"),
        text: $apiKeyInput
      )
      .textFieldStyle(.plain)
      .font(.system(size: 12.5, design: .monospaced))
      .padding(.horizontal, 11)
      .frame(height: 32)
      .background(Theme.field, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
      .overlay {
        RoundedRectangle(cornerRadius: 9, style: .continuous)
          .strokeBorder(Theme.edge, lineWidth: 0.75)
      }
      .onSubmit {
        saveAndTestAPIKey(for: provider)
      }

      HStack(spacing: 10) {
        let currentModel = coordinator.config.selectedModel(for: provider)
        let presetIDs = provider.presetModels.map(\.id)
        let modelOptions =
          presetIDs.contains(currentModel) ? presetIDs : [currentModel] + presetIDs

        GlassSelectField(
          AIReviewLabels.modelLabel,
          selection: Binding(
            get: { coordinator.config.selectedModel(for: provider) },
            set: { next in
              coordinator.updateConfig { $0.setSelectedModel(next, for: provider) }
            }
          ),
          options: modelOptions,
          width: .flexible(min: 180, max: .infinity)
        ) { modelID in
          provider.presetModels.first { $0.id == modelID }?.displayName ?? modelID
        }
        .glassSelectControlHeight(34)

        Button {
          saveAndTestAPIKey(for: provider)
        } label: {
          HStack(spacing: 6) {
            if coordinator.isTestingConnection {
              ProgressView().controlSize(.small)
            }
            Text(L10n.tr("ai.shell.quickSetupSaveAndTest"))
          }
        }
        .buttonStyle(MacButtonStyle(.primary))
        .fixedSize()
        .disabled(
          coordinator.isTestingConnection
            || (apiKeyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
              && !status.isReady)
        )
      }
    }
  }

  /// 渲染 OpenAI Codex OAuth 的当前登录账号或未登录说明文本。
  @ViewBuilder
  private func codexQuickStatusLine(_ status: AIProviderAuthStatus) -> some View {
    switch status {
    case .oauthConnected(let email, let accountID, _):
      Text(L10n.tr("ai.shell.codexAccountLabel", email ?? accountID ?? "-"))
        .font(.system(size: 12, weight: .medium))
        .foregroundStyle(Theme.safeEmerald)
    case .oauthExpired:
      Text(L10n.tr("ai.shell.codexExpiredHint"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.brewAmber)
    case .unconfigured, .apiKeyConfigured:
      Text(L10n.tr("ai.shell.codexNotSignedInHint"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  /// 渲染提供商认证就绪状态徽章。
  private func statusBadge(for status: AIProviderAuthStatus) -> some View {
    let descriptor: (String, String, Color) =
      switch status {
      case .apiKeyConfigured:
        (AIReviewLabels.statusReady, "checkmark.circle.fill", Theme.safeEmerald)
      case .oauthConnected:
        (AIReviewLabels.statusConnected, "checkmark.seal.fill", Theme.safeEmerald)
      case .oauthExpired:
        (AIReviewLabels.statusExpired, "exclamationmark.triangle.fill", Theme.brewAmber)
      case .unconfigured:
        (AIReviewLabels.statusUnconfigured, "circle.dashed", Theme.brewAmber)
      }
    return StatusBadge(descriptor.0, systemImage: descriptor.1, tint: descriptor.2, maxWidth: 130)
  }

  /// 渲染快捷接入操作的结果或脱敏错误横幅。
  private func feedbackStrip(message: String, isError: Bool) -> some View {
    let tint = isError ? Theme.dangerCoral : Theme.safeEmerald
    return HStack(spacing: 8) {
      Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
        .font(.system(size: 12.5, weight: .semibold))
        .foregroundStyle(tint)
      Text(message)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(isError ? Theme.dangerCoral : Theme.ink)
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 0)
    }
    .padding(.horizontal, 11)
    .padding(.vertical, 8)
    .background(
      tint.opacity(colorScheme == .dark ? 0.16 : 0.10),
      in: RoundedRectangle(cornerRadius: 10, style: .continuous)
    )
    .overlay {
      RoundedRectangle(cornerRadius: 10, style: .continuous)
        .strokeBorder(tint.opacity(0.30), lineWidth: 0.7)
    }
  }

  /// 保存新密钥（如有输入）、设为激活提供商并立即发起连通性验证。
  private func saveAndTestAPIKey(for provider: AIProviderKind) {
    let trimmed = apiKeyInput.trimmingCharacters(in: .whitespacesAndNewlines)
    if !trimmed.isEmpty {
      do {
        try coordinator.saveAPIKey(trimmed, for: provider)
        apiKeyInput = ""
        feedbackMessage = L10n.tr("ai.shell.keySavedSuccess")
        feedbackIsError = false
      } catch {
        feedbackMessage = AITokenRedactor.redactedError(error)
        feedbackIsError = true
        return
      }
    }
    coordinator.updateConfig { $0.activeProvider = provider }
    Task {
      let result = await coordinator.testConnection(for: provider)
      feedbackMessage = result.message
      feedbackIsError = !result.succeeded
    }
  }

  /// 在快捷弹窗内一键发起 OpenAI Codex OAuth 浏览器登录并设为激活提供商。
  private func signInCodexQuickly() {
    feedbackMessage = nil
    Task {
      do {
        try await coordinator.signInWithCodexOAuth()
        coordinator.updateConfig { $0.activeProvider = .openAICodexOAuth }
        feedbackMessage = L10n.tr("ai.shell.codexConnectedSuccess")
        feedbackIsError = false
      } catch {
        feedbackMessage = AITokenRedactor.redactedError(error)
        feedbackIsError = true
      }
    }
  }

  /// 在快捷弹窗内一键导入本机 Codex CLI 凭证并设为激活提供商。
  private func importCodexCLIQuickly() {
    feedbackMessage = nil
    Task {
      do {
        try await coordinator.importCodexAuthFromLocalCLI()
        coordinator.updateConfig { $0.activeProvider = .openAICodexOAuth }
        feedbackMessage = L10n.tr("ai.shell.codexConnectedSuccess")
        feedbackIsError = false
      } catch {
        feedbackMessage = AITokenRedactor.redactedError(error)
        feedbackIsError = true
      }
    }
  }
}
