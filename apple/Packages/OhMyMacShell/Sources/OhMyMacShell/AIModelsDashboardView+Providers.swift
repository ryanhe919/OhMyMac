// AI 模型配置中心的三大提供商凭证管理、端点校验与模型选择扩展视图。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension AIModelsDashboardView {
  var selectedProviderConfigurationCard: some View {
    let provider = selectedProviderTab
    let isActive = coordinator.config.activeProvider == provider
    return GlassSurfaceCard(padding: 16, cornerRadius: 18) {
      VStack(alignment: .leading, spacing: 14) {
        providerHeaderRow(provider: provider, isActive: isActive)
        MacRule()
        providerCredentialsSection(for: provider)
        MacRule()
        modelSelectionSection(
          for: provider,
          supportsFetch: provider != .openAICodexOAuth
        )
      }
    }
  }

  /// 渲染当前选中提供商详情卡的标题、说明与设为激活提供商按钮。
  private func providerHeaderRow(provider: AIProviderKind, isActive: Bool) -> some View {
    HStack(alignment: .center, spacing: 10) {
      Image(systemName: providerSymbol(for: provider))
        .font(.system(size: 16, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
        .frame(width: 34, height: 34)
        .background(
          Theme.accentBlue.opacity(0.14),
          in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 2) {
        Text(provider.displayName)
          .font(.system(size: 14.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(provider.subtitle)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      if isActive {
        StatusBadge(
          L10n.tr("ai.shell.activeProviderBadge"),
          systemImage: "checkmark.circle.fill",
          tint: Theme.safeEmerald,
          maxWidth: 110
        )
      } else {
        Button(L10n.tr("ai.shell.setAsActiveProvider")) {
          coordinator.updateConfig { $0.activeProvider = provider }
        }
        .buttonStyle(MacButtonStyle(.primary))
      }
    }
  }

  /// 根据提供商类型路由至对应的密钥或 OAuth 认证配置分区。
  @ViewBuilder
  private func providerCredentialsSection(for provider: AIProviderKind) -> some View {
    switch provider {
    case .openAIAPI:
      openAIAPICredentialsSection
    case .openAICodexOAuth:
      openAICodexOAuthSection
    case .googleAIStudio:
      googleAIStudioCredentialsSection
    }
  }

  private var openAIAPICredentialsSection: some View {
    VStack(alignment: .leading, spacing: 12) {
      apiKeyInputBlock(for: .openAIAPI)
      MacRule()
      openAIBaseURLBlock
    }
  }

  private var googleAIStudioCredentialsSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      apiKeyInputBlock(for: .googleAIStudio)
      securityNoteStrip(
        icon: "lock.shield.fill",
        text: L10n.tr("ai.shell.googleHeaderSecurityNote")
      )
    }
  }

  private var openAIBaseURLBlock: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack {
        Text(AIReviewLabels.baseURLLabel)
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Spacer()
        if baseURLDraft != AIProviderConfig.defaultOpenAIAPIBaseURL {
          Button(L10n.tr("ai.shell.resetDefaultURL")) {
            isBaseURLFieldFocused = false
            baseURLDraft = AIProviderConfig.defaultOpenAIAPIBaseURL
            coordinator.updateConfig {
              $0.openAIAPIBaseURL = AIProviderConfig.defaultOpenAIAPIBaseURL
            }
          }
          .buttonStyle(MacButtonStyle(.link))
        }
      }

      HStack(spacing: 8) {
        TextField(
          L10n.tr("ai.shell.baseURLPlaceholder"),
          text: $baseURLDraft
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
        .focused($isBaseURLFieldFocused)
        .onSubmit {
          commitBaseURL()
        }
        .onChange(of: isBaseURLFieldFocused) { wasFocused, isFocused in
          if wasFocused && !isFocused {
            commitBaseURLIfChanged()
          }
        }
      }

      securityNoteStrip(
        icon: "checkmark.shield",
        text: L10n.tr("ai.shell.baseURLHttpsNote")
      )
    }
  }

  private var openAICodexOAuthSection: some View {
    let status = coordinator.status(for: .openAICodexOAuth)
    return VStack(alignment: .leading, spacing: 11) {
      HStack(spacing: 8) {
        Text(L10n.tr("ai.shell.codexOAuthTitle"))
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        let badge = statusBadgeDescriptor(for: status)
        StatusBadge(badge.title, systemImage: badge.icon, tint: badge.tint, maxWidth: 140)
        Spacer()
      }

      codexStatusDescription(for: status)

      if coordinator.isSigningInCodex {
        HStack(spacing: 8) {
          ProgressView().controlSize(.small)
          Text(L10n.tr("ai.shell.codexOAuthSigningIn"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.accentBlue)
        }
      }

      HStack(spacing: 8) {
        Button {
          performCodexSignIn()
        } label: {
          Label(AIReviewLabels.signInCodexButton, systemImage: "safari.fill")
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(coordinator.isSigningInCodex)

        Button {
          performCodexCLIImport()
        } label: {
          Label(AIReviewLabels.importCodexCLIButton, systemImage: "terminal")
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(coordinator.isSigningInCodex)

        if status != .unconfigured {
          Button(L10n.tr("ai.shell.codexRefreshToken")) {
            performCodexRefresh()
          }
          .buttonStyle(MacButtonStyle(.secondary))
          .disabled(coordinator.isSigningInCodex)

          Button(AIReviewLabels.disconnectButton) {
            clearProviderCredential(.openAICodexOAuth)
          }
          .buttonStyle(MacButtonStyle(.destructive))
          .disabled(coordinator.isSigningInCodex)
        }
      }

      securityNoteStrip(
        icon: "doc.text.magnifyingglass",
        text: L10n.tr("ai.shell.codexImportHint")
      )
    }
  }

  /// 渲染 API Key 输入框、钥匙串保存按钮、清除凭证按钮及脱敏掩码提示。
  private func apiKeyInputBlock(for provider: AIProviderKind) -> some View {
    let status = coordinator.status(for: provider)
    return VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        Text(AIReviewLabels.apiKeyLabel)
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Spacer()
        apiKeyStatusSummary(status)
      }

      HStack(spacing: 8) {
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
          saveCurrentAPIKey(for: provider)
        }

        Button(L10n.tr("ai.shell.saveToKeychain")) {
          saveCurrentAPIKey(for: provider)
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(apiKeyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

        Button(AIReviewLabels.clearCredentialButton) {
          clearProviderCredential(provider)
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(!status.isReady)
      }
    }
  }

  /// 展示 API Key 提供商当前的脱敏掩码提示或未配置引导文案。
  @ViewBuilder
  private func apiKeyStatusSummary(_ status: AIProviderAuthStatus) -> some View {
    if case .apiKeyConfigured(let maskedHint, _) = status {
      Text(L10n.tr("ai.shell.keyConfiguredHint", maskedHint))
        .font(.system(size: 11.5, design: .monospaced))
        .foregroundStyle(Theme.safeEmerald)
    } else {
      Text(L10n.tr("ai.shell.keyNotConfiguredHint"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
    }
  }

  /// 渲染 OpenAI Codex OAuth 登录账号、令牌到期时间或未登录说明。
  @ViewBuilder
  private func codexStatusDescription(for status: AIProviderAuthStatus) -> some View {
    switch status {
    case .oauthConnected(let email, let accountID, let expiresAt):
      let identity = email ?? accountID ?? "-"
      HStack(spacing: 12) {
        Text(L10n.tr("ai.shell.codexAccountLabel", identity))
          .font(.system(size: 12, weight: .medium))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("ai.shell.codexExpiresLabel", formattedEpoch(expiresAt)))
          .font(.system(size: 11.5, design: .monospaced))
          .foregroundStyle(Theme.detail)
      }
    case .oauthExpired(let email):
      VStack(alignment: .leading, spacing: 2) {
        if let email, !email.isEmpty {
          Text(L10n.tr("ai.shell.codexAccountLabel", email))
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(Theme.ink)
        }
        Text(L10n.tr("ai.shell.codexExpiredHint"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.brewAmber)
      }
    case .unconfigured, .apiKeyConfigured:
      Text(L10n.tr("ai.shell.codexNotSignedInHint"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  /// 渲染指定提供商的预置模型卡片、远程拉取列表选择器与自定义模型输入区。
  private func modelSelectionSection(
    for provider: AIProviderKind,
    supportsFetch: Bool
  ) -> some View {
    let selectedModel = coordinator.config.selectedModel(for: provider)
    let fetchedModels = coordinator.availableModels[provider] ?? provider.presetModels.map(\.id)
    let columns = [GridItem(.adaptive(minimum: 220), spacing: 8)]
    return VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 8) {
        Text(AIReviewLabels.modelLabel)
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        StatusBadge(selectedModel, tint: Theme.accentBlue, maxWidth: 220)
        Spacer()
        if supportsFetch {
          GlassBubbleButton(
            AIReviewLabels.refreshModelsButton,
            systemImage: "arrow.clockwise",
            tint: Theme.accentBlue,
            isSpinning: coordinator.isFetchingModels,
            isDisabled: coordinator.isFetchingModels || !coordinator.status(for: provider).isReady
          ) {
            Task {
              _ = await coordinator.fetchModels(for: provider)
            }
          }
        }
      }

      Text(L10n.tr("ai.shell.presetModelsTitle"))
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.detail)

      LazyVGrid(columns: columns, alignment: .leading, spacing: 8) {
        ForEach(provider.presetModels) { preset in
          presetModelChip(preset, selected: selectedModel == preset.id, provider: provider)
        }
      }

      if supportsFetch && !fetchedModels.isEmpty {
        HStack(spacing: 10) {
          Text(L10n.tr("ai.shell.fetchedModelsTitle"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
          Spacer()
          Picker(
            L10n.tr("ai.shell.fetchedModelsTitle"),
            selection: modelBinding(for: provider)
          ) {
            ForEach(mergedModelOptions(fetchedModels, current: selectedModel), id: \.self) { id in
              Text(id).tag(id)
            }
          }
          .labelsHidden()
          .pickerStyle(.menu)
          .frame(maxWidth: 260)
        }
      }

      HStack(spacing: 8) {
        Text(L10n.tr("ai.shell.customModelTitle"))
          .font(.system(size: 12))
          .foregroundStyle(Theme.detail)
          .fixedSize()
        TextField(
          L10n.tr("ai.shell.customModelPlaceholder"),
          text: $customModelDraft
        )
        .textFieldStyle(.plain)
        .font(.system(size: 12, design: .monospaced))
        .padding(.horizontal, 10)
        .frame(height: 30)
        .background(Theme.field, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay {
          RoundedRectangle(cornerRadius: 8, style: .continuous)
            .strokeBorder(Theme.edge, lineWidth: 0.75)
        }
        .onSubmit {
          applyCustomModel(for: provider)
        }
        Button(L10n.tr("ai.shell.applyCustomModel")) {
          applyCustomModel(for: provider)
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(customModelDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
      }
    }
  }

  /// 渲染单个推荐预置模型的选择卡片按钮。
  private func presetModelChip(
    _ preset: AIModelPreset,
    selected: Bool,
    provider: AIProviderKind
  ) -> some View {
    Button {
      coordinator.updateConfig { $0.setSelectedModel(preset.id, for: provider) }
    } label: {
      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          Text(preset.displayName)
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(selected ? Theme.accentBlue : Theme.ink)
            .lineLimit(1)
          Spacer(minLength: 4)
          if selected {
            Image(systemName: "checkmark.circle.fill")
              .font(.system(size: 12, weight: .semibold))
              .foregroundStyle(Theme.accentBlue)
          }
        }
        Text(preset.id)
          .font(.system(size: 10.5, design: .monospaced))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
        Text(preset.detail)
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .lineLimit(2)
          .fixedSize(horizontal: false, vertical: true)
      }
      .padding(10)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(
        selected
          ? Theme.accentBlue.opacity(colorScheme == .dark ? 0.18 : 0.10)
          : Theme.soft,
        in: RoundedRectangle(cornerRadius: 11, style: .continuous)
      )
      .overlay {
        RoundedRectangle(cornerRadius: 11, style: .continuous)
          .strokeBorder(
            selected ? Theme.accentBlue.opacity(0.6) : Theme.edge,
            lineWidth: selected ? 1.0 : 0.75
          )
      }
    }
    .buttonStyle(.plain)
  }

  /// 渲染紧凑的传输与隐私安全提示条。
  private func securityNoteStrip(icon: String, text: String) -> some View {
    HStack(alignment: .top, spacing: 7) {
      Image(systemName: icon)
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
        .padding(.top, 1)
      Text(text)
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 8)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Theme.soft, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
  }

  /// 生成指定提供商选中模型 ID 的双向配置绑定。
  private func modelBinding(for provider: AIProviderKind) -> Binding<String> {
    Binding(
      get: { coordinator.config.selectedModel(for: provider) },
      set: { next in
        coordinator.updateConfig { $0.setSelectedModel(next, for: provider) }
      }
    )
  }

  /// 确保当前已选中模型始终出现在下拉模型选项集合中。
  private func mergedModelOptions(_ models: [String], current: String) -> [String] {
    if models.contains(current) { return models }
    return [current] + models
  }

  /// 提交并规范化自定义 OpenAI Base URL 配置更新，同步回填规整结果。
  func commitBaseURL() {
    coordinator.updateConfig { $0.openAIAPIBaseURL = baseURLDraft }
    baseURLDraft = coordinator.config.openAIAPIBaseURL
  }

  /// 仅当自定义 Base URL 输入草稿与已保存配置不一致时执行提交与规范化。
  func commitBaseURLIfChanged() {
    if baseURLDraft != coordinator.config.openAIAPIBaseURL {
      commitBaseURL()
    }
  }

  /// 保存用户输入的 API Key 至 macOS 钥匙串并清空明文输入框。
  private func saveCurrentAPIKey(for provider: AIProviderKind) {
    do {
      try coordinator.saveAPIKey(apiKeyInput, for: provider)
      apiKeyInput = ""
      inlineFeedbackMessage = L10n.tr("ai.shell.keySavedSuccess")
      inlineFeedbackIsError = false
    } catch {
      inlineFeedbackMessage = AITokenRedactor.redactedError(error)
      inlineFeedbackIsError = true
    }
  }

  /// 清除指定提供商保存在钥匙串中的凭证并反馈结果。
  private func clearProviderCredential(_ provider: AIProviderKind) {
    do {
      try coordinator.clearCredential(for: provider)
      inlineFeedbackMessage = L10n.tr("ai.shell.credentialCleared")
      inlineFeedbackIsError = false
    } catch {
      inlineFeedbackMessage = AITokenRedactor.redactedError(error)
      inlineFeedbackIsError = true
    }
  }

  /// 启动浏览器 OpenAI Codex OAuth PKCE 登录并汇报结果。
  private func performCodexSignIn() {
    inlineFeedbackMessage = nil
    Task {
      do {
        try await coordinator.signInWithCodexOAuth()
        inlineFeedbackMessage = L10n.tr("ai.shell.codexConnectedSuccess")
        inlineFeedbackIsError = false
      } catch {
        inlineFeedbackMessage = AITokenRedactor.redactedError(error)
        inlineFeedbackIsError = true
      }
    }
  }

  /// 响应显式点击从本机 Codex CLI 配置文件导入凭证。
  private func performCodexCLIImport() {
    inlineFeedbackMessage = nil
    Task {
      do {
        try await coordinator.importCodexAuthFromLocalCLI()
        inlineFeedbackMessage = L10n.tr("ai.shell.codexConnectedSuccess")
        inlineFeedbackIsError = false
      } catch {
        inlineFeedbackMessage = AITokenRedactor.redactedError(error)
        inlineFeedbackIsError = true
      }
    }
  }

  /// 主动刷新 OpenAI Codex OAuth 令牌并更新界面反馈。
  private func performCodexRefresh() {
    inlineFeedbackMessage = nil
    Task {
      do {
        try await coordinator.refreshCodexOAuth()
        inlineFeedbackMessage = L10n.tr("ai.shell.codexConnectedSuccess")
        inlineFeedbackIsError = false
      } catch {
        inlineFeedbackMessage = AITokenRedactor.redactedError(error)
        inlineFeedbackIsError = true
      }
    }
  }

  /// 将自定义模型 ID 应用到指定提供商配置并清空输入草稿。
  private func applyCustomModel(for provider: AIProviderKind) {
    let trimmed = customModelDraft.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return }
    coordinator.updateConfig { $0.setSelectedModel(trimmed, for: provider) }
    customModelDraft = ""
  }
}
