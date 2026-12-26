// 偏好设置窗口中的 AI 智能复核同步配置分区，展示当前提供商、模型状态与快捷隐私选项。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 嵌入偏好设置窗口的 AI 模型状态摘要与快捷隐私开关分区视图。
public struct SettingsAIReviewSection: View {
  @Bindable private var coordinator: AIReviewCoordinator
  private let onOpenAIConfig: (() -> Void)?

  /// 使用共享 AI 复核协调器与可选完整配置页跳转回调初始化设置分区视图。
  public init(
    coordinator: AIReviewCoordinator,
    onOpenAIConfig: (() -> Void)? = nil
  ) {
    self.coordinator = coordinator
    self.onOpenAIConfig = onOpenAIConfig
  }

  public var body: some View {
    let status = coordinator.status(for: coordinator.config.activeProvider)
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("ai.shell.settingsSectionTitle"))
        Spacer()
        Label(
          statusTitle(for: status),
          systemImage: status.isReady ? "checkmark.circle.fill" : "exclamationmark.circle"
        )
        .font(.system(size: 11, weight: .medium))
        .foregroundStyle(status.isReady ? Theme.safeEmerald : Theme.brewAmber)
      }

      MacGroup {
        VStack(spacing: 0) {
          activeProviderRow(isReady: status.isReady)
          MacRule()
          thumbnailToggleRow
          MacRule()
          languageModeRow
        }
      }
    }
  }

  private var thumbnailToggleRow: some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(AIReviewLabels.allowThumbnailsLabel)
          .fontWeight(.medium)
        Text(AIReviewLabels.privacyThumbnailOptInNotice)
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Toggle(
        AIReviewLabels.allowThumbnailsLabel,
        isOn: Binding(
          get: { coordinator.config.allowSimilarImageThumbnails },
          set: { enabled in
            coordinator.updateConfig { $0.allowSimilarImageThumbnails = enabled }
          }
        )
      )
      .labelsHidden()
      .toggleStyle(.switch)
    }
    .padding(.vertical, 9)
  }

  private var languageModeRow: some View {
    HStack(spacing: 12) {
      Text(AIReviewLabels.languageModeLabel)
        .fontWeight(.medium)
      Spacer(minLength: 8)
      Picker(
        AIReviewLabels.languageModeLabel,
        selection: Binding(
          get: { coordinator.config.responseLanguageMode },
          set: { mode in
            coordinator.updateConfig { $0.responseLanguageMode = mode }
          }
        )
      ) {
        ForEach(AIResponseLanguageMode.allCases) { mode in
          Text(mode.displayName).tag(mode)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 155)
    }
    .padding(.vertical, 8)
  }

  /// 渲染当前激活 AI 提供商、模型标识以及打开完整配置页的操作行。
  private func activeProviderRow(isReady: Bool) -> some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("ai.shell.settingsActiveProvider"))
          .fontWeight(.medium)
        TruncatedTooltipText(
          L10n.tr(
            "ai.shell.activeModelCaption",
            coordinator.config.activeProvider.displayName,
            coordinator.activeModelID()
          ),
          font: .system(size: 11, design: .monospaced),
          color: Theme.detail,
          truncationMode: .middle
        )
      }
      Spacer(minLength: 8)
      if let onOpenAIConfig {
        Button(L10n.tr("ai.shell.settingsOpenFullConfig")) {
          onOpenAIConfig()
        }
        .buttonStyle(MacButtonStyle(isReady ? .secondary : .primary))
      }
    }
    .padding(.vertical, 10)
  }

  /// 返回当前激活 AI 提供商认证状态对应的简洁本地化文本。
  private func statusTitle(for status: AIProviderAuthStatus) -> String {
    switch status {
    case .apiKeyConfigured:
      return AIReviewLabels.statusReady
    case .oauthConnected:
      return AIReviewLabels.statusConnected
    case .oauthExpired:
      return AIReviewLabels.statusExpired
    case .unconfigured:
      return AIReviewLabels.statusUnconfigured
    }
  }
}
