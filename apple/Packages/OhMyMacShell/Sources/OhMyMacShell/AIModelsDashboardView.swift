// AI 模型与审核工作区主视图，提供状态总览、三家提供商选择、连接测试与策略历史编排。

import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 面向全应用 AI 智能复核的专用配置中心页面，统一管理三大提供商、隐私策略与复核会话历史。
public struct AIModelsDashboardView: View {
  @Bindable var coordinator: AIReviewCoordinator
  let timeZone: TimeZone

  @State var selectedProviderTab: AIProviderKind
  @State var apiKeyInput = ""
  @State var baseURLDraft: String
  @State var customModelDraft = ""
  @State var inlineFeedbackMessage: String?
  @State var inlineFeedbackIsError = false
  @FocusState var isBaseURLFieldFocused: Bool

  @Environment(\.macLayout) var layout
  @Environment(\.colorScheme) var colorScheme
  @Environment(\.accessibilityReduceMotion) var reduceMotion

  /// 使用共享 AI 复核协调器与可选时区初始化 AI 模型配置中心页面。
  public init(
    coordinator: AIReviewCoordinator,
    timeZone: TimeZone = .current
  ) {
    self.coordinator = coordinator
    self.timeZone = timeZone
    _selectedProviderTab = State(initialValue: coordinator.config.activeProvider)
    _baseURLDraft = State(initialValue: coordinator.config.openAIAPIBaseURL)
  }

  public var body: some View {
    VStack(spacing: 0) {
      toolbarHeader

      OhMyMacScrollView {
        VStack(alignment: .leading, spacing: 16) {
          activeSummaryCard
          if let banner = activeNoticeBanner {
            feedbackBanner(message: banner.message, isError: banner.isError)
          }
          if let testResult = coordinator.lastConnectionTest {
            connectionTestResultBanner(testResult)
          }
          providerSelectorStrip
          selectedProviderConfigurationCard
          privacyPolicySection
          recentSessionsSection
        }
        .frame(maxWidth: 880, alignment: .leading)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity)
      }
    }
    .onChange(of: selectedProviderTab) { previous, _ in
      if previous == .openAIAPI {
        commitBaseURLIfChanged()
      }
      apiKeyInput = ""
      customModelDraft = ""
      inlineFeedbackMessage = nil
    }
    .onChange(of: coordinator.config.openAIAPIBaseURL) { _, latest in
      if !isBaseURLFieldFocused && baseURLDraft != latest {
        baseURLDraft = latest
      }
    }
    .onDisappear {
      commitBaseURLIfChanged()
    }
  }

  private var toolbarHeader: some View {
    MacToolbar(AIReviewLabels.hubTitle) {
      Spacer()
      AIReviewActionButton(
        AIReviewLabels.testConnectionButton,
        loadingTitle: AIReviewLabels.testingConnectionButton,
        systemImage: "bolt.horizontal.circle.fill",
        tooltip: AIReviewLabels.testConnectionButton,
        tint: Theme.accentBlue,
        isLoading: coordinator.isTestingConnection,
        isProminent: true,
        isDisabled: !coordinator.status(for: selectedProviderTab).isReady
      ) {
        runConnectionTest(for: selectedProviderTab)
      }
    }
  }

  private var activeSummaryCard: some View {
    let activeStatus = coordinator.status(for: coordinator.config.activeProvider)
    let badge = statusBadgeDescriptor(for: activeStatus)
    return GlassSurfaceCard(
      padding: 16,
      cornerRadius: 18,
      tint: badge.tint,
      isHighlighted: !activeStatus.isReady
    ) {
      HStack(alignment: .center, spacing: 14) {
        Image(systemName: "brain.head.profile")
          .font(.system(size: 20, weight: .semibold))
          .foregroundStyle(badge.tint)
          .frame(width: 44, height: 44)
          .ohMyMacGlassBubble(
            tint: badge.tint,
            isSelected: true,
            isInteractive: false,
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 4) {
          HStack(spacing: 8) {
            Text(AIReviewLabels.hubTitle)
              .font(.system(size: 15, weight: .semibold))
              .foregroundStyle(Theme.ink)
            StatusBadge(badge.title, systemImage: badge.icon, tint: badge.tint, maxWidth: 160)
          }

          Text(AIReviewLabels.hubSubtitle)
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)

          TruncatedTooltipText(
            L10n.tr(
              "ai.shell.activeModelCaption",
              coordinator.config.activeProvider.displayName,
              coordinator.activeModelID()
            ),
            font: .system(size: 11.5, weight: .medium, design: .monospaced),
            color: Theme.accentBlue,
            truncationMode: .middle
          )
        }
        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
      }
    }
  }

  private var providerSelectorStrip: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack {
        MacSectionTitle(AIReviewLabels.providerLabel)
        Spacer()
        GlassSegmentedBar(
          selection: $selectedProviderTab,
          options: AIProviderKind.allCases,
          compact: layout.narrow,
          title: { $0.displayName },
          icon: { providerSymbol(for: $0) }
        )
      }

      HStack(spacing: 10) {
        ForEach(AIProviderKind.allCases) { provider in
          providerOverviewCard(provider)
        }
      }
    }
  }

  private var activeNoticeBanner: (message: String, isError: Bool)? {
    if let message = inlineFeedbackMessage, !message.isEmpty {
      return (message, inlineFeedbackIsError)
    }
    if let authError = coordinator.authErrorMessage, !authError.isEmpty {
      return (authError, true)
    }
    return nil
  }

  /// 渲染单个 AI 提供商的可点击概览卡片并标示认证与激活状态。
  private func providerOverviewCard(_ provider: AIProviderKind) -> some View {
    let isViewing = selectedProviderTab == provider
    let isActive = coordinator.config.activeProvider == provider
    let status = coordinator.status(for: provider)
    let badge = statusBadgeDescriptor(for: status)
    return Button {
      selectProviderTab(provider)
    } label: {
      GlassSurfaceCard(
        padding: 12,
        cornerRadius: 15,
        tint: isViewing ? Theme.accentBlue : (isActive ? Theme.safeEmerald : nil),
        isHighlighted: isViewing
      ) {
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 6) {
            Image(systemName: providerSymbol(for: provider))
              .font(.system(size: 13, weight: .semibold))
              .foregroundStyle(isViewing ? Theme.accentBlue : Theme.detail)
            TruncatedTooltipText(
              provider.displayName,
              font: .system(size: 12.5, weight: .semibold),
              color: Theme.ink
            )
            Spacer(minLength: 2)
            if isActive {
              StatusBadge(
                L10n.tr("ai.shell.activeProviderBadge"),
                tint: Theme.safeEmerald,
                maxWidth: 80
              )
            }
          }

          HStack(spacing: 6) {
            StatusBadge(badge.title, systemImage: badge.icon, tint: badge.tint, maxWidth: 112)
            Spacer(minLength: 4)
            TruncatedTooltipText(
              coordinator.config.selectedModel(for: provider),
              font: .system(size: 10.5, weight: .medium, design: .monospaced),
              color: Theme.detail,
              truncationMode: .middle
            )
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
      }
    }
    .buttonStyle(.plain)
    .accessibilityAddTraits(isViewing ? .isSelected : [])
  }

  /// 渲染最近一次连接测试结果的实时延迟与状态反馈横幅。
  private func connectionTestResultBanner(_ result: AIConnectionTestResult) -> some View {
    let tint = result.succeeded ? Theme.safeEmerald : Theme.dangerCoral
    return GlassSurfaceCard(padding: 11, cornerRadius: 13, tint: tint, isHighlighted: true) {
      HStack(spacing: 10) {
        Image(systemName: result.succeeded ? "checkmark.circle.fill" : "xmark.octagon.fill")
          .font(.system(size: 14, weight: .semibold))
          .foregroundStyle(tint)
        VStack(alignment: .leading, spacing: 2) {
          Text(result.message)
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(Theme.ink)
            .fixedSize(horizontal: false, vertical: true)
          Text("\(result.provider.displayName) · \(result.modelID)")
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(Theme.detail)
        }
        Spacer(minLength: 8)
        StatusBadge(
          L10n.tr("ai.shell.connectionLatency", Int64(result.latencyMillis)),
          systemImage: "clock",
          tint: tint,
          maxWidth: 100
        )
      }
    }
  }

  /// 渲染操作成功或脱敏错误的顶部内联提示条并允许手动收起。
  private func feedbackBanner(message: String, isError: Bool) -> some View {
    let tint = isError ? Theme.dangerCoral : Theme.safeEmerald
    return HStack(spacing: 9) {
      Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(tint)
      Text(message)
        .font(.system(size: 12, weight: .medium))
        .foregroundStyle(isError ? Theme.dangerCoral : Theme.ink)
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 8)
      Button(L10n.tr("ai.shell.dismissNotice")) {
        dismissNoticeBanner()
      }
      .buttonStyle(MacButtonStyle(.quiet))
      .font(.system(size: 11.5, weight: .medium))
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 9)
    .background(
      tint.opacity(colorScheme == .dark ? 0.16 : 0.10),
      in: RoundedRectangle(cornerRadius: 12, style: .continuous)
    )
    .overlay {
      RoundedRectangle(cornerRadius: 12, style: .continuous)
        .strokeBorder(tint.opacity(0.32), lineWidth: 0.75)
    }
  }

  /// 按无障碍动效偏好切换当前查看的提供商标签页。
  func selectProviderTab(_ provider: AIProviderKind) {
    if reduceMotion {
      selectedProviderTab = provider
    } else {
      withAnimation(.snappy(duration: 0.22, extraBounce: 0.04)) {
        selectedProviderTab = provider
      }
    }
  }

  /// 同时清空本地内联反馈与协调器认证错误状态，确保错误横幅点击关闭后立即消失。
  func dismissNoticeBanner() {
    inlineFeedbackMessage = nil
    coordinator.clearAuthError()
  }

  /// 对指定提供商发起异步连通性测试并同步刷新界面提示状态。
  func runConnectionTest(for provider: AIProviderKind) {
    if provider == .openAIAPI {
      commitBaseURLIfChanged()
    }
    inlineFeedbackMessage = nil
    Task {
      _ = await coordinator.testConnection(for: provider)
    }
  }

  /// 返回指定 AI 提供商对应的系统图标名称。
  func providerSymbol(for provider: AIProviderKind) -> String {
    switch provider {
    case .openAIAPI:
      return "key.fill"
    case .openAICodexOAuth:
      return "person.badge.key.fill"
    case .googleAIStudio:
      return "sparkles"
    }
  }

  /// 将提供商认证状态映射为统一的徽章文案、系统图标与语义色。
  func statusBadgeDescriptor(
    for status: AIProviderAuthStatus
  ) -> (title: String, icon: String, tint: Color) {
    switch status {
    case .apiKeyConfigured:
      return (AIReviewLabels.statusReady, "checkmark.circle.fill", Theme.safeEmerald)
    case .oauthConnected:
      return (AIReviewLabels.statusConnected, "checkmark.seal.fill", Theme.safeEmerald)
    case .oauthExpired:
      return (AIReviewLabels.statusExpired, "exclamationmark.triangle.fill", Theme.brewAmber)
    case .unconfigured:
      return (AIReviewLabels.statusUnconfigured, "circle.dashed", Theme.brewAmber)
    }
  }

  /// 将 Unix 秒级时间戳按指定时区格式化为可读日期时间文本。
  func formattedEpoch(_ epochSecs: Int64) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = timeZone
    formatter.dateFormat = "yyyy-MM-dd HH:mm"
    return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(epochSecs)))
  }
}
