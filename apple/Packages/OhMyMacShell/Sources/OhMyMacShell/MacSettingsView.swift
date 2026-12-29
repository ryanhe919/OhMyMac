// 应用偏好设置窗口视图，提供语言、更新策略、权限状态与关于信息配置。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 应用偏好设置主视图，集中管理通用、更新、权限与关于分组。
public struct MacSettingsView: View {
  @Environment(\.dismissWindow) private var dismissWindow
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @State private var titlebarInset: CGFloat = 0
  @State private var updateManager: AppUpdateManager
  @State private var fdaStatus: FullDiskAccessStatus
  @State private var isRefreshingFDA = false
  @State private var isShowingFDAGuide = false
  @State private var localization: LocalizationStore
  @State private var brandIconStore = BrandIconStore.shared
  @State private var menuBarPreferences: MenuBarPreferences
  @State private var privilegedHelperManager: PrivilegedHelperManager
  @State private var realtimeCoordinator: RealtimeProtectionCoordinator?
  @State private var daemonCoordinator: BackgroundDaemonCoordinator?
  @State private var aiReviewCoordinator: AIReviewCoordinator
  private let engine: (any OhMyMacEngineProtocol)?
  private let health: CoreHealthInfo?
  private let hasActiveOperations: @MainActor () -> Bool
  private let onOpenUpdateSheet: (() -> Void)?
  private let onOpenAIConfig: (() -> Void)?

  /// 初始化应用偏好设置视图。
  public init(
    engine: (any OhMyMacEngineProtocol)? = nil,
    updateManager: AppUpdateManager? = nil,
    health: CoreHealthInfo? = nil,
    initialFDAStatus: FullDiskAccessStatus? = nil,
    hasActiveOperations: @escaping @MainActor () -> Bool = { false },
    localization: LocalizationStore = .shared,
    menuBarPreferences: MenuBarPreferences? = nil,
    privilegedHelperManager: PrivilegedHelperManager? = nil,
    realtimeCoordinator: RealtimeProtectionCoordinator? = nil,
    daemonCoordinator: BackgroundDaemonCoordinator? = nil,
    aiReviewCoordinator: AIReviewCoordinator? = nil,
    onOpenAIConfig: (() -> Void)? = nil,
    onOpenUpdateSheet: (() -> Void)? = nil
  ) {
    self.engine = engine
    _realtimeCoordinator = State(
      initialValue: realtimeCoordinator ?? engine.map { RealtimeProtectionCoordinator(engine: $0) }
    )
    _daemonCoordinator = State(
      initialValue: daemonCoordinator ?? engine.map { BackgroundDaemonCoordinator(engine: $0) }
    )
    let resolvedAICoordinator =
      aiReviewCoordinator
      ?? (engine is RustOhMyMacEngine
        ? AIReviewCoordinator.makeLive() : AIReviewCoordinator.makeMock())
    _aiReviewCoordinator = State(initialValue: resolvedAICoordinator)
    _updateManager = State(initialValue: updateManager ?? AppUpdateManager.makePreview())
    _fdaStatus = State(initialValue: initialFDAStatus ?? MacOSHostServices.fullDiskAccessStatus())
    _localization = State(initialValue: localization)
    _menuBarPreferences = State(initialValue: menuBarPreferences ?? MenuBarPreferences())
    _privilegedHelperManager = State(
      initialValue: privilegedHelperManager ?? PrivilegedHelperManager()
    )
    self.health = health ?? engine?.health()
    self.hasActiveOperations = hasActiveOperations
    self.onOpenAIConfig = onOpenAIConfig
    self.onOpenUpdateSheet = onOpenUpdateSheet
  }

  public var body: some View {
    VStack(spacing: 0) {
      Text(L10n.tr("settings.title")).font(.system(size: 13, weight: .semibold))
        .frame(maxWidth: .infinity).frame(height: 49)
        .overlay(alignment: .trailing) {
          MacIconButton(L10n.tr("settings.closeTooltip"), symbol: "xmark", style: .close) {
            dismissWindow()
          }
          .keyboardShortcut(.cancelAction)
        }

      OhMyMacScrollView {
        VStack(spacing: 14) {
          HStack(spacing: 14) {
            MacArtwork.mark.view(52)
            VStack(alignment: .leading, spacing: 3) {
              HStack(spacing: 8) {
                Text("OhMyMac")
                  .font(.system(size: 19, weight: .semibold))
                  .tracking(-0.4)
                Text("v\(updateManager.currentVersion.description)")
                  .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                  .foregroundStyle(Theme.detail)
                  .padding(.horizontal, 7)
                  .padding(.vertical, 2)
                  .background(Theme.line, in: Capsule())
              }
              Text("Build \(updateManager.buildNumber) · \(updateManager.repository)")
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.detail)
                .lineLimit(1)
                .truncationMode(.middle)
            }
            Spacer()
          }
          .padding(.top, 4)

          generalSection
          SettingsAIReviewSection(
            coordinator: aiReviewCoordinator,
            onOpenAIConfig: onOpenAIConfig
          )
          SettingsMenuBarSection(preferences: menuBarPreferences)
          updateSection
          permissionSection
          SettingsPrivilegedHelperSection(manager: privilegedHelperManager)
          if let realtimeCoordinator {
            SettingsRealtimeProtectionSection(coordinator: realtimeCoordinator)
          }
          if let daemonCoordinator {
            SettingsHealthAlertsSection(coordinator: daemonCoordinator)
            SettingsScheduledTasksSection(coordinator: daemonCoordinator)
          }
          if let engine {
            SettingsSmartCareSection(engine: engine)
            SettingsIgnoreListSection(engine: engine)
          }
          aboutSection
        }
        .padding(.bottom, 18)
      }
    }
    .foregroundStyle(Theme.ink)
    .font(.system(size: 13))
    .padding(.horizontal, 22)
    .frame(minWidth: 460)
    .background(Theme.panel)
    .environment(\.locale, localization.effectiveLocale)
    .ignoresSafeArea(.container, edges: .top)
    .frame(minHeight: 352 - titlebarInset)
    .onGeometryChange(for: CGFloat.self) {
      $0.safeAreaInsets.top
    } action: {
      titlebarInset = $0
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    { _ in
      fdaStatus = MacOSHostServices.fullDiskAccessStatus()
    }
    .onReceive(
      NotificationCenter.default.publisher(
        for: FullDiskAccessCoachController.statusDidChangeNotification
      )
    ) { notification in
      fdaStatus =
        (notification.userInfo?[FullDiskAccessCoachController.statusUserInfoKey]
          as? FullDiskAccessStatus) ?? MacOSHostServices.fullDiskAccessStatus()
    }
    .onReceive(
      NotificationCenter.default.publisher(for: AppUpdateManager.willTerminateForUpdateNotification)
    ) { _ in
      isShowingFDAGuide = false
    }
    .sheet(
      isPresented: $isShowingFDAGuide,
      onDismiss: {
        fdaStatus = MacOSHostServices.fullDiskAccessStatus()
      },
      content: {
        FullDiskAccessGuideView(
          initialStatus: fdaStatus,
          hasActiveOperations: hasActiveOperations(),
          onRefreshStatus: {
            let current = MacOSHostServices.fullDiskAccessStatus()
            fdaStatus = current
            return current
          },
          onClose: { isShowingFDAGuide = false }
        )
      }
    )
  }

  private var permissionSection: some View {
    let granted = fdaStatus.isGranted
    return VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("fda.sectionTitle"))
        Spacer()
        Label(
          granted ? L10n.tr("fda.granted") : L10n.tr("fda.notGranted"),
          systemImage: granted ? "checkmark.circle" : "info.circle"
        )
        .font(.system(size: 11, weight: .medium))
        .foregroundStyle(granted ? Theme.safeEmerald : Theme.brewAmber)
      }

      MacGroup {
        VStack(alignment: .leading, spacing: 10) {
          HStack(spacing: 12) {
            MacArtwork.crystal.view(40)
            VStack(alignment: .leading, spacing: 3) {
              Text(L10n.tr("fda.title"))
                .fontWeight(.medium)
              Text(granted ? L10n.tr("fda.grantedDesc") : L10n.tr("fda.deniedDesc"))
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.detail)
                .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
          }

          HStack(spacing: 8) {
            Button {
              refreshFDAStatus()
            } label: {
              HStack(spacing: 4) {
                Image(systemName: "arrow.clockwise")
                  .symbolEffect(.rotate, isActive: isRefreshingFDA && !reduceMotion)
                Text(L10n.tr("fda.refreshStatus"))
              }
            }
            .buttonStyle(MacButtonStyle(.link))
            .disabled(isRefreshingFDA)

            Spacer(minLength: 8)

            Button {
              isShowingFDAGuide = true
            } label: {
              Label(
                granted ? L10n.tr("fda.guideButton") : L10n.tr("fda.illustratedGuide"),
                systemImage: "book"
              )
            }
            .buttonStyle(MacButtonStyle(.secondary))

            if !granted {
              Button(L10n.tr("fda.coachButton")) {
                FullDiskAccessCoachController.shared.start(
                  canRelaunch: { !hasActiveOperations() }
                )
              }
              .buttonStyle(MacButtonStyle(.primary))
              .help(L10n.tr("fda.coachTooltip"))
            }
          }
        }
        .padding(.vertical, 10)
      }
    }
  }

  /// 刷新当前完全磁盘访问权限状态。
  private func refreshFDAStatus() {
    isRefreshingFDA = true
    fdaStatus = MacOSHostServices.fullDiskAccessStatus()
    Task {
      try? await Task.sleep(for: .milliseconds(300))
      isRefreshingFDA = false
    }
  }

  private var generalSection: some View {
    VStack(alignment: .leading, spacing: 7) {
      MacSectionTitle(L10n.tr("settings.generalSection"))

      MacGroup {
        HStack(spacing: 12) {
          VStack(alignment: .leading, spacing: 2) {
            Text(L10n.tr("settings.language")).fontWeight(.medium)
            Text(L10n.tr("settings.languageHint"))
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
          }
          Spacer(minLength: 8)
          Picker(L10n.tr("settings.language"), selection: $localization.language) {
            ForEach(AppLanguage.allCases) { option in
              Text(option.displayName).tag(option)
            }
          }
          .labelsHidden()
          .pickerStyle(.menu)
          .frame(width: 140)
        }
        .padding(.vertical, 10)

        MacRule()

        SettingsBrandIconPicker(store: brandIconStore)
      }
    }
  }

  private var updateSection: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("settings.updatesSection"))
        Spacer()
        updateStatusBadge
      }

      MacGroup {
        HStack(spacing: 12) {
          VStack(alignment: .leading, spacing: 2) {
            Text(L10n.tr("settings.autoCheck")).fontWeight(.medium)
            Text(L10n.tr("settings.autoCheckHint"))
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
          }
          Spacer(minLength: 8)
          Toggle(L10n.tr("settings.autoCheck"), isOn: $updateManager.automaticallyChecksForUpdates)
            .labelsHidden()
            .toggleStyle(.switch)
        }
        .padding(.vertical, 10)

        MacRule()

        HStack(spacing: 12) {
          Text(L10n.tr("settings.checkInterval"))
            .foregroundStyle(updateManager.automaticallyChecksForUpdates ? Theme.ink : Theme.detail)
          Spacer(minLength: 8)
          Picker(L10n.tr("settings.checkInterval"), selection: $updateManager.checkInterval) {
            ForEach(UpdateCheckInterval.allCases) { interval in
              Text(interval.displayName).tag(interval)
            }
          }
          .labelsHidden()
          .pickerStyle(.menu)
          .frame(width: 140)
          .disabled(!updateManager.automaticallyChecksForUpdates)
        }
        .padding(.vertical, 8)

        MacRule()

        HStack(spacing: 12) {
          VStack(alignment: .leading, spacing: 2) {
            Text(L10n.tr("settings.includePrereleases")).fontWeight(.medium)
            Text(L10n.tr("settings.includePrereleasesHint"))
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
          }
          Spacer(minLength: 8)
          Toggle(L10n.tr("settings.includePrereleases"), isOn: $updateManager.includePrereleases)
            .labelsHidden()
            .toggleStyle(.switch)
        }
        .padding(.vertical, 10)

        MacRule()

        HStack(spacing: 8) {
          VStack(alignment: .leading, spacing: 2) {
            Text(lastCheckedSummary)
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.detail)
              .lineLimit(2)
            if let skipped = updateManager.skippedVersion {
              HStack(spacing: 6) {
                Text(L10n.tr("settings.skippedVersion", skipped))
                  .font(.system(size: 11))
                  .foregroundStyle(Theme.detail)
                Button(L10n.tr("common.reset")) { updateManager.clearSkippedVersion() }
                  .buttonStyle(.plain)
                  .font(.system(size: 11, weight: .medium))
                  .foregroundStyle(Theme.accentBlue)
              }
            }
          }
          Spacer(minLength: 8)

          if updateManager.availableRelease != nil, let onOpenUpdateSheet {
            Button(L10n.tr("settings.viewUpdate")) { onOpenUpdateSheet() }
              .buttonStyle(MacButtonStyle(.primary))
          }

          Button {
            Task {
              await updateManager.checkForUpdates(userInitiated: true)
              if updateManager.availableRelease != nil {
                onOpenUpdateSheet?()
              }
            }
          } label: {
            HStack(spacing: 5) {
              if updateManager.isChecking {
                ProgressView().controlSize(.small)
              } else {
                Image(systemName: "arrow.clockwise")
              }
              Text(
                updateManager.isChecking
                  ? L10n.tr("settings.checking") : L10n.tr("settings.checkNow"))
            }
          }
          .buttonStyle(MacButtonStyle(.secondary))
          .disabled(updateManager.isBusy)
        }
        .padding(.vertical, 10)
      }
    }
  }

  private var aboutSection: some View {
    VStack(alignment: .leading, spacing: 7) {
      MacSectionTitle(L10n.tr("settings.aboutSection"))
      MacGroup {
        MacInfoRow(L10n.tr("settings.about.stack"), "SwiftUI · Swift 6 · Rust")
        MacRule()
        if let health {
          MacInfoRow(
            L10n.tr("settings.about.core"),
            "v\(health.engineVersion) (\(health.rustTarget))",
            technical: true
          )
          MacRule()
        }
        MacInfoRow(
          L10n.tr("settings.about.distribution"),
          L10n.tr("settings.about.distributionValue")
        )
        MacRule()
        MacInfoRow(L10n.tr("settings.about.platform"), "Apple Silicon (arm64)")
      }
    }
  }

  @ViewBuilder
  private var updateStatusBadge: some View {
    switch updateManager.status {
    case .idle:
      EmptyView()
    case .checking:
      Text(L10n.tr("settings.badge.checking"))
        .font(.system(size: 11, weight: .medium)).foregroundStyle(Theme.accentBlue)
    case .upToDate:
      Text(L10n.tr("settings.badge.upToDate"))
        .font(.system(size: 11, weight: .medium)).foregroundStyle(Theme.safeEmerald)
    case .updateAvailable(let release):
      Text(L10n.tr("settings.badge.available", release.version.description))
        .font(.system(size: 11, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
    case .downloading(_, let progress, _, _):
      Text(L10n.tr("settings.badge.downloading", Int((progress * 100).rounded())))
        .font(.system(size: 11, weight: .medium))
        .foregroundStyle(Theme.accentBlue)
    case .verifying:
      Text(L10n.tr("settings.badge.verifying"))
        .font(.system(size: 11, weight: .medium)).foregroundStyle(Theme.accentBlue)
    case .preparingInstall:
      Text(L10n.tr("settings.badge.preparing"))
        .font(.system(size: 11, weight: .medium)).foregroundStyle(Theme.accentBlue)
    case .readyToInstall:
      Text(L10n.tr("settings.badge.ready"))
        .font(.system(size: 11, weight: .semibold)).foregroundStyle(Theme.safeEmerald)
    case .installing:
      Text(L10n.tr("settings.badge.installing"))
        .font(.system(size: 11, weight: .semibold)).foregroundStyle(Theme.safeEmerald)
    case .failed:
      Text(L10n.tr("settings.badge.failed"))
        .font(.system(size: 11, weight: .medium)).foregroundStyle(Theme.dangerCoral)
    }
  }

  private var lastCheckedSummary: String {
    if case .failed(let message) = updateManager.status {
      return message
    }
    guard let lastCheckedAt = updateManager.lastCheckedAt else {
      return L10n.tr("settings.neverChecked")
    }
    return L10n.tr(
      "settings.lastChecked",
      ShellDateFormatting.formatLocalTimestamp(lastCheckedAt)
    )
  }
}
