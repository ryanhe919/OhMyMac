// 主窗口分栏导航容器，协调智能养护、深度清理、应用管理、我的活动与全局抽屉和弹窗。

import AppKit
import FeatureCleanup
import FeatureCloudEmail
import FeatureClutter
import FeaturePerformance
import FeatureProtection
import FeatureSmartCare
import FeatureSoftware
import FeatureSpaceLens
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 应用主窗口根视图，承载分组侧边栏、核心工作区、智能助手抽屉与全局模态弹窗。
public struct RootSplitView: View {
  public static let checkForUpdatesNotification = Notification.Name(  // 触发检查应用更新的通知名称
    "dev.ohmymac.checkForUpdatesRequested"
  )
  public static let openUpdateSheetNotification = Notification.Name(  // 请求展示应用更新面板的通知名称
    "dev.ohmymac.openUpdateSheetRequested"
  )
  public static let openScreenCleaningNotification = Notification.Name(  // 请求展示屏幕清洁模式启动面板的通知名称
    "dev.ohmymac.openScreenCleaningRequested"
  )
  public static let openAIQuickSetupNotification = Notification.Name(  // 请求展示 AI 提供商快捷配置弹窗的通知名称
    "dev.ohmymac.openAIQuickSetupRequested"
  )

  private let engine: any OhMyMacEngineProtocol
  @State private var selectedSection: AppSection
  @State private var smartCareStore: SmartCareStore
  @State private var softwareStore: SoftwareStore
  @State private var cleanupStore: CleanupStore
  @State private var clutterStore: ClutterStore
  @State private var spaceLensStore: SpaceLensStore
  @State private var cloudStore: CloudCleanupStore
  @State private var performanceStore: PerformanceStore
  @State private var protectionStore: ProtectionStore
  @State private var updateManager: AppUpdateManager
  @State private var screenCleaningCoordinator: ScreenCleaningCoordinator
  @State private var screenCleaningOverlayController: ScreenCleaningOverlayController?
  @State private var aiReviewCoordinator: AIReviewCoordinator
  private let menuBarPreferences: MenuBarPreferences?
  @State private var health: CoreHealthInfo
  @State private var fdaStatus: FullDiskAccessStatus
  @State private var isShowingFDAGuide = false
  @State private var isShowingUpdateSheet = false
  @State private var isShowingScreenCleaningSheet = false
  @State private var isShowingAIQuickSetupSheet = false
  @State private var localization = LocalizationStore.shared
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @State private var titlebarInset: CGFloat = 0
  private let onActiveOperationsChange: (@MainActor (Bool) -> Void)?
  private let hasExternalActiveOperations: (@MainActor () -> Bool)?

  /// 初始化主窗口分栏容器视图并允许按场景注入工作区状态容器。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialSection: AppSection = .smartCare,
    smartCareStore: SmartCareStore? = nil,
    softwareStore: SoftwareStore? = nil,
    cleanupStore: CleanupStore? = nil,
    clutterStore: ClutterStore? = nil,
    spaceLensStore: SpaceLensStore? = nil,
    cloudStore: CloudCleanupStore? = nil,
    mailStore: MailCleanupStore? = nil,
    performanceStore: PerformanceStore? = nil,
    protectionStore: ProtectionStore? = nil,
    realtimeCoordinator: RealtimeProtectionCoordinator? = nil,
    updateManager: AppUpdateManager? = nil,
    screenCleaningCoordinator: ScreenCleaningCoordinator? = nil,
    aiReviewCoordinator: AIReviewCoordinator? = nil,
    menuBarPreferences: MenuBarPreferences? = nil,
    hasExternalActiveOperations: (@MainActor () -> Bool)? = nil,
    onActiveOperationsChange: (@MainActor (Bool) -> Void)? = nil
  ) {
    self.engine = engine
    self.menuBarPreferences = menuBarPreferences
    self.hasExternalActiveOperations = hasExternalActiveOperations
    let fallbackOverlayController: ScreenCleaningOverlayController? =
      screenCleaningCoordinator == nil ? ScreenCleaningOverlayController() : nil
    let resolvedCleaningCoordinator =
      screenCleaningCoordinator
      ?? ScreenCleaningCoordinator(overlayPresenter: fallbackOverlayController)
    let resolvedAICoordinator =
      aiReviewCoordinator
      ?? (engine is RustOhMyMacEngine
        ? AIReviewCoordinator.makeLive() : AIReviewCoordinator.makeMock())
    _selectedSection = State(initialValue: initialSection)
    _smartCareStore = State(initialValue: smartCareStore ?? SmartCareStore(engine: engine))
    _softwareStore = State(
      initialValue: softwareStore ?? SoftwareStore(engine: engine, initialSort: .sizeDescending))
    _cleanupStore = State(initialValue: cleanupStore ?? CleanupStore(engine: engine))
    _clutterStore = State(initialValue: clutterStore ?? ClutterStore(engine: engine))
    _spaceLensStore = State(initialValue: spaceLensStore ?? SpaceLensStore(engine: engine))
    _cloudStore = State(
      initialValue: cloudStore ?? CloudCleanupStore(engine: engine, mailStore: mailStore)
    )
    _performanceStore = State(initialValue: performanceStore ?? PerformanceStore(engine: engine))
    _protectionStore = State(
      initialValue: protectionStore
        ?? ProtectionStore(engine: engine, realtimeCoordinator: realtimeCoordinator)
    )
    _updateManager = State(initialValue: updateManager ?? AppUpdateManager.makePreview())
    _screenCleaningCoordinator = State(initialValue: resolvedCleaningCoordinator)
    _screenCleaningOverlayController = State(initialValue: fallbackOverlayController)
    _aiReviewCoordinator = State(initialValue: resolvedAICoordinator)
    _health = State(initialValue: engine.health())
    _fdaStatus = State(initialValue: MacOSHostServices.fullDiskAccessStatus())
    self.onActiveOperationsChange = onActiveOperationsChange
  }

  private var hasActiveOperations: Bool {
    smartCareStore.isScanning
      || smartCareStore.isExecutingSafeCleanup
      || softwareStore.hasActiveOperations
      || cleanupStore.isExecutingCleanup
      || clutterStore.hasActiveOperations
      || spaceLensStore.hasActiveOperations
      || cloudStore.hasActiveOperations
      || performanceStore.isRunning
      || performanceStore.isRunningBrowserCareAction
      || protectionStore.hasActiveOperations
      || screenCleaningCoordinator.isActive
      || !aiReviewCoordinator.activeReviewDomains.isEmpty
      || aiReviewCoordinator.isTestingConnection
      || aiReviewCoordinator.isSigningInCodex
      || (hasExternalActiveOperations?() ?? false)
  }

  public var body: some View {
    GeometryReader { proxy in
      let layout = MacLayout(size: proxy.size)
      let drawer =
        (!smartCareStore.isAssistantPresented
          && layout.floatingInspector
          && selectedSection == .software
          && softwareStore.mode == .allApps
          && softwareStore.inspectingFilesItem == nil)
        ? softwareStore.selectedItem
        : nil
      let showingOverlayDrawer = drawer != nil || smartCareStore.isAssistantPresented
      ZStack(alignment: .trailing) {
        HStack(spacing: 0) {
          MacSidebarView(
            selected: $selectedSection,
            smartCareStore: smartCareStore,
            updateBadgeCount: softwareStore.outdatedCount,
            cleanupBadgeText: cleanupStore.totalReclaimableBytes > 0
              ? Self.compactBytesBadge(cleanupStore.totalReclaimableBytes)
              : nil,
            clutterBadgeText: clutterStore.totalReclaimableBytes > 0
              ? Self.compactBytesBadge(clutterStore.totalReclaimableBytes)
              : nil,
            spaceLensQueueCount: spaceLensStore.cleanQueue.count,
            cloudBadgeText: cloudStore.totalLocalPhysicalBytes > 0
              ? Self.compactBytesBadge(cloudStore.totalLocalPhysicalBytes)
              : nil,
            performanceBadgeCount: performanceStore.recommendedSafeCount,
            protectionBadgeCount: protectionStore.totalProtectionBadgeCount,
            isAIConfigured: aiReviewCoordinator.isActiveProviderConfigured,
            availableAppUpdateTag: updateManager.isUpdateBannerVisible
              ? updateManager.availableRelease?.tagName
              : nil,
            isScreenCleaningActive: screenCleaningCoordinator.isActive,
            onNavigateTarget: { target in
              navigate(toTargetSection: target)
            },
            onOpenScreenCleaning: {
              _ = screenCleaningCoordinator.refreshEnvironment()
              isShowingScreenCleaningSheet = true
            },
            onOpenAppUpdate: {
              isShowingUpdateSheet = true
            },
            refreshHealth: {
              health = engine.health()
            }
          )
          .frame(width: layout.sidebar)
          .padding([.leading, .vertical], 8)

          detailContent
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .padding(.leading, layout.narrow ? 20 : 27)
            .padding(.trailing, layout.narrow ? 20 : 26)
            .padding(.bottom, 20)
        }
        .blur(radius: !reduceTransparency && isShowingFDAGuide ? 3 : 0)
        .disabled(showingOverlayDrawer)
        .accessibilityHidden(showingOverlayDrawer)

        if let drawer {
          FloatingSoftwareInspector(item: drawer, store: softwareStore) {
            softwareStore.selectedItemID = nil
          }
        }

        if smartCareStore.isAssistantPresented {
          assistantDrawerOverlay
        }
      }
      .environment(\.macLayout, layout)
      .environment(
        \.fullDiskAccessActions,
        FullDiskAccessActions(
          openGuide: {
            fdaStatus = MacOSHostServices.fullDiskAccessStatus()
            isShowingFDAGuide = true
          },
          startCoach: {
            startFDACoach()
          }
        )
      )
      .environment(\.aiReviewCoordinator, aiReviewCoordinator)
      .environment(
        \.aiConfigActions,
        AIConfigActions(
          openModelConfig: { navigate(toTargetSection: AppNavigationTarget.aiAssistant.rawValue) },
          openQuickSetup: { isShowingAIQuickSetupSheet = true }
        )
      )
      .environment(\.locale, localization.effectiveLocale)
    }
    .font(.system(size: 13))
    .foregroundStyle(Theme.ink)
    .background(UnifiedAppBackdrop())
    .ignoresSafeArea(.container, edges: .top)
    .frame(minWidth: 920, minHeight: 600 - titlebarInset)
    .onGeometryChange(for: CGFloat.self) {
      $0.safeAreaInsets.top
    } action: {
      titlebarInset = $0
    }
    .onChange(of: hasActiveOperations, initial: true) { _, active in
      onActiveOperationsChange?(active)
    }
    .onChange(of: selectedSection) { _, nextSection in
      if nextSection == .deepCleanup {
        cleanupStore.reloadCachedReport(fallbackReport: smartCareStore.report?.cleanupReport)
      } else if nextSection == .performance && performanceStore.hasLoadedOverview
        && !performanceStore.isRunning
      {
        Task {
          await performanceStore.refreshOverview()
        }
      }
    }
    .onChange(of: smartCareStore.report?.scannedAtEpochSecs) { _, _ in
      cleanupStore.reloadCachedReport(fallbackReport: smartCareStore.report?.cleanupReport)
      Task {
        await protectionStore.malwareStore.refreshFromEngine()
      }
    }
    .onChange(of: smartCareStore.lastExecutionSummary) { _, _ in
      cleanupStore.reloadCachedReport(fallbackReport: smartCareStore.report?.cleanupReport)
    }
    .onChange(of: smartCareStore.isAssistantPresented) { _, presented in
      if presented {
        softwareStore.selectedItemID = nil
      }
    }
    .onChange(of: softwareStore.selectedItemID) { _, selectedID in
      if selectedID != nil && smartCareStore.isAssistantPresented {
        smartCareStore.isAssistantPresented = false
      }
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    { _ in
      handleFDAStatusUpdate(MacOSHostServices.fullDiskAccessStatus())
    }
    .sheet(
      isPresented: $isShowingFDAGuide,
      onDismiss: {
        handleFDAStatusUpdate(MacOSHostServices.fullDiskAccessStatus())
      },
      content: {
        FullDiskAccessGuideView(
          initialStatus: fdaStatus,
          hasActiveOperations: hasActiveOperations,
          onRefreshStatus: {
            let current = MacOSHostServices.fullDiskAccessStatus()
            handleFDAStatusUpdate(current)
            return current
          },
          onClose: { isShowingFDAGuide = false }
        )
      }
    )
    .sheet(
      item: $softwareStore.pendingSudoPrompt,
      onDismiss: {
        if softwareStore.pendingSudoPrompt != nil {
          softwareStore.cancelSudoPrompt(openInTerminal: false)
        }
      }
    ) { prompt in
      SudoPasswordSheet(
        prompt: prompt,
        onSubmit: { password, remember in
          await softwareStore.submitSudoPassword(password, rememberForQueue: remember)
        },
        onCancel: {
          softwareStore.cancelSudoPrompt(openInTerminal: false)
        },
        onOpenInTerminal: {
          softwareStore.cancelSudoPrompt(openInTerminal: true)
        }
      )
    }
    .sheet(item: $softwareStore.pendingTrashRequest) { request in
      TrashConfirmationSheet(
        request: request,
        isExecuting: softwareStore.isMovingToTrash,
        onConfirm: { artifacts, appsToQuit in
          Task {
            await softwareStore.executeTrash(
              artifacts: artifacts,
              quitRunningApps: appsToQuit,
              isDestructiveReset: request.isDestructiveReset
            )
          }
        },
        onCancel: {
          softwareStore.pendingTrashRequest = nil
        }
      )
    }
    .sheet(item: $softwareStore.pendingHighRiskAction) { action in
      HighRiskConfirmationSheet(
        action: action,
        isExecuting: softwareStore.isExecutingGovernanceAction,
        onConfirm: {
          softwareStore.confirmPendingHighRiskAction()
        },
        onCancel: {
          softwareStore.cancelPendingHighRiskAction()
        }
      )
    }
    .sheet(isPresented: $softwareStore.isManifestSheetPresented) {
      ManifestSheet(
        store: softwareStore,
        initialTab: softwareStore.manifestInitialTab,
        onClose: {
          softwareStore.isManifestSheetPresented = false
        }
      )
    }
    .sheet(isPresented: $isShowingUpdateSheet) {
      AppUpdateSheetView(updateManager: updateManager) {
        isShowingUpdateSheet = false
      }
      .frame(width: 560, height: 470)
    }
    .sheet(isPresented: $isShowingScreenCleaningSheet) {
      ScreenCleaningSheetView(coordinator: screenCleaningCoordinator) {
        isShowingScreenCleaningSheet = false
      }
    }
    .sheet(isPresented: $isShowingAIQuickSetupSheet) {
      AIProviderQuickSetupSheet(
        coordinator: aiReviewCoordinator,
        onOpenFullPage: {
          isShowingAIQuickSetupSheet = false
          navigate(toTargetSection: AppNavigationTarget.aiAssistant.rawValue)
        },
        onClose: { isShowingAIQuickSetupSheet = false }
      )
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.openAIQuickSetupNotification)) { _ in
      isShowingAIQuickSetupSheet = true
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.checkForUpdatesNotification)) { _ in
      isShowingUpdateSheet = true
      Task {
        await updateManager.checkForUpdates(userInitiated: true)
      }
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.openUpdateSheetNotification)) { _ in
      isShowingUpdateSheet = true
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.openScreenCleaningNotification)) {
      _ in
      _ = screenCleaningCoordinator.refreshEnvironment()
      isShowingScreenCleaningSheet = true
    }
    .onReceive(
      NotificationCenter.default.publisher(for: MenuBarPreferences.navigateToSectionNotification)
    ) { notification in
      if let rawTarget = notification.userInfo?[MenuBarPreferences.sectionUserInfoKey] as? String {
        _ = menuBarPreferences?.consumePendingNavigationTarget()
        navigate(toTargetSection: rawTarget)
      }
    }
    .onAppear {
      if let pendingTarget = menuBarPreferences?.consumePendingNavigationTarget() {
        navigate(toTargetSection: pendingTarget.rawValue)
      }
      if menuBarPreferences?.consumePendingScreenCleaningSheet() == true {
        _ = screenCleaningCoordinator.refreshEnvironment()
        isShowingScreenCleaningSheet = true
      }
    }
  }

  @ViewBuilder
  private var detailContent: some View {
    switch selectedSection {
    case .smartCare:
      SmartCareDashboardView(
        store: smartCareStore,
        onNavigateSection: { target in
          navigate(toTargetSection: target)
        },
        onOpenAssistant: {
          setAssistantPresented(true)
        }
      )
    case .deepCleanup:
      DeepCleanupDashboardView(store: cleanupStore)
    case .protection:
      ProtectionDashboardView(store: protectionStore)
    case .clutter:
      ClutterDashboardView(store: clutterStore)
    case .spaceLens:
      SpaceLensDashboardView(store: spaceLensStore)
    case .cloudCleanup:
      CloudCleanupDashboardView(store: cloudStore)
    case .performance:
      PerformanceDashboardView(store: performanceStore)
    case .software:
      SoftwareDashboardView(store: softwareStore)
    case .myActivity:
      MyActivityView(store: smartCareStore)
    case .aiAssistant:
      AIModelsDashboardView(coordinator: aiReviewCoordinator)
    case .diagnostics:
      CoreDiagnosticsView(engine: engine, health: $health)
    }
  }

  private var assistantDrawerOverlay: some View {
    ZStack(alignment: .trailing) {
      Theme.veil.opacity(colorScheme == .dark ? 0.53 : 0.28)
        .contentShape(Rectangle())
        .ignoresSafeArea()
        .onTapGesture {
          setAssistantPresented(false)
        }

      AssistantDrawerView(
        store: smartCareStore,
        onNavigateSection: { target in
          navigate(toTargetSection: target)
        },
        onClose: {
          setAssistantPresented(false)
        }
      )
      .padding(12)
      .transition(.move(edge: .trailing).combined(with: .opacity))
    }
  }

  /// 将字符串路由标识解析为目标侧边栏工作区并同步深度清理缓存或软件更新视图模式。
  private func navigate(toTargetSection target: String) {
    let normalized = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard let section = AppSection.fromTargetSectionID(normalized) else { return }
    if section == .diagnostics {
      health = engine.health()
    } else if section == .myActivity {
      smartCareStore.refreshActivities()
    } else if section == .deepCleanup {
      cleanupStore.reloadCachedReport(fallbackReport: smartCareStore.report?.cleanupReport)
    } else if section == .software && (normalized == "software" || normalized == "updates") {
      softwareStore.mode = .updates
    } else if section == .software && normalized == "applications" {
      softwareStore.mode = .allApps
    } else if section == .performance
      && (normalized == "browser_care" || normalized == "browsercare")
    {
      performanceStore.mode = .browserCare
      Task {
        await performanceStore.refreshBrowserCare()
      }
    } else if section == .protection {
      if normalized == "privacy" {
        protectionStore.workspaceMode = .privacy
      } else if normalized == "permissions" {
        protectionStore.workspaceMode = .permissions
      } else if normalized == "quarantine" {
        protectionStore.workspaceMode = .quarantine
        Task { await protectionStore.malwareStore.refreshFromEngine() }
      } else if normalized == "protection" || normalized == "protect" || normalized == "malware" {
        protectionStore.workspaceMode = .malware
        Task { await protectionStore.malwareStore.refreshFromEngine() }
      }
    }
    if reduceMotion {
      selectedSection = section
    } else {
      withAnimation(.snappy(duration: 0.24, extraBounce: 0.04)) {
        selectedSection = section
      }
    }
  }

  /// 按无障碍动效偏好切换智能助手侧边抽屉的显隐状态并与浮动详情面板互斥。
  private func setAssistantPresented(_ presented: Bool) {
    if presented {
      softwareStore.selectedItemID = nil
    }
    if reduceMotion {
      smartCareStore.isAssistantPresented = presented
    } else {
      withAnimation(.snappy(duration: 0.24, extraBounce: 0.04)) {
        smartCareStore.isAssistantPresented = presented
      }
    }
  }

  /// 启动完全磁盘访问权限悬浮引导向导。
  private func startFDACoach() {
    FullDiskAccessCoachController.shared.start(
      canRelaunch: { !hasActiveOperations },
      onStatusChanged: { latest in
        handleFDAStatusUpdate(latest)
      }
    )
  }

  /// 处理权限状态变更并在首次授权后刷新受影响的存储与治理视图数据。
  private func handleFDAStatusUpdate(_ latest: FullDiskAccessStatus) {
    let becameGranted = !fdaStatus.isGranted && latest.isGranted
    fdaStatus = latest
    guard becameGranted else { return }

    if let target = softwareStore.inspectingFilesItem ?? softwareStore.selectedItem {
      Task {
        await softwareStore.loadBreakdown(for: target, force: true)
        await softwareStore.loadGovernance(for: target, force: true)
      }
    }
    if softwareStore.spaceReport != nil {
      Task {
        await softwareStore.loadGlobalSpace(force: true)
      }
    }
    if protectionStore.report != nil {
      Task {
        await protectionStore.refresh()
      }
    }
    if protectionStore.privacyStore.report != nil {
      Task {
        await protectionStore.privacyStore.refresh()
      }
    }
    if cloudStore.report != nil {
      Task {
        await cloudStore.refresh()
      }
    }
  }

  /// 将可回收字节数格式化为紧凑的侧边栏徽章文本。
  private static func compactBytesBadge(_ bytes: UInt64) -> String {
    let b = Double(bytes)
    if b >= 1_000_000_000 {
      return String(format: "%.1fG", b / 1_000_000_000)
    } else if b >= 1_000_000 {
      return String(format: "%.0fM", b / 1_000_000)
    } else if b >= 1_000 {
      return String(format: "%.0fK", b / 1_000)
    }
    return "\(bytes)B"
  }
}
