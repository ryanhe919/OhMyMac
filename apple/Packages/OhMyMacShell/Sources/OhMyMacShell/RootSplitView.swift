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
  public static let installReadyUpdateNotification = Notification.Name(  // 请求自动关闭替换并重启就绪更新的通知名称
    "dev.ohmymac.installReadyUpdateRequested"
  )
  public static let openScreenCleaningNotification = Notification.Name(  // 请求展示屏幕清洁模式启动面板的通知名称
    "dev.ohmymac.openScreenCleaningRequested"
  )
  public static let openAIQuickSetupNotification = Notification.Name(  // 请求展示 AI 提供商快捷配置弹窗的通知名称
    "dev.ohmymac.openAIQuickSetupRequested"
  )

  let engine: any OhMyMacEngineProtocol
  @State var selectedSection: AppSection
  @State var smartCareStore: SmartCareStore
  @State var softwareStore: SoftwareStore
  @State var cleanupStore: CleanupStore
  @State var clutterStore: ClutterStore
  @State var spaceLensStore: SpaceLensStore
  @State var cloudStore: CloudCleanupStore
  @State var performanceStore: PerformanceStore
  @State var protectionStore: ProtectionStore
  @State var updateManager: AppUpdateManager
  @State var screenCleaningCoordinator: ScreenCleaningCoordinator
  @State private var screenCleaningOverlayController: ScreenCleaningOverlayController?
  @State var aiReviewCoordinator: AIReviewCoordinator
  let menuBarPreferences: MenuBarPreferences?
  private let privilegedHelperManager: PrivilegedHelperManager?
  let pendingActions: PendingMainWindowActions
  @State var health: CoreHealthInfo
  @State var fdaStatus: FullDiskAccessStatus
  @State private var isShowingFDAGuide = false
  @State var isShowingUpdateSheet = false
  @State var isShowingScreenCleaningSheet = false
  @State var isShowingAIQuickSetupSheet = false
  @State private var localization = LocalizationStore.shared
  @Environment(\.colorScheme) var colorScheme
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.accessibilityReduceMotion) var reduceMotion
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
    privilegedHelperManager: PrivilegedHelperManager? = nil,
    initialFDAStatus: FullDiskAccessStatus? = nil,
    pendingActions: PendingMainWindowActions = .shared,
    hasExternalActiveOperations: (@MainActor () -> Bool)? = nil,
    onActiveOperationsChange: (@MainActor (Bool) -> Void)? = nil
  ) {
    self.engine = engine
    self.menuBarPreferences = menuBarPreferences
    self.privilegedHelperManager = privilegedHelperManager
    self.pendingActions = pendingActions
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
    _performanceStore = State(
      initialValue: performanceStore
        ?? PerformanceStore(engine: engine, privilegedHelperManager: privilegedHelperManager)
    )
    _protectionStore = State(
      initialValue: protectionStore
        ?? ProtectionStore(engine: engine, realtimeCoordinator: realtimeCoordinator)
    )
    _updateManager = State(initialValue: updateManager ?? AppUpdateManager.makePreview())
    _screenCleaningCoordinator = State(initialValue: resolvedCleaningCoordinator)
    _screenCleaningOverlayController = State(initialValue: fallbackOverlayController)
    _aiReviewCoordinator = State(initialValue: resolvedAICoordinator)
    _health = State(initialValue: engine.health())
    _fdaStatus = State(initialValue: initialFDAStatus ?? MacOSHostServices.fullDiskAccessStatus())
    self.onActiveOperationsChange = onActiveOperationsChange
  }

  var hasActiveOperations: Bool {
    smartCareStore.isScanning
      || smartCareStore.isExecutingSafeCleanup
      || softwareStore.hasActiveOperations
      || cleanupStore.isScanning
      || cleanupStore.isExecutingCleanup
      || clutterStore.hasActiveOperations
      || spaceLensStore.hasActiveOperations
      || cloudStore.hasActiveOperations
      || performanceStore.hasActiveOperations
      || protectionStore.hasActiveOperations
      || screenCleaningCoordinator.isActive
      || !aiReviewCoordinator.activeReviewDomains.isEmpty
      || aiReviewCoordinator.isFetchingModels
      || aiReviewCoordinator.isTestingConnection
      || aiReviewCoordinator.isSigningInCodex
      || (privilegedHelperManager?.isBusy == true)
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
            isAppUpdateReady: updateManager.isReadyToInstall,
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
        syncCleanupCachedReportIfAllowed()
      } else if nextSection == .performance {
        if performanceStore.hasLoadedOverview && !performanceStore.isRunning {
          Task {
            await performanceStore.refreshOverview()
          }
        }
        Task {
          await performanceStore.refreshStartupIfStale()
        }
      } else if nextSection == .protection {
        Task {
          await protectionStore.refreshTccIfStale()
        }
      }
    }
    .onChange(of: smartCareStore.report?.scannedAtEpochSecs) { _, _ in
      syncCleanupCachedReportIfAllowed()
      Task {
        await protectionStore.malwareStore.refreshFromEngine()
      }
    }
    .onChange(of: smartCareStore.lastExecutionSummary) { _, _ in
      syncCleanupCachedReportIfAllowed()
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
      consumePendingMainWindowActions()
    }
    .onReceive(
      NotificationCenter.default.publisher(
        for: FullDiskAccessCoachController.statusDidChangeNotification
      )
    ) { notification in
      let latest =
        (notification.userInfo?[FullDiskAccessCoachController.statusUserInfoKey]
          as? FullDiskAccessStatus) ?? MacOSHostServices.fullDiskAccessStatus()
      handleFDAStatusUpdate(latest)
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
      AppUpdateSheetView(
        updateManager: updateManager,
        hasActiveOperations: hasActiveOperations
      ) {
        isShowingUpdateSheet = false
      }
      .frame(width: 620, height: 560)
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
      _ = pendingActions.consumePendingAIQuickSetup()
      isShowingAIQuickSetupSheet = true
    }
    .onChange(of: updateManager.isReadyToInstall) { wasReady, isReady in
      if !wasReady && isReady {
        isShowingUpdateSheet = true
      }
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.checkForUpdatesNotification)) { _ in
      _ = pendingActions.consumePendingCheckForUpdates()
      _ = updateManager.consumePendingSheetAction()
      isShowingUpdateSheet = true
      Task {
        await updateManager.checkForUpdates(userInitiated: true)
      }
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.openUpdateSheetNotification)) { _ in
      _ = updateManager.consumePendingSheetAction()
      isShowingUpdateSheet = true
    }
    .onReceive(
      NotificationCenter.default.publisher(for: AppUpdateManager.willTerminateForUpdateNotification)
    ) { _ in
      isShowingUpdateSheet = false
      isShowingFDAGuide = false
      isShowingScreenCleaningSheet = false
      isShowingAIQuickSetupSheet = false
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.installReadyUpdateNotification)) {
      _ in
      _ = updateManager.consumePendingSheetAction()
      if !hasActiveOperations && updateManager.canAutoInstallReadyUpdate {
        Task {
          let started = await updateManager.installPreparedUpdateAndRestart()
          if !started {
            isShowingUpdateSheet = true
          }
        }
      } else {
        isShowingUpdateSheet = true
      }
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.openScreenCleaningNotification)) {
      _ in
      _ = menuBarPreferences?.consumePendingScreenCleaningSheet()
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
      consumePendingMainWindowActions()
    }
    .task {
      consumePendingMainWindowActions()
    }
  }

}
