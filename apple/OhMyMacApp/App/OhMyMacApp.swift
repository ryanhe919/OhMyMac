// 应用程序入口，负责注册主窗口、常驻菜单栏伴侣、设置窗口及更新与屏幕清洁菜单命令。

import AppKit
import FeatureMenuBar
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI

/// 应用程序主入口，声明主工作区窗口、常驻菜单栏伴侣与系统设置场景。
@main
struct OhMyMacApp: App {
  private static let mainWindowID = "main-workspace"  // 主工作区窗口组唯一场景标识符
  static let openMainWindowNotification = Notification.Name(  // 通知中心交互动作请求唤起主工作区窗口的内部通知名
    "dev.ohmymac.daemon.openMainWindow"
  )

  @NSApplicationDelegateAdaptor(OhMyMacAppDelegate.self) private var appDelegate

  private let engine: any OhMyMacEngineProtocol
  @State private var updateManager: AppUpdateManager
  @State private var screenCleaningOverlayController: ScreenCleaningOverlayController
  @State private var screenCleaningCoordinator: ScreenCleaningCoordinator
  @State private var menuBarPreferences: MenuBarPreferences
  @State private var privilegedHelperManager: PrivilegedHelperManager
  @State private var realtimeCoordinator: RealtimeProtectionCoordinator
  @State private var daemonCoordinator: BackgroundDaemonCoordinator
  @State private var metricsCoordinator: SystemMetricsCoordinator
  @State private var menuBarStore: MenuBarStore
  @State private var aiReviewCoordinator: AIReviewCoordinator
  @State private var hasActiveWindowOperations = false
  @State private var localization = LocalizationStore.shared

  /// 初始化应用主入口，无条件绑定代理后台常驻策略与菜单栏开关同步回调，确保主窗口关闭时同样可靠生效。
  init() {
    let resolvedEngine: any OhMyMacEngineProtocol = RustOhMyMacEngine()
    let updater = AppUpdateManager.makeDefault()
    let overlayController = ScreenCleaningOverlayController()
    let cleaningCoordinator = ScreenCleaningCoordinator(overlayPresenter: overlayController)
    let preferences = MenuBarPreferences()
    let helperManager = PrivilegedHelperManager()
    let realtime = RealtimeProtectionCoordinator(engine: resolvedEngine)
    let metrics = SystemMetricsCoordinator(engine: resolvedEngine)
    let daemon = BackgroundDaemonCoordinator(
      engine: resolvedEngine,
      metricsCoordinator: metrics,
      realtimeCoordinator: realtime
    )
    let store = MenuBarStore(
      engine: resolvedEngine,
      metricsCoordinator: metrics,
      screenCleaningCoordinator: cleaningCoordinator,
      daemonCoordinator: daemon,
      privilegedHelperManager: helperManager
    )

    preferences.onCompanionEnabledChanged = { [weak metrics, weak store] enabled in
      if enabled {
        metrics?.start()
      } else {
        store?.handlePopoverClose()
        metrics?.stop()
      }
    }
    OhMyMacAppDelegate.activeKeepRunningPolicy = {
      preferences.shouldKeepRunningInBackground
    }
    daemon.onOpenWorkspaceTarget = { [weak preferences] target in
      if let target {
        preferences?.postNavigationRequest(target: target)
      }
      Self.activateOrRequestMainWindow(mainWindowID: Self.mainWindowID)
    }
    daemon.onOpenLeftoverOffer = { [weak store] offer in
      store?.openLeftoverConfirmSheet(for: offer)
      Self.activateOrRequestMainWindow(mainWindowID: Self.mainWindowID)
    }

    let isRunningTests = ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
    let resolvedAICoordinator =
      isRunningTests ? AIReviewCoordinator.makeMock() : AIReviewCoordinator.makeLive()
    OhMyMacAppDelegate.onDidFinishLaunching = {
      [weak metrics, weak realtime, weak daemon, weak updater] in
      if preferences.isMenuBarCompanionEnabled {
        metrics?.start()
      }
      if !isRunningTests {
        BrandIconStore.shared.applyCurrentDockIcon()
        OhMyMacAppDelegate.notificationDelegate = DaemonNotificationCenterDelegate.installIfAllowed(
          responseHandler: { [weak daemon, weak updater] actionID, userInfo in
            if Self.handleAppUpdateNotification(
              actionID: actionID,
              userInfo: userInfo,
              updateManager: updater,
              mainWindowID: Self.mainWindowID
            ) {
              return
            }
            _ = await daemon?.handleNotificationResponse(
              actionIdentifier: actionID,
              userInfo: userInfo
            )
          },
          isRunningUnderTests: false
        )
        Task { await updater?.reconcilePendingInstallOnLaunch() }
        Task { await realtime?.startIfEnabled() }
        Task { await daemon?.start() }
      }
    }
    OhMyMacAppDelegate.onWillTerminate = { [weak realtime, weak daemon] in
      OhMyMacAppDelegate.notificationDelegate = nil
      realtime?.stopForTermination()
      daemon?.stopForTermination()
    }

    self.engine = resolvedEngine
    _updateManager = State(initialValue: updater)
    _screenCleaningOverlayController = State(initialValue: overlayController)
    _screenCleaningCoordinator = State(initialValue: cleaningCoordinator)
    _menuBarPreferences = State(initialValue: preferences)
    _privilegedHelperManager = State(initialValue: helperManager)
    _realtimeCoordinator = State(initialValue: realtime)
    _daemonCoordinator = State(initialValue: daemon)
    _metricsCoordinator = State(initialValue: metrics)
    _menuBarStore = State(initialValue: store)
    _aiReviewCoordinator = State(initialValue: resolvedAICoordinator)
  }

  private var appAIConfigActions: AIConfigActions {
    AIConfigActions(
      openModelConfig: {
        menuBarStore.closeLeftoverConfirmSheet()
        menuBarPreferences.postNavigationRequest(target: .aiAssistant)
        Self.activateOrRequestMainWindow(mainWindowID: Self.mainWindowID)
      },
      openQuickSetup: {
        menuBarStore.closeLeftoverConfirmSheet()
        Self.activateOrRequestMainWindow(mainWindowID: Self.mainWindowID)
        NotificationCenter.default.post(
          name: RootSplitView.openAIQuickSetupNotification,
          object: nil
        )
      }
    )
  }

  var body: some Scene {
    WindowGroup("OhMyMac", id: Self.mainWindowID) {
      RootSplitView(
        engine: engine,
        realtimeCoordinator: realtimeCoordinator,
        updateManager: updateManager,
        screenCleaningCoordinator: screenCleaningCoordinator,
        aiReviewCoordinator: aiReviewCoordinator,
        menuBarPreferences: menuBarPreferences,
        privilegedHelperManager: privilegedHelperManager,
        hasExternalActiveOperations: { menuBarStore.hasActiveMutation },
        onActiveOperationsChange: { active in
          let wasActive = hasActiveWindowOperations
          hasActiveWindowOperations = active
          if wasActive && !active {
            Task {
              let latest = await metricsCoordinator.refreshNow()
              await daemonCoordinator.reconcileAlertsNow(metricsSnapshot: latest)
            }
          }
        }
      )
      .environment(\.locale, localization.effectiveLocale)
      .sheet(
        item: Binding(
          get: {
            menuBarStore.isPopoverOpen ? nil : menuBarStore.pendingLeftoverOfferForSheet
          },
          set: { next in
            if next == nil { menuBarStore.closeLeftoverConfirmSheet() }
          }
        )
      ) { offer in
        TrashAppLeftoversConfirmSheet(
          offer: offer,
          isCleaning: daemonCoordinator.cleaningOfferID == offer.id,
          errorMessage: menuBarStore.leftoverSheetError,
          onConfirm: { selectedIDs in
            Task {
              _ = await menuBarStore.confirmCleanLeftovers(
                offer: offer,
                selectedArtifactIDs: selectedIDs
              )
            }
          },
          onCancel: {
            menuBarStore.closeLeftoverConfirmSheet()
          }
        )
        .environment(\.aiReviewCoordinator, aiReviewCoordinator)
        .environment(\.aiConfigActions, appAIConfigActions)
      }
      .task {
        if menuBarPreferences.isMenuBarCompanionEnabled {
          metricsCoordinator.start()
        }
        updateManager.startAutomaticChecks()
      }
      .toolbar {
        if #available(macOS 26.0, *) {
          ToolbarSpacer(.fixed, placement: .navigation)
        }
      }
      .toolbarVisibility(.visible, for: .windowToolbar)
      .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
    }
    .windowToolbarStyle(.unified(showsTitle: false))
    .windowBackgroundDragBehavior(.enabled)
    .defaultSize(width: 1140, height: 720)
    .commands {
      AppUpdateCommands()
    }

    MenuBarExtra(isInserted: $menuBarPreferences.isMenuBarCompanionEnabled) {
      MenuBarPopoverHostView(
        store: menuBarStore,
        preferences: menuBarPreferences,
        mainWindowID: Self.mainWindowID
      )
      .environment(\.aiReviewCoordinator, aiReviewCoordinator)
      .environment(\.aiConfigActions, appAIConfigActions)
      .environment(\.locale, localization.effectiveLocale)
    } label: {
      MenuBarStatusLabelView(indicator: menuBarStore.statusBarIndicator)
    }
    .menuBarExtraStyle(.window)

    Settings {
      MacSettingsView(
        engine: engine,
        updateManager: updateManager,
        health: engine.health(),
        hasActiveOperations: { hasActiveWindowOperations || menuBarStore.hasActiveMutation },
        menuBarPreferences: menuBarPreferences,
        privilegedHelperManager: privilegedHelperManager,
        realtimeCoordinator: realtimeCoordinator,
        daemonCoordinator: daemonCoordinator,
        aiReviewCoordinator: aiReviewCoordinator,
        onOpenAIConfig: {
          menuBarPreferences.postNavigationRequest(target: .aiAssistant)
          Self.activateOrRequestMainWindow(mainWindowID: Self.mainWindowID)
        },
        onOpenUpdateSheet: {
          NotificationCenter.default.post(
            name: RootSplitView.openUpdateSheetNotification,
            object: nil
          )
        }
      )
      .environment(\.locale, localization.effectiveLocale)
      .background(SettingsWindowChrome())
    }
  }

  /// 路由来自系统通知中心的应用自更新提醒点击与快捷重启操作。
  @MainActor
  private static func handleAppUpdateNotification(
    actionID: String,
    userInfo: [String: String],
    updateManager: AppUpdateManager?,
    mainWindowID: String
  ) -> Bool {
    let isUpdateEvent =
      userInfo[AppUpdateNotificationConstants.eventUserInfoKey] != nil
      || actionID == AppUpdateNotificationConstants.installActionID
      || actionID == AppUpdateNotificationConstants.openSheetActionID
    guard isUpdateEvent else { return false }
    if actionID == SystemUserNotificationPoster.dismissActionID {
      return true
    }
    if actionID == AppUpdateNotificationConstants.installActionID {
      updateManager?.enqueuePendingSheetAction(.installAndRestart)
      activateOrRequestMainWindow(mainWindowID: mainWindowID)
      NotificationCenter.default.post(
        name: RootSplitView.installReadyUpdateNotification,
        object: nil
      )
      return true
    }
    updateManager?.enqueuePendingSheetAction(.openSheet)
    activateOrRequestMainWindow(mainWindowID: mainWindowID)
    NotificationCenter.default.post(
      name: RootSplitView.openUpdateSheetNotification,
      object: nil
    )
    return true
  }

  /// 激活应用并将现有主工作区窗口置于最前，若主窗口已关闭则发出重开主窗口内部通知。
  @MainActor
  private static func activateOrRequestMainWindow(mainWindowID: String) {
    NSApp.activate(ignoringOtherApps: true)
    if let existing = NSApp.windows.first(where: { window in
      guard window.canBecomeMain, !(window is NSPanel) else { return false }
      guard window.isVisible || window.isMiniaturized else { return false }
      return (window.identifier?.rawValue ?? "").contains(mainWindowID)
    }) {
      if existing.isMiniaturized {
        existing.deminiaturize(nil)
      }
      existing.makeKeyAndOrderFront(nil)
    } else {
      NotificationCenter.default.post(name: openMainWindowNotification, object: nil)
    }
  }
}

/// 应用菜单栏中的检查更新与屏幕清洁模式命令组。
private struct AppUpdateCommands: Commands {
  var body: some Commands {
    CommandGroup(after: .appInfo) {
      Button(L10n.tr("menu.checkForUpdates")) {
        NotificationCenter.default.post(
          name: RootSplitView.checkForUpdatesNotification,
          object: nil
        )
      }
      Divider()
      Button(L10n.tr("menu.screenCleaning")) {
        NotificationCenter.default.post(
          name: RootSplitView.openScreenCleaningNotification,
          object: nil
        )
      }
    }
  }
}

/// 设置窗口外观适配视图，使标题栏风格与自定义内容一致。
private struct SettingsWindowChrome: NSViewRepresentable {
  /// 挂载于设置窗口内的宿主锚点视图。
  final class Anchor: NSView {
    /// 视图挂载至窗口后配置设置窗口外观及默认尺寸。
    override func viewDidMoveToWindow() {
      super.viewDidMoveToWindow()
      guard let window else { return }
      Task { @MainActor [weak window] in
        guard let window else { return }
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.styleMask.insert(.fullSizeContentView)
        window.isMovableByWindowBackground = true
        window.setContentSize(NSSize(width: 500, height: 640))
      }
    }
  }

  /// 创建设置窗口外观锚点视图。
  func makeNSView(context: Context) -> Anchor { Anchor() }

  /// 更新设置窗口外观锚点视图。
  func updateNSView(_ nsView: Anchor, context: Context) {}
}
