// 应用程序入口，负责注册主窗口、常驻菜单栏伴侣、设置窗口及更新与屏幕清洁菜单命令。

import AppKit
import FeatureMenuBar
import OhMyMacCore
import OhMyMacShell
import SwiftUI

/// 应用程序主入口，声明主工作区窗口、常驻菜单栏伴侣与系统设置场景。
@main
struct OhMyMacApp: App {
  private static let mainWindowID = "main-workspace"  // 主工作区窗口组唯一场景标识符

  @NSApplicationDelegateAdaptor(OhMyMacAppDelegate.self) private var appDelegate
  @Environment(\.openWindow) private var openWindow

  private let engine: any OhMyMacEngineProtocol
  @State private var updateManager = AppUpdateManager.makeDefault()
  @State private var screenCleaningOverlayController: ScreenCleaningOverlayController
  @State private var screenCleaningCoordinator: ScreenCleaningCoordinator
  @State private var menuBarPreferences: MenuBarPreferences
  @State private var metricsCoordinator: SystemMetricsCoordinator
  @State private var menuBarStore: MenuBarStore
  @State private var hasActiveOperations = false
  @State private var localization = LocalizationStore.shared

  /// 初始化应用主入口并装配跨窗口共享的屏幕清洁协调器、实时指标协调器与菜单栏状态容器。
  init() {
    let resolvedEngine: any OhMyMacEngineProtocol = RustOhMyMacEngine()
    let overlayController = ScreenCleaningOverlayController()
    let cleaningCoordinator = ScreenCleaningCoordinator(overlayPresenter: overlayController)
    let preferences = MenuBarPreferences()
    let metrics = SystemMetricsCoordinator(engine: resolvedEngine)
    let store = MenuBarStore(
      engine: resolvedEngine,
      metricsCoordinator: metrics,
      screenCleaningCoordinator: cleaningCoordinator
    )
    self.engine = resolvedEngine
    _screenCleaningOverlayController = State(initialValue: overlayController)
    _screenCleaningCoordinator = State(initialValue: cleaningCoordinator)
    _menuBarPreferences = State(initialValue: preferences)
    _metricsCoordinator = State(initialValue: metrics)
    _menuBarStore = State(initialValue: store)
  }

  var body: some Scene {
    WindowGroup("OhMyMac", id: Self.mainWindowID) {
      RootSplitView(
        engine: engine,
        updateManager: updateManager,
        screenCleaningCoordinator: screenCleaningCoordinator,
        menuBarPreferences: menuBarPreferences,
        onActiveOperationsChange: { hasActiveOperations = $0 }
      )
      .environment(\.locale, localization.effectiveLocale)
      .task {
        configureLifecycleAndMetrics()
        updateManager.startAutomaticChecks()
      }
      .onChange(of: menuBarPreferences.isMenuBarCompanionEnabled) { _, enabled in
        if enabled {
          metricsCoordinator.start()
        } else {
          metricsCoordinator.stop()
        }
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
      MenuBarPopoverView(
        store: menuBarStore,
        onOpenMainWindow: { targetSection in
          openMainWorkspace(targetSection: targetSection)
        },
        onOpenScreenCleaning: {
          openScreenCleaningFromMenuBar()
        },
        onQuitApp: {
          NSApp.terminate(nil)
        }
      )
      .environment(\.locale, localization.effectiveLocale)
      .onAppear {
        configureLifecycleAndMetrics()
        menuBarStore.handlePopoverOpen()
      }
      .onDisappear {
        menuBarStore.handlePopoverClose()
      }
    } label: {
      MenuBarStatusLabelView(indicator: menuBarStore.statusBarIndicator)
    }
    .menuBarExtraStyle(.window)

    Settings {
      MacSettingsView(
        engine: engine,
        updateManager: updateManager,
        health: engine.health(),
        hasActiveOperations: { hasActiveOperations },
        menuBarPreferences: menuBarPreferences,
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

  /// 绑定应用代理后台保活策略并按当前菜单栏开关启动低功耗实时监控采样。
  private func configureLifecycleAndMetrics() {
    let prefs = menuBarPreferences
    appDelegate.shouldKeepRunningInBackground = {
      prefs.shouldKeepRunningInBackground
    }
    if prefs.isMenuBarCompanionEnabled {
      metricsCoordinator.start()
    }
  }

  /// 激活主窗口（不存在时重新创建）并按需跳转至菜单栏卡片对应的目标工作区。
  private func openMainWorkspace(targetSection: String?) {
    if let targetSection {
      menuBarPreferences.postNavigationRequest(section: targetSection)
    }
    NSApp.activate(ignoringOtherApps: true)
    if let existing = findExistingMainWindow() {
      existing.makeKeyAndOrderFront(nil)
    } else {
      openWindow(id: Self.mainWindowID)
    }
  }

  /// 从菜单栏快捷动作唤醒主窗口并立即弹出屏幕清洁模式启动面板。
  private func openScreenCleaningFromMenuBar() {
    NSApp.activate(ignoringOtherApps: true)
    if let existing = findExistingMainWindow() {
      existing.makeKeyAndOrderFront(nil)
      NotificationCenter.default.post(
        name: RootSplitView.openScreenCleaningNotification,
        object: nil
      )
    } else {
      menuBarPreferences.markPendingScreenCleaningSheet()
      openWindow(id: Self.mainWindowID)
    }
  }

  /// 查找当前进程内已存在的主工作区普通窗口以复用焦点而不重复新建窗口。
  private func findExistingMainWindow() -> NSWindow? {
    NSApp.windows.first { window in
      guard window.canBecomeMain, !(window is NSPanel) else { return false }
      let rawID = window.identifier?.rawValue ?? ""
      return rawID.contains(Self.mainWindowID)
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
