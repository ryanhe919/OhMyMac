// 应用程序入口，负责注册主窗口、设置窗口及更新菜单命令。

import OhMyMacCore
import OhMyMacShell
import SwiftUI

/// 应用程序主入口，声明主工作区窗口与系统设置场景。
@main
struct OhMyMacApp: App {
  private let engine: any OhMyMacEngineProtocol = RustOhMyMacEngine()
  @State private var updateManager = AppUpdateManager.makeDefault()
  @State private var screenCleaningOverlayController: ScreenCleaningOverlayController
  @State private var screenCleaningCoordinator: ScreenCleaningCoordinator
  @State private var hasActiveOperations = false
  @State private var localization = LocalizationStore.shared

  /// 初始化应用主入口并装配跨窗口共享的屏幕清洁协调器与多显示器蒙层控制器。
  init() {
    let overlayController = ScreenCleaningOverlayController()
    _screenCleaningOverlayController = State(initialValue: overlayController)
    _screenCleaningCoordinator = State(
      initialValue: ScreenCleaningCoordinator(overlayPresenter: overlayController)
    )
  }

  var body: some Scene {
    WindowGroup("OhMyMac") {
      RootSplitView(
        engine: engine,
        updateManager: updateManager,
        screenCleaningCoordinator: screenCleaningCoordinator,
        onActiveOperationsChange: { hasActiveOperations = $0 }
      )
      .environment(\.locale, localization.effectiveLocale)
      .task {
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

    Settings {
      MacSettingsView(
        engine: engine,
        updateManager: updateManager,
        health: engine.health(),
        hasActiveOperations: { hasActiveOperations },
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
