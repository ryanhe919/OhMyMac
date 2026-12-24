import OhMyMacCore
import OhMyMacShell
import SwiftUI

@main
struct OhMyMacApp: App {
  private let engine: any OhMyMacEngineProtocol = RustOhMyMacEngine()
  @State private var updateManager = AppUpdateManager.makeDefault()
  @State private var hasActiveOperations = false
  @State private var localization = LocalizationStore.shared

  var body: some Scene {
    WindowGroup("OhMyMac") {
      RootSplitView(
        engine: engine,
        updateManager: updateManager,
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

private struct AppUpdateCommands: Commands {
  var body: some Commands {
    CommandGroup(after: .appInfo) {
      Button(L10n.tr("menu.checkForUpdates")) {
        NotificationCenter.default.post(
          name: RootSplitView.checkForUpdatesNotification,
          object: nil
        )
      }
    }
  }
}

/// Settings uses a separate AppKit panel whose default opaque title bar would mask the custom heading.
private struct SettingsWindowChrome: NSViewRepresentable {
  final class Anchor: NSView {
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

  func makeNSView(context: Context) -> Anchor { Anchor() }
  func updateNSView(_ nsView: Anchor, context: Context) {}
}
