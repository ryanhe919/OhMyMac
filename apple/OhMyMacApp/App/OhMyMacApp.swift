import OhMyMacCore
import OhMyMacShell
import SwiftUI

@main
struct OhMyMacApp: App {
  private let engine: any OhMyMacEngineProtocol = RustOhMyMacEngine()
  @State private var updateManager = AppUpdateManager.makeDefault()

  var body: some Scene {
    WindowGroup("OhMyMac") {
      RootSplitView(engine: engine, updateManager: updateManager)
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
      PreviewCommands()
    }

    Settings {
      MacSettingsView(
        updateManager: updateManager,
        health: engine.health(),
        onOpenUpdateSheet: {
          NotificationCenter.default.post(
            name: RootSplitView.openUpdateSheetNotification,
            object: nil
          )
        }
      )
      .background(SettingsWindowChrome())
    }
  }
}

private struct AppUpdateCommands: Commands {
  var body: some Commands {
    CommandGroup(after: .appInfo) {
      Button("检查更新…") {
        NotificationCenter.default.post(
          name: RootSplitView.checkForUpdatesNotification,
          object: nil
        )
      }
    }
  }
}

private struct PreviewCommands: Commands {
  @FocusedBinding(\.removalPreview) private var showingPreview

  var body: some Commands {
    CommandGroup(after: .help) {
      Button("预览卸载确认界面…") { showingPreview = true }
        .disabled(showingPreview == nil)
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
        window.setContentSize(NSSize(width: 500, height: 590))
      }
    }
  }

  func makeNSView(context: Context) -> Anchor { Anchor() }
  func updateNSView(_ nsView: Anchor, context: Context) {}
}
