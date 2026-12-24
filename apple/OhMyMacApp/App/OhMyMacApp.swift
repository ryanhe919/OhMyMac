import OhMyMacCore
import OhMyMacShell
import SwiftUI

@main
struct OhMyMacApp: App {
    private let engine: any OhMyMacEngineProtocol = RustOhMyMacEngine()

    var body: some Scene {
        WindowGroup("OhMyMac") {
            RootSplitView(engine: engine)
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
        .commands { PreviewCommands() }

        Settings {
            MacSettingsView()
                .background(SettingsWindowChrome())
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
                window.setContentSize(NSSize(width: 460, height: 352))
            }
        }
    }

    func makeNSView(context: Context) -> Anchor { Anchor() }
    func updateNSView(_ nsView: Anchor, context: Context) {}
}
