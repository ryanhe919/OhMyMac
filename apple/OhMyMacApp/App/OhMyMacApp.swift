import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI

@main
struct OhMyMacApp: App {
    private let engine: any OhMyMacEngineProtocol = RustOhMyMacEngine()

    var body: some Scene {
        WindowGroup("OhMyMac") {
            RootSplitView(engine: engine)
        }
        .windowStyle(.hiddenTitleBar)
        .windowBackgroundDragBehavior(.enabled)
        .defaultSize(width: 1140, height: 720)

        Settings {
            ZStack {
                UnifiedAppBackdrop()
                VStack(alignment: .leading, spacing: 14) {
                    Text("OhMyMac 设置")
                        .font(.system(size: 16, weight: .semibold, design: .rounded))
                    GlassSurfaceCard(padding: 14, cornerRadius: 14) {
                        VStack(spacing: 8) {
                            HStack {
                                Text("技术架构").foregroundStyle(.secondary)
                                Spacer()
                                Text("SwiftUI + Swift 6 + Rust (UniFFI)").fontWeight(.medium)
                            }
                            HStack {
                                Text("分发模式").foregroundStyle(.secondary)
                                Spacer()
                                Text("非沙盒独立分发 (Apple Silicon)").fontWeight(.medium)
                            }
                        }
                        .font(.system(size: 12.5))
                    }
                }
                .padding(20)
            }
            .frame(width: 460, height: 190)
        }
    }
}
