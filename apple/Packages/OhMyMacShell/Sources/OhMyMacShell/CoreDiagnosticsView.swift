import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

public struct CoreDiagnosticsView: View {
    let engine: any OhMyMacEngineProtocol
    @Binding var health: CoreHealthInfo
    @Environment(\.macLayout) private var layout
    @State private var isRefreshing = false

    public init(engine: any OhMyMacEngineProtocol, health: Binding<CoreHealthInfo>) {
        self.engine = engine
        self._health = health
    }

    public var body: some View {
        VStack(spacing: 0) {
            MacToolbar("内核诊断") {
                Spacer()
                Button {
                    isRefreshing = true
                    health = engine.health()
                    Task {
                        try? await Task.sleep(for: .milliseconds(300))
                        isRefreshing = false
                    }
                } label: {
                    HStack(spacing: 6) {
                        if isRefreshing {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                        Text("刷新心跳")
                    }
                }
                .buttonStyle(MacButtonStyle())
                .disabled(isRefreshing)
                .help("重新读取内核运行时长和软件源")
            }
            OhMyMacScrollView {
                VStack(spacing: 0) {
                    MacArtwork.processor.view(layout.short ? 66 : 86)
                    Text("Rust Core \(health.engineVersion)")
                        .font(.system(size: 21, weight: .semibold))
                        .lineLimit(1).truncationMode(.middle).help(health.engineVersion)
                        .padding(.top, 12)
                    Label("UniFFI 连接正常", systemImage: "checkmark.circle")
                        .foregroundStyle(Theme.safeEmerald)
                        .padding(.top, 8)
                    MacSectionTitle("运行环境")
                        .frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
                        .padding(.top, layout.short ? 15 : 25)
                        .padding(.bottom, 7)
                    MacGroup {
                        MacInfoRow("宿主架构", health.hostArch, technical: true)
                        MacRule()
                        MacInfoRow("构建目标", health.rustTarget, technical: true)
                        MacRule()
                        MacInfoRow("桥接方式", "Mozilla UniFFI", technical: true)
                        MacRule()
                        MacInfoRow("桥接框架", "OhMyMacCoreFFI.xcframework", technical: true)
                        MacRule()
                        MacInfoRow("运行时长", "\(health.uptimeMs.formatted()) ms", technical: true)
                    }
                    HStack(spacing: 8) {
                        MacSectionTitle("已注册软件源")
                        Text(health.registeredProviders.count.formatted())
                            .font(.system(size: 12)).foregroundStyle(Theme.detail)
                        Spacer()
                    }
                    .frame(height: 32)
                    .padding(.top, 18).padding(.bottom, 7)
                    MacGroup {
                        if health.registeredProviders.isEmpty {
                            Label("当前没有注册的软件源。", systemImage: "info.circle")
                                .foregroundStyle(Theme.detail)
                                .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
                        }
                        ForEach(health.registeredProviders, id: \.self) { provider in
                            if provider != health.registeredProviders.first { MacRule() }
                            providerRow(provider)
                        }
                    }
                }
                .macPageContent()
            }
        }
    }

    private func providerRow(_ id: String) -> some View {
        let display: (String, String) = switch id {
        case "app_bundle": ("square.grid.2x2", "应用程序")
        case "homebrew": ("shippingbox", "Homebrew")
        default: ("puzzlepiece.extension", "扩展软件源")
        }
        return HStack(spacing: 11) {
            Image(systemName: display.0).foregroundStyle(Theme.accentBlue).font(.system(size: 16))
            Text(display.1).fontWeight(.medium)
            Spacer()
            Text(id).font(.system(size: 12, design: .monospaced))
                .foregroundStyle(Theme.detail).textSelection(.enabled)
                .lineLimit(2).truncationMode(.middle).help(id)
        }
        .frame(minHeight: layout.short ? 45 : 52)
    }
}

public struct MacSettingsView: View {
    @Environment(\.dismissWindow) private var dismissWindow
    @State private var titlebarInset: CGFloat = 0

    public init() {}

    public var body: some View {
        VStack(spacing: 0) {
            Text("设置").font(.system(size: 13, weight: .semibold))
                .frame(maxWidth: .infinity).frame(height: 49)
                .overlay(alignment: .trailing) {
                    MacIconButton("关闭设置", symbol: "xmark", style: .close) { dismissWindow() }
                        .keyboardShortcut(.cancelAction)
                }
            MacArtwork.mark.view(72).padding(.top, 16)
            Text("OhMyMac").font(.system(size: 21, weight: .semibold))
                .tracking(-0.45).padding(.top, 11)
            Spacer()
            MacGroup {
                MacInfoRow("技术架构", "SwiftUI · Swift 6 · Rust (UniFFI)")
                MacRule()
                MacInfoRow("分发方式", "非沙盒独立分发")
                MacRule()
                MacInfoRow("芯片平台", "Apple Silicon")
            }
        }
        .foregroundStyle(Theme.ink)
        .font(.system(size: 13))
        .padding(.horizontal, 22).padding(.bottom, 24)
        .frame(width: 460)
        .background(Theme.panel)
        .ignoresSafeArea(.container, edges: .top)
        .frame(height: 352 - titlebarInset)
        .onGeometryChange(for: CGFloat.self) { $0.safeAreaInsets.top } action: { titlebarInset = $0 }
    }
}
