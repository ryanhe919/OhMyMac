import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

public struct UninstallerHomeView: View {
    public struct ProbeResult: Equatable, Sendable {
        public let allowed: Bool
        public let message: String

        public init(allowed: Bool, message: String) {
            self.allowed = allowed
            self.message = message
        }
    }

    private let engine: any OhMyMacEngineProtocol
    private let hasActiveOperations: Bool
    @State private var probePath: String
    @State private var probeResult: ProbeResult?
    @State private var fdaStatus: FullDiskAccessStatus
    @State private var isRefreshingFDA = false
    @State private var isShowingFDAGuide = false
    private let onGuidePresentationChange: (Bool) -> Void
    @FocusState private var pathFocused: Bool
    @Environment(\.macLayout) private var layout
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(
        engine: any OhMyMacEngineProtocol,
        initialProbePath: String = "/System/Applications/Safari.app",
        initialProbeResult: ProbeResult? = nil,
        initialHasFDA: Bool? = nil,
        hasActiveOperations: Bool = false,
        onGuidePresentationChange: @escaping (Bool) -> Void = { _ in }
    ) {
        self.engine = engine
        self.hasActiveOperations = hasActiveOperations
        self.onGuidePresentationChange = onGuidePresentationChange
        _probePath = State(initialValue: initialProbePath)
        _probeResult = State(initialValue: initialProbeResult)
        if let initialHasFDA {
            _fdaStatus = State(initialValue: FullDiskAccessStatus(
                isGranted: initialHasFDA, checkedProbePath: "",
                appBundleURL: MacOSHostServices.currentAppBundleURL, isInApplicationsFolder: true
            ))
        } else {
            _fdaStatus = State(initialValue: MacOSHostServices.fullDiskAccessStatus())
        }
    }

    private var granted: Bool { fdaStatus.isGranted }

    public var body: some View {
        VStack(spacing: 0) {
            MacToolbar("安全卸载") {
                Spacer()
                Button { refreshStatus() } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 13, weight: .medium))
                        .symbolEffect(.rotate, isActive: isRefreshingFDA && !reduceMotion)
                        .frame(width: 20, height: 20)
                        .contentShape(Circle())
                }
                .buttonStyle(MacButtonStyle(.toolbar))
                .disabled(isRefreshingFDA)
                .accessibilityLabel("刷新权限状态").help("刷新权限状态")
            }
            OhMyMacScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    permission
                    sectionHeader("路径安全校验") { exampleMenu }
                    pathCheck
                    Text("校验只检查路径，不会移动或删除文件。")
                        .font(.system(size: 12)).foregroundStyle(Theme.detail)
                        .padding(.horizontal, 4).padding(.top, 10)
                    sectionHeader("移除规则") {
                        Text("所有高危移除均经 Rust SafetyGuard 校验与二次确认").font(.system(size: 12)).foregroundStyle(Theme.detail)
                    }
                    MacGroup {
                        rule("trash", "废纸篓优先", "确认后移入，可从废纸篓恢复。")
                        MacRule()
                        rule("checkmark.circle", "精确匹配", "按 Bundle ID 或容器匹配，默认选中。")
                        MacRule()
                        rule("eye", "可能相关", "仅名称相似，需手动选择。")
                    }
                }
                .macPageContent()
            }
        }
        .onAppear { if probeResult == nil && !probePath.isEmpty { validate() } }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            fdaStatus = MacOSHostServices.fullDiskAccessStatus()
        }
        .onChange(of: isShowingFDAGuide) { onGuidePresentationChange(isShowingFDAGuide) }
        .sheet(isPresented: $isShowingFDAGuide, onDismiss: {
            fdaStatus = MacOSHostServices.fullDiskAccessStatus()
        }) {
            FullDiskAccessGuideView(
                initialStatus: fdaStatus,
                hasActiveOperations: hasActiveOperations,
                onRefreshStatus: {
                    let current = MacOSHostServices.fullDiskAccessStatus()
                    fdaStatus = current
                    return current
                },
                onClose: { isShowingFDAGuide = false }
            )
        }
    }

    private var permission: some View {
        HStack(spacing: 17) {
            MacArtwork.crystal.view(86)
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 10) {
                    Text("完全磁盘访问权限").font(.system(size: 18, weight: .semibold))
                    Label(granted ? "已授权" : "未授权", systemImage: granted ? "checkmark.circle" : "info.circle")
                        .font(.system(size: 12)).foregroundStyle(granted ? Theme.safeEmerald : Theme.brewAmber)
                }
                Text(granted ? "已获得受保护目录的读取权限。" : "仍可校验路径，扫描时将跳过受保护的目录。")
                    .foregroundStyle(Theme.detail)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            MacControlGroup {
                HStack(spacing: 8) {
                    Button { isShowingFDAGuide = true } label: {
                        Label(granted ? "权限说明" : "图文说明", systemImage: "book")
                    }
                    .buttonStyle(MacButtonStyle(.secondary))
                    if !granted {
                        Button("分步引导") {
                            FullDiskAccessCoachController.shared.start(
                                canRelaunch: { !hasActiveOperations }
                            ) { fdaStatus = $0 }
                        }
                        .buttonStyle(MacButtonStyle(.primary))
                        .help("打开系统设置，并在旁边显示分步指引")
                    }
                }
            }
        }
        .padding(.leading, 19).padding(.trailing, 24)
        .padding(.vertical, layout.short ? 16 : 23)
        .background {
            ZStack {
                Theme.soft
                RadialGradient(colors: [Color.blue.opacity(0.13), .clear],
                               center: .init(x: 0.08, y: 0.05), startRadius: 0, endRadius: 210)
            }
            .clipShape(RoundedRectangle(cornerRadius: 26, style: .continuous))
        }
        .overlay(RoundedRectangle(cornerRadius: 26, style: .continuous).strokeBorder(Theme.line))
    }

    private func sectionHeader<Content: View>(_ title: String, @ViewBuilder actions: () -> Content) -> some View {
        HStack {
            MacSectionTitle(title)
            Spacer()
            actions()
        }
        .padding(.horizontal, 3)
        .frame(height: 32)
        .padding(.top, layout.short ? 15 : 23)
        .padding(.bottom, 7)
    }

    private var exampleMenu: some View {
        Menu {
            Button("用户应用") { example("/Applications/Example.app") }
            Button("受保护的系统应用") { example("/System/Applications/Safari.app") }
            Button("较长的缓存路径") {
                example("/Users/example/Library/Application Support/Example Suite/Nested Subfolder/Cache Data 2026")
            }
            Divider()
            Button("空路径") { example("") }
        } label: {
            HStack(spacing: 6) {
                Text("示例路径")
                Image(systemName: "chevron.down").font(.system(size: 10))
            }
        }
        .macGlassMenu()
    }

    private var pathCheck: some View {
        MacGroup(cornerRadius: 24, horizontalPadding: 14) {
            VStack(alignment: .leading, spacing: 14) {
                MacControlGroup {
                    HStack(spacing: 10) {
                        HStack(spacing: 7) {
                            Image(systemName: "folder").foregroundStyle(Theme.detail)
                            TextField("输入绝对路径", text: Binding(
                                get: { probePath },
                                set: { newPath in
                                    guard newPath != probePath else { return }
                                    probePath = newPath
                                    probeResult = nil
                                }
                            ))
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                            .accessibilityLabel("待校验的绝对路径")
                            .focused($pathFocused)
                            .help(probePath)
                            .onSubmit { validate() }
                        }
                        .padding(.horizontal, 13)
                        .frame(height: 34)
                        .macFieldSurface(focused: pathFocused)
                        Button("校验路径") { validate() }
                            .buttonStyle(MacButtonStyle(granted ? .primary : .secondary))
                    }
                }
                HStack(spacing: 12) {
                    if let result = probeResult {
                        Label(result.allowed ? "校验通过" : "已拦截",
                              systemImage: result.allowed ? "checkmark.circle" : "lock")
                            .fontWeight(.medium)
                            .foregroundStyle(result.allowed ? Theme.safeEmerald : Theme.dangerCoral)
                            .fixedSize()
                        Text(result.message).lineLimit(2).truncationMode(.middle).help(result.message)
                    } else {
                        Label("路径已更改，请重新校验。", systemImage: "info.circle")
                    }
                }
                .foregroundStyle(Theme.detail)
                .frame(minHeight: 20)
                .padding(.horizontal, 3)
                .accessibilityElement(children: .combine)
            }
            .padding(.vertical, 14)
        }
    }

    private func rule(_ symbol: String, _ label: String, _ note: String) -> some View {
        HStack(spacing: 11) {
            Image(systemName: symbol).font(.system(size: 15)).foregroundStyle(Theme.accentBlue).frame(width: 18)
            Text(label).fontWeight(.medium)
            Spacer()
            Text(note).foregroundStyle(Theme.detail)
        }
        .frame(minHeight: layout.short ? 45 : 52)
    }

    private func example(_ path: String) {
        probePath = path
        validate()
    }

    private func validate() {
        do {
            let allowed = try engine.validateRemovablePath(probePath)
            probeResult = ProbeResult(allowed: allowed, message: allowed ? "通过路径规则，尚未移动任何文件。" : "该路径不可移除。")
        } catch {
            let message: String
            if !probePath.hasPrefix("/") {
                message = "请输入以 / 开头的绝对路径。"
            } else if probePath.hasPrefix("/System/") {
                message = "系统路径受保护，请选择其他位置。"
            } else {
                message = error.localizedDescription
            }
            probeResult = ProbeResult(allowed: false, message: message)
        }
    }

    private func refreshStatus() {
        isRefreshingFDA = true
        fdaStatus = MacOSHostServices.fullDiskAccessStatus()
        Task {
            try? await Task.sleep(for: .milliseconds(300))
            isRefreshingFDA = false
        }
    }
}
