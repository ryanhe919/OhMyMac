import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

public struct FullDiskAccessGuideView: View {
    @State private var status: FullDiskAccessStatus
    @State private var hasOpenedSettings: Bool
    @State private var isChecking = false
    @State private var lastChecked: Date?
    private let hasActiveOperations: Bool
    private let onRefreshStatus: () -> FullDiskAccessStatus
    private let onClose: (() -> Void)?
    @Environment(\.dismiss) private var dismiss

    public init(
        initialStatus: FullDiskAccessStatus? = nil,
        initialHasOpenedSettings: Bool = false,
        hasActiveOperations: Bool = false,
        onRefreshStatus: @escaping () -> FullDiskAccessStatus = { MacOSHostServices.fullDiskAccessStatus() },
        onClose: (() -> Void)? = nil
    ) {
        _status = State(initialValue: initialStatus ?? onRefreshStatus())
        _hasOpenedSettings = State(initialValue: initialHasOpenedSettings)
        self.hasActiveOperations = hasActiveOperations
        self.onRefreshStatus = onRefreshStatus
        self.onClose = onClose
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 14) {
                MacArtwork.crystal.view(52)
                VStack(alignment: .leading, spacing: 5) {
                    Text("完全磁盘访问权限").font(.system(size: 19, weight: .semibold))
                    Text("用于检查受保护的应用数据。也可以稍后再设置。").foregroundStyle(Theme.detail)
                }
            }
            .padding(.bottom, 12)

            step(1) {
                HStack {
                    description("打开系统设置", "隐私与安全性 › 完全磁盘访问权限")
                    Spacer()
                    Button {
                        hasOpenedSettings = true
                        MacOSHostServices.openFullDiskAccessSettings()
                    } label: {
                        HStack(spacing: 6) {
                            Text(hasOpenedSettings ? "重开系统设置" : "打开系统设置")
                            Image(systemName: "arrow.up.right.square")
                        }
                    }
                    .buttonStyle(MacButtonStyle(.primary))
                }
            }
            MacRule()
            step(2) {
                VStack(alignment: .leading, spacing: 10) {
                    MacSectionTitle("添加并开启 OhMyMac")
                    HStack(spacing: 20) {
                        VStack(alignment: .leading, spacing: 9) {
                            HStack(spacing: 10) {
                                MacArtwork.mark.view(26)
                                Text(status.appDisplayName).lineLimit(1)
                                Spacer()
                                AccessSwitchIllustration()
                            }
                            .padding(10)
                            .background(Theme.paper, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            HStack(spacing: 16) {
                                Image(systemName: "plus")
                                Image(systemName: "minus")
                            }
                            .foregroundStyle(Theme.detail)
                            .padding(.leading, 7)
                            .accessibilityHidden(true)
                        }
                        .padding(8).frame(width: 227, height: 94)
                        .background(Theme.field, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                        .contentShape(Rectangle())
                        .onDrag { NSItemProvider(object: status.appBundleURL as NSURL) }
                        .help("按住示意卡片，将应用拖入系统设置列表")
                        VStack(alignment: .leading, spacing: 5) {
                            Text("若列表中没有应用，可将其拖入列表，或点「＋」后按 ⌘⇧G 粘贴路径。")
                                .foregroundStyle(Theme.detail)
                                .lineSpacing(3).fixedSize(horizontal: false, vertical: true)
                            Text(status.appPath)
                                .font(.system(size: 12, design: .monospaced))
                                .lineLimit(1).truncationMode(.middle)
                                .textSelection(.enabled).help(status.appPath)
                            AccessPathActions(status: status)
                                .padding(.top, 3)
                        }
                    }
                }
            }
            MacRule()
            step(3) {
                HStack {
                    description("退出并重新打开", "按系统提示验证身份，然后选择“退出并重新打开”。")
                    Spacer()
                    if hasOpenedSettings && !status.isGranted {
                        Button("重新打开") { MacOSHostServices.relaunchCurrentApp() }
                            .buttonStyle(MacButtonStyle())
                            .disabled(status.appBundleURL.pathExtension != "app" || hasActiveOperations)
                            .help(hasActiveOperations
                                  ? "当前有升级或清理任务正在运行，请等待完成后再重启 OhMyMac"
                                  : "已选择“稍后”时，可重新启动 OhMyMac 使权限生效")
                    }
                }
            }
            MacRule()
            step(4) {
                HStack {
                    description("返回后验证权限", "切回 OhMyMac 时会自动检测。")
                    Spacer()
                    Button(isChecking ? "检测中…" : "重新检测") {
                        isChecking = true
                        refresh()
                        Task {
                            try? await Task.sleep(for: .milliseconds(260))
                            isChecking = false
                        }
                    }
                    .buttonStyle(MacButtonStyle())
                    .disabled(isChecking)
                }
            }
            Spacer(minLength: 3)
            MacRule()
            HStack {
                Label(status.isGranted ? "已授权" : "尚未授权",
                      systemImage: status.isGranted ? "checkmark.circle" : "info.circle")
                    .foregroundStyle(status.isGranted ? Theme.safeEmerald : Theme.brewAmber)
                if let lastChecked {
                    Text("上次检测 \(lastChecked.formatted(date: .omitted, time: .standard))")
                        .font(.system(size: 12)).foregroundStyle(Theme.detail)
                }
                Spacer()
                Button(status.isGranted ? "完成" : "稍后设置", action: close)
                    .buttonStyle(MacButtonStyle()).keyboardShortcut(.cancelAction)
            }
            .padding(.top, 15)
        }
        .padding(.top, 24).padding(.bottom, 20).padding(.horizontal, 26)
        .frame(width: 660, height: 558)
        .macSheetSurface()
        .overlay(alignment: .topTrailing) {
            MacIconButton("关闭权限说明", symbol: "xmark", style: .close, action: close).padding(14)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in refresh() }
    }

    private func step<Content: View>(_ number: Int, @ViewBuilder content: () -> Content) -> some View {
        HStack(alignment: .top, spacing: 13) {
            Text(number.formatted())
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Theme.accentBlue)
                .frame(width: 23, height: 23)
                .background(Theme.selection, in: Circle())
            content()
        }
        .frame(minHeight: number == 2 ? 163 : 77, alignment: .leading)
    }

    private func description(_ title: String, _ note: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            MacSectionTitle(title)
            Text(note).foregroundStyle(Theme.detail)
        }
    }

    private func refresh() {
        status = onRefreshStatus()
        lastChecked = Date()
    }

    private func close() {
        if let onClose { onClose() } else { dismiss() }
    }
}

struct AccessPathActions: View {
    let status: FullDiskAccessStatus
    @State private var copied = false

    var body: some View {
        MacControlGroup(spacing: 6) {
            HStack(spacing: 8) {
                Button {
                    MacOSHostServices.copyCurrentAppPathToClipboard()
                    copied = true
                } label: {
                    Label(copied ? "已复制" : "复制路径", systemImage: copied ? "checkmark" : "doc.on.doc")
                }
                .help(status.appPath)
                Button { MacOSHostServices.revealCurrentAppInFinder() } label: {
                    Label("在 Finder 中显示", systemImage: "folder")
                }
            }
            .buttonStyle(MacButtonStyle(.link))
        }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            if !Task.isCancelled { copied = false }
        }
    }
}

struct AccessSwitchIllustration: View {
    var body: some View {
        Toggle("开关示意", isOn: .constant(true))
            .toggleStyle(.switch)
            .labelsHidden()
            .controlSize(.small)
            .tint(OhMyMacTheme.primaryButton)
            .allowsHitTesting(false)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("开关示意，请在系统设置中开启")
    }
}
