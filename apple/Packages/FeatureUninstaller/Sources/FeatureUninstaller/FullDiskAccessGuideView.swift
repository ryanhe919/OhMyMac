import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// Beginner-friendly, interactive step-by-step tutorial guiding users through
/// enabling macOS Full Disk Access (完全磁盘访问权限) with visual System Settings preview,
/// drag-and-drop app card, clipboard path copy (`⌘⇧G`), Finder reveal, relaunch, and auto-recheck.
public struct FullDiskAccessGuideView: View {
    @State private var status: FullDiskAccessStatus
    @State private var hasOpenedSettings: Bool
    @State private var copiedPath = false
    @State private var isChecking = false
    @State private var lastCheckedText: String?

    private let onRefreshStatus: () -> FullDiskAccessStatus
    private let onClose: (() -> Void)?
    @Environment(\.colorScheme) private var colorScheme

    public init(
        initialStatus: FullDiskAccessStatus? = nil,
        initialHasOpenedSettings: Bool = false,
        onRefreshStatus: @escaping () -> FullDiskAccessStatus = { MacOSHostServices.fullDiskAccessStatus() },
        onClose: (() -> Void)? = nil
    ) {
        let resolved = initialStatus ?? onRefreshStatus()
        _status = State(initialValue: resolved)
        _hasOpenedSettings = State(initialValue: initialHasOpenedSettings)
        self.onRefreshStatus = onRefreshStatus
        self.onClose = onClose
    }

    public var body: some View {
        ZStack {
            UnifiedAppBackdrop()

            VStack(spacing: 0) {
                headerBar

                OhMyMacScrollView(trailingInset: 4) {
                    VStack(alignment: .leading, spacing: 14) {
                        if status.isGranted {
                            grantedSuccessCard
                        }

                        overviewAndVisualPreviewCard
                        tutorialStepsSection
                    }
                    .padding(.horizontal, 20)
                    .padding(.top, 4)
                    .padding(.bottom, 16)
                }

                footerBar
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            refreshStatus(showSpinner: false)
        }
        .ignoresSafeArea(.container, edges: .top)
    }

    // MARK: - Fixed Header (Zero Jitter)

    private var headerBar: some View {
        HStack(spacing: 12) {
            Image(systemName: status.isGranted ? "checkmark.shield.fill" : "lock.shield.fill")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(status.isGranted ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber)
                .frame(width: 34, height: 34)
                .ohMyMacGlassBubble(
                    tint: status.isGranted ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber,
                    isSelected: true,
                    isInteractive: false,
                    in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                )

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text("开启完全磁盘访问权限")
                        .font(.system(size: 16.5, weight: .semibold, design: .rounded))
                        .lineLimit(1)

                    StatusBadge(
                        status.isGranted ? "已授权" : "未授权",
                        systemImage: status.isGranted ? "checkmark.circle.fill" : "exclamationmark.circle.fill",
                        tint: status.isGranted ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber
                    )
                }
                Text("跟随下方 4 步图文指引，约 20 秒即可完成配置")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            if let onClose {
                GlassBubbleButton(
                    systemImage: "xmark",
                    tooltip: "关闭权限指引",
                    fixedWidth: 30,
                    action: onClose
                )
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 8)
        .frame(height: 68)
    }

    // MARK: - Granted Banner

    private var grantedSuccessCard: some View {
        GlassSurfaceCard(padding: 14, cornerRadius: 15, tint: OhMyMacTheme.safeEmerald, isHighlighted: true) {
            HStack(spacing: 12) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.system(size: 22))
                    .foregroundStyle(OhMyMacTheme.safeEmerald)

                VStack(alignment: .leading, spacing: 3) {
                    Text("完全磁盘访问权限已生效")
                        .font(.system(size: 13.5, weight: .semibold))
                    Text("OhMyMac 现已可以安全扫描 ~/Library/Containers、Group Containers 等受保护目录中的残留文件。")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 8)

                if let onClose {
                    GlassBubbleButton(
                        "完成",
                        systemImage: "checkmark",
                        tint: OhMyMacTheme.safeEmerald,
                        isProminent: true,
                        fixedWidth: 84,
                        action: onClose
                    )
                }
            }
        }
    }

    // MARK: - Plain-Language Safety Reassurance + Visual macOS Settings Illustration

    private var overviewAndVisualPreviewCard: some View {
        GlassSurfaceCard(padding: 15, cornerRadius: 16) {
            HStack(alignment: .center, spacing: 16) {
                VStack(alignment: .leading, spacing: 9) {
                    Text("为什么需要这项权限？")
                        .font(.system(size: 13.5, weight: .semibold))

                    reassuranceRow(
                        icon: "magnifyingglass.circle.fill",
                        tint: OhMyMacTheme.accentBlue,
                        text: "精准扫描 ~/Library 下受系统保护的应用缓存与残留文件"
                    )
                    reassuranceRow(
                        icon: "lock.fill",
                        tint: OhMyMacTheme.safeEmerald,
                        text: "全部检测在本地完成，不上传任何隐私数据"
                    )
                    reassuranceRow(
                        icon: "trash.fill",
                        tint: OhMyMacTheme.caskViolet,
                        text: "卸载默认移入废纸篓可撤销；暂不授权也能用基础盘点"
                    )
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                SystemSettingsMiniDiagram(isGranted: status.isGranted)
                    .frame(width: 266)
            }
        }
    }

    private func reassuranceRow(icon: String, tint: Color, text: String) -> some View {
        HStack(alignment: .top, spacing: 7) {
            Image(systemName: icon)
                .font(.system(size: 12.5))
                .foregroundStyle(tint)
                .frame(width: 16, height: 16)
                .padding(.top, 1)
            Text(text)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: - 4 Numbered Interactive Steps

    private var tutorialStepsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Step 1: Open System Settings
            stepCard(
                number: 1,
                title: "打开系统设置中的「完全磁盘访问权限」",
                subtitle: "点击右侧按钮，macOS 会直接跳转到「系统设置 → 隐私与安全性 → 完全磁盘访问权限」。",
                isCompleted: status.isGranted || hasOpenedSettings
            ) {
                GlassBubbleButton(
                    hasOpenedSettings ? "再次打开设置" : "打开系统设置",
                    systemImage: "gearshape.fill",
                    tooltip: "直接跳转到 macOS 完全磁盘访问权限页面",
                    tint: OhMyMacTheme.accentBlue,
                    isProminent: !status.isGranted,
                    fixedWidth: 126
                ) {
                    hasOpenedSettings = true
                    MacOSHostServices.openFullDiskAccessSettings()
                }
            }

            // Step 2: Toggle Switch or Add App (Drag & Drop OR Copy Path / Reveal in Finder)
            stepCard(
                number: 2,
                title: "在列表中找到并打开 OhMyMac 开关",
                subtitle: "找到「\(status.appDisplayName)」后打开右侧开关（系统可能要求输入开机密码或触控 ID）。",
                isCompleted: status.isGranted
            ) {
                EmptyView()
            } extraContent: {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 6) {
                        Image(systemName: "questionmark.circle.fill")
                            .font(.system(size: 11.5))
                            .foregroundStyle(OhMyMacTheme.brewAmber)
                        Text("如果列表里找不到 \(status.appDisplayName)？任选下面一种最简单的方法添加：")
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(.primary)
                    }

                    HStack(alignment: .top, spacing: 10) {
                        // Method A: Direct Drag-and-Drop Card
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 5) {
                                StatusBadge("方法 A · 推荐", tint: OhMyMacTheme.accentBlue)
                                Text("直接拖进系统设置列表")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .lineLimit(1)
                            }

                            HStack(spacing: 9) {
                                Image(nsImage: AppIconCache.shared.icon(forPath: status.appPath))
                                    .resizable()
                                    .interpolation(.high)
                                    .frame(width: 30, height: 30)
                                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))

                                VStack(alignment: .leading, spacing: 2) {
                                    Text("\(status.appDisplayName).app")
                                        .font(.system(size: 12, weight: .semibold))
                                        .lineLimit(1)
                                    Text("按住此卡片拖到系统设置右侧列表")
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                                .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

                                Image(systemName: "hand.draw.fill")
                                    .font(.system(size: 13))
                                    .foregroundStyle(OhMyMacTheme.accentBlue)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .background(
                                OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.11 : 0.08),
                                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                            )
                            .overlay {
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(
                                        OhMyMacTheme.accentBlue.opacity(0.45),
                                        style: StrokeStyle(lineWidth: 1, dash: [5, 4])
                                    )
                            }
                            .help("按住并拖动到 macOS 系统设置 -> 完全磁盘访问权限列表中：\(status.appPath)")
                            .onDrag {
                                NSItemProvider(object: status.appBundleURL as NSURL)
                            }
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                        // Method B: Click `+` button + Paste Path (`⌘⇧G`) or Reveal in Finder
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 5) {
                                StatusBadge("方法 B", tint: .secondary)
                                Text("点设置左下角「+」添加")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .lineLimit(1)
                            }

                            Text("点「+」后按 ⌘⇧G 粘贴路径回车，或从 Finder 拖入：")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)

                            HStack(spacing: 7) {
                                GlassBubbleButton(
                                    copiedPath ? "已复制路径" : "复制路径",
                                    systemImage: copiedPath ? "checkmark" : "doc.on.doc",
                                    tooltip: "复制当前应用路径：\(status.appPath)",
                                    tint: copiedPath ? OhMyMacTheme.safeEmerald : nil,
                                    isProminent: copiedPath,
                                    fixedWidth: 104
                                ) {
                                    MacOSHostServices.copyCurrentAppPathToClipboard()
                                    copiedPath = true
                                    Task {
                                        try? await Task.sleep(for: .seconds(2))
                                        copiedPath = false
                                    }
                                }

                                GlassBubbleButton(
                                    "定位应用",
                                    systemImage: "folder",
                                    tooltip: "在 Finder 中高亮当前 OhMyMac.app",
                                    fixedWidth: 96
                                ) {
                                    MacOSHostServices.revealCurrentAppInFinder()
                                }
                            }
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }

                    // Current app path strip (helpful especially during local Xcode/non-Applications runs)
                    HStack(spacing: 6) {
                        Image(systemName: status.isInApplicationsFolder ? "app.badge.checkmark" : "info.circle.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(status.isInApplicationsFolder ? .secondary : OhMyMacTheme.brewAmber)
                        Text(status.isInApplicationsFolder ? "当前应用路径：" : "当前未在「应用程序」目录运行，请用上方路径：")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .fixedSize()
                        TruncatedTooltipText(
                            status.appPath,
                            font: .system(size: 11, design: .monospaced),
                            color: .secondary,
                            truncationMode: .middle
                        )
                    }
                    .padding(.top, 2)
                }
                .padding(.top, 4)
            }

            // Step 3: Quit & Reopen
            stepCard(
                number: 3,
                title: "点击弹窗中的「退出并重新打开」使权限生效",
                subtitle: "打开开关后 macOS 会提示需要重启应用；如果你刚才点了“稍后”，可直接点右侧按钮重启。",
                isCompleted: status.isGranted
            ) {
                let canRelaunch = status.appBundleURL.pathExtension == "app"
                GlassBubbleButton(
                    "重启生效",
                    systemImage: "arrow.trianglehead.2.clockwise.rotate.90",
                    tooltip: canRelaunch ? "立即重启 OhMyMac 使新授权生效" : "仅在独立运行的 .app 包中支持一键重启",
                    isDisabled: !canRelaunch,
                    fixedWidth: 108
                ) {
                    MacOSHostServices.relaunchCurrentApp()
                }
            }

            // Step 4: Verify
            stepCard(
                number: 4,
                title: "切回 OhMyMac，确认状态变为「已授权」",
                subtitle: lastCheckedText ?? "每次切换回 OhMyMac 时都会自动检测，也可点右侧按钮立即复检。",
                isCompleted: status.isGranted
            ) {
                GlassBubbleButton(
                    "立即检测",
                    systemImage: "checkmark.shield",
                    tooltip: "重新检测完全磁盘访问权限状态",
                    tint: status.isGranted ? OhMyMacTheme.safeEmerald : OhMyMacTheme.accentBlue,
                    isSpinning: isChecking,
                    isDisabled: isChecking,
                    fixedWidth: 108
                ) {
                    refreshStatus(showSpinner: true)
                }
            }
        }
    }

    private func stepCard<ActionContent: View, ExtraContent: View>(
        number: Int,
        title: String,
        subtitle: String,
        isCompleted: Bool,
        @ViewBuilder action: () -> ActionContent,
        @ViewBuilder extraContent: () -> ExtraContent = { EmptyView() }
    ) -> some View {
        GlassSurfaceCard(
            padding: 13,
            cornerRadius: 14,
            tint: isCompleted ? OhMyMacTheme.safeEmerald : nil,
            isHighlighted: false
        ) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .center, spacing: 11) {
                    ZStack {
                        Circle()
                            .fill(
                                isCompleted
                                    ? OhMyMacTheme.safeEmerald.opacity(0.18)
                                    : OhMyMacTheme.accentBlue.opacity(0.16)
                            )
                        if isCompleted {
                            Image(systemName: "checkmark")
                                .font(.system(size: 11, weight: .bold))
                                .foregroundStyle(OhMyMacTheme.safeEmerald)
                        } else {
                            Text("\(number)")
                                .font(.system(size: 12, weight: .bold, design: .rounded))
                                .foregroundStyle(OhMyMacTheme.accentBlue)
                        }
                    }
                    .frame(width: 24, height: 24)

                    VStack(alignment: .leading, spacing: 2.5) {
                        Text(title)
                            .font(.system(size: 13, weight: .semibold))
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Text(subtitle)
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

                    action()
                }

                extraContent()
            }
        }
    }

    // MARK: - Fixed Footer

    private var footerBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 6) {
                Circle()
                    .fill(status.isGranted ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber)
                    .frame(width: 7, height: 7)
                Text(status.isGranted ? "授权已完成，所有深度清理与检测能力均已就绪" : "切回 OhMyMac 窗口时将自动重新检测权限状态")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }

            Spacer()

            if let onClose {
                GlassBubbleButton(
                    status.isGranted ? "完成" : "稍后再说",
                    systemImage: status.isGranted ? "checkmark" : "clock",
                    tint: status.isGranted ? OhMyMacTheme.safeEmerald : nil,
                    isProminent: status.isGranted,
                    fixedWidth: 100,
                    action: onClose
                )
            }
        }
        .padding(.horizontal, 20)
        .padding(.bottom, 4)
        .frame(height: 58)
    }

    private func refreshStatus(showSpinner: Bool) {
        if showSpinner {
            isChecking = true
        }
        let updated = onRefreshStatus()
        status = updated
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        let timeStr = formatter.string(from: Date())
        lastCheckedText = updated.isGranted
            ? "已于 \(timeStr) 检测通过：完全磁盘访问权限已生效。"
            : "已于 \(timeStr) 重新检测：尚未检测到授权（若刚打开开关，请确认已重启 OhMyMac）。"

        if showSpinner {
            Task {
                try? await Task.sleep(for: .milliseconds(260))
                isChecking = false
            }
        }
    }
}

// MARK: - Miniature Visual Diagram of macOS System Settings -> Full Disk Access

private struct SystemSettingsMiniDiagram: View {
    let isGranted: Bool
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        VStack(spacing: 0) {
            // Tiny macOS titlebar strip
            HStack(spacing: 4) {
                Circle().fill(Color(red: 0.99, green: 0.38, blue: 0.36)).frame(width: 6, height: 6)
                Circle().fill(Color(red: 0.99, green: 0.74, blue: 0.25)).frame(width: 6, height: 6)
                Circle().fill(Color(red: 0.24, green: 0.80, blue: 0.35)).frame(width: 6, height: 6)
                Spacer()
                Text("系统设置 · 示意图")
                    .font(.system(size: 9.5, weight: .medium))
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .background(Color.primary.opacity(0.05))

            HStack(spacing: 0) {
                // Left Settings sidebar slice
                VStack(alignment: .leading, spacing: 5) {
                    Text("外观")
                        .font(.system(size: 9))
                        .foregroundStyle(.tertiary)
                        .padding(.horizontal, 6)
                    HStack(spacing: 4) {
                        Image(systemName: "hand.raised.fill")
                            .font(.system(size: 8.5))
                            .foregroundStyle(.white)
                            .frame(width: 14, height: 14)
                            .background(OhMyMacTheme.accentBlue, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                        Text("隐私与安全性")
                            .font(.system(size: 9, weight: .semibold))
                            .lineLimit(1)
                    }
                    .padding(.horizontal, 5)
                    .padding(.vertical, 4)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(OhMyMacTheme.accentBlue.opacity(0.18), in: RoundedRectangle(cornerRadius: 6, style: .continuous))

                    Text("通用")
                        .font(.system(size: 9))
                        .foregroundStyle(.tertiary)
                        .padding(.horizontal, 6)
                    Spacer(minLength: 0)
                }
                .padding(6)
                .frame(width: 106)
                .background(Color.primary.opacity(0.03))

                // Right Full Disk Access list slice
                VStack(alignment: .leading, spacing: 6) {
                    Text("完全磁盘访问权限")
                        .font(.system(size: 9.5, weight: .semibold))
                        .lineLimit(1)

                    // Highlighted OhMyMac row with ON toggle
                    HStack(spacing: 5) {
                        Image(systemName: "macbook.gen2")
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundStyle(OhMyMacTheme.accentBlue)
                            .frame(width: 16, height: 16)
                            .background(OhMyMacTheme.accentBlue.opacity(0.16), in: RoundedRectangle(cornerRadius: 4, style: .continuous))

                        Text("OhMyMac")
                            .font(.system(size: 10, weight: .semibold))
                            .lineLimit(1)

                        Spacer(minLength: 2)

                        // Visual ON switch
                        ZStack(alignment: .trailing) {
                            Capsule()
                                .fill(OhMyMacTheme.safeEmerald)
                                .frame(width: 24, height: 13)
                            Circle()
                                .fill(.white)
                                .frame(width: 10, height: 10)
                                .padding(.trailing, 1.5)
                        }
                        .overlay {
                            if !isGranted {
                                Capsule()
                                    .strokeBorder(OhMyMacTheme.brewAmber, lineWidth: 1.2)
                                    .padding(-2)
                            }
                        }
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 5)
                    .background(
                        OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.14 : 0.10),
                        in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                    )
                    .overlay {
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .strokeBorder(OhMyMacTheme.accentBlue.opacity(0.35), lineWidth: 0.7)
                    }

                    Spacer(minLength: 0)

                    // Bottom `+` `-` add button hint
                    HStack(spacing: 4) {
                        Text("+")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(OhMyMacTheme.accentBlue)
                            .frame(width: 16, height: 14)
                            .background(OhMyMacTheme.accentBlue.opacity(0.16), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                        Text("−")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(.secondary)
                            .frame(width: 16, height: 14)
                        Spacer()
                        Text("缺失时点 + 或拖入")
                            .font(.system(size: 8.5))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 92)
        }
        .background(
            colorScheme == .dark
                ? Color.black.opacity(0.28)
                : Color.white.opacity(0.76),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
        )
        .overlay {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.primary.opacity(colorScheme == .dark ? 0.14 : 0.10), lineWidth: 0.75)
        }
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

#Preview("Guide Denied Dark") {
    FullDiskAccessGuideView(
        initialStatus: FullDiskAccessStatus(
            isGranted: false,
            checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
            appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
            isInApplicationsFolder: true
        ),
        onClose: {}
    )
    .preferredColorScheme(.dark)
    .frame(width: 720, height: 640)
}

#Preview("Guide Granted Light") {
    FullDiskAccessGuideView(
        initialStatus: FullDiskAccessStatus(
            isGranted: true,
            checkedProbePath: "/Library/Application Support/com.apple.TCC/TCC.db",
            appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"),
            isInApplicationsFolder: true
        ),
        onClose: {}
    )
    .preferredColorScheme(.light)
    .frame(width: 720, height: 640)
}
