import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// Surge-style seamless Uninstaller & SafetyGuard workspace with guided Full Disk Access onboarding.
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
    @State private var probePath: String
    @State private var probeResult: ProbeResult?
    @State private var fdaStatus: FullDiskAccessStatus
    @State private var isRefreshingFDA = false
    @State private var isShowingFDAGuide = false

    public init(
        engine: any OhMyMacEngineProtocol,
        initialProbePath: String = "/System/Applications/Safari.app",
        initialProbeResult: ProbeResult? = nil,
        initialHasFDA: Bool? = nil
    ) {
        self.engine = engine
        _probePath = State(initialValue: initialProbePath)
        _probeResult = State(initialValue: initialProbeResult)
        let current = MacOSHostServices.fullDiskAccessStatus()
        if let initialHasFDA {
            _fdaStatus = State(
                initialValue: FullDiskAccessStatus(
                    isGranted: initialHasFDA,
                    checkedProbePath: current.checkedProbePath,
                    appBundleURL: current.appBundleURL,
                    isInApplicationsFolder: current.isInApplicationsFolder
                )
            )
        } else {
            _fdaStatus = State(initialValue: current)
        }
    }

    private var hasFDA: Bool { fdaStatus.isGranted }

    public var body: some View {
        VStack(spacing: 0) {
            unifiedHeader

            OhMyMacScrollView(trailingInset: 4) {
                VStack(alignment: .leading, spacing: 14) {
                    statusCards
                    if !hasFDA {
                        fdaQuickGuideCard
                    }
                    safetyProbeCard
                    uninstallPolicyCard
                }
                .padding(.horizontal, 18)
                .padding(.top, 2)
                .padding(.bottom, 18)
            }
        }
        .sheet(isPresented: $isShowingFDAGuide) {
            FullDiskAccessGuideView(
                initialStatus: fdaStatus,
                onRefreshStatus: {
                    let latest = MacOSHostServices.fullDiskAccessStatus()
                    fdaStatus = latest
                    return latest
                },
                onClose: {
                    isShowingFDAGuide = false
                    fdaStatus = MacOSHostServices.fullDiskAccessStatus()
                }
            )
            .frame(width: 730, height: 700)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            fdaStatus = MacOSHostServices.fullDiskAccessStatus()
        }
    }

    private var unifiedHeader: some View {
        HStack(spacing: 10) {
            HStack(spacing: 10) {
                Text("安全卸载")
                    .font(.system(size: 19, weight: .semibold, design: .rounded))
                    .lineLimit(1)
                    .fixedSize()

                FixedStatusPill(
                    mode: hasFDA
                        ? .idle(text: "完整磁盘访问已就绪", tint: OhMyMacTheme.safeEmerald)
                        : .idle(text: "受保护目录将降级跳过", tint: OhMyMacTheme.brewAmber)
                )
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 8) {
                GlassBubbleButton(
                    hasFDA ? "权限说明" : "开启磁盘权限",
                    systemImage: hasFDA ? "checkmark.shield" : "sparkles",
                    tooltip: hasFDA ? "查看完全磁盘访问权限说明与路径信息" : "打开系统设置并在窗口旁浮出分步高亮引导",
                    tint: hasFDA ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber,
                    isProminent: !hasFDA
                ) {
                    if hasFDA {
                        isShowingFDAGuide = true
                    } else {
                        launchLiveCoachFlow()
                    }
                }

                GlassBubbleButton(
                    "刷新状态",
                    systemImage: "arrow.clockwise",
                    tooltip: "重新检测磁盘访问权限状态",
                    isSpinning: isRefreshingFDA,
                    isDisabled: isRefreshingFDA,
                    fixedWidth: 96
                ) {
                    refreshFDAStatus()
                }
            }
        }
        .padding(.horizontal, 18)
        .frame(height: OhMyMacTheme.headerHeight)
    }

    private var statusCards: some View {
        LazyVGrid(
            columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
            spacing: 10
        ) {
            SceneMetricCard(
                title: "完整磁盘访问权限 (FDA)",
                value: hasFDA ? "已授权" : "未授权",
                subtitle: hasFDA ? "可深度扫描 ~/Library" : "点此启动分步高亮引导",
                systemImage: hasFDA ? "checkmark.shield.fill" : "exclamationmark.shield.fill",
                tint: hasFDA ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber
            ) {
                if hasFDA {
                    isShowingFDAGuide = true
                } else {
                    launchLiveCoachFlow()
                }
            }

            SceneMetricCard(
                title: "安全删除策略",
                value: "废纸篓优先",
                subtitle: "Rust SIP 硬护栏生效中",
                systemImage: "trash.slash.fill",
                tint: OhMyMacTheme.accentBlue
            )
        }
    }

    /// Compact inline onboarding strip visible when FDA is not yet granted, giving both
    /// beginners (full visual tutorial) and experienced users (1-click Settings jump) a clear path.
    private var fdaQuickGuideCard: some View {
        GlassSurfaceCard(padding: 15, cornerRadius: 16, tint: OhMyMacTheme.brewAmber) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 10) {
                    Image(systemName: "graduationcap.fill")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(OhMyMacTheme.brewAmber)
                        .frame(width: 28, height: 28)
                        .background(OhMyMacTheme.brewAmber.opacity(0.16), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

                    VStack(alignment: .leading, spacing: 2) {
                        Text("开启完全磁盘访问权限，解锁深度残留扫描（分步高亮引导）")
                            .font(.system(size: 13.5, weight: .semibold))
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Text("点击后自动打开系统设置，并在设置窗口上浮出分步高亮指引框，一步一步带你拖入应用、开启开关并自动验证。")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

                    HStack(spacing: 8) {
                        GlassBubbleButton(
                            "开始分步引导",
                            systemImage: "sparkles",
                            tooltip: "弹出系统设置并浮出高亮引导框，一步一步带你开启权限",
                            tint: OhMyMacTheme.brewAmber,
                            isProminent: true,
                            fixedWidth: 124
                        ) {
                            launchLiveCoachFlow()
                        }

                        GlassBubbleButton(
                            "静态图文说明",
                            systemImage: "book.pages",
                            tooltip: "查看完整图文说明弹窗",
                            fixedWidth: 124
                        ) {
                            isShowingFDAGuide = true
                        }
                    }
                }

                // Visual 3-step horizontal cheat-sheet strip adapted for macOS 27.3+ security flow.
                HStack(spacing: 8) {
                    quickStepPill(
                        step: "1",
                        text: MacOSHostServices.requiresManualFullDiskAccessDrillDown
                            ? "在隐私与安全性点击「Full Disk Access」"
                            : "打开系统设置 → 完全磁盘访问权限"
                    )
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundStyle(.tertiary)
                    quickStepPill(step: "2", text: "拖入并打开 OhMyMac 开关（确认允许）")
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundStyle(.tertiary)
                    quickStepPill(step: "3", text: "点击「退出并重新打开」即可生效")
                }
            }
        }
    }

    private func quickStepPill(step: String, text: String) -> some View {
        HStack(spacing: 6) {
            Text(step)
                .font(.system(size: 10.5, weight: .bold, design: .rounded))
                .foregroundStyle(OhMyMacTheme.brewAmber)
                .frame(width: 18, height: 18)
                .background(OhMyMacTheme.brewAmber.opacity(0.16), in: Circle())
            TruncatedTooltipText(
                text,
                font: .system(size: 11.5, weight: .medium),
                color: .secondary
            )
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var safetyProbeCard: some View {
        GlassSurfaceCard(padding: 16, cornerRadius: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    Text("Rust 安全护栏实时校验")
                        .font(.system(size: 14, weight: .semibold))
                    Spacer()
                    GlassBubbleMenu("快捷测试路径", systemImage: "wand.and.stars", tooltip: "填充常见边界路径") {
                        Button("用户应用（预期放行）") {
                            probePath = "/Applications/Example.app"
                            runSafetyProbe()
                        }
                        Button("系统受保护应用（预期拦截）") {
                            probePath = "/System/Applications/Safari.app"
                            runSafetyProbe()
                        }
                        Button("超长用户缓存路径（预期放行）") {
                            probePath = "/Users/example/Library/Application Support/Super Ultra Long Organization Suite/Nested Subfolder/Cache Data 2026"
                            runSafetyProbe()
                        }
                        Button("空路径（预期报错）") {
                            probePath = ""
                            runSafetyProbe()
                        }
                    }
                }

                HStack(spacing: 8) {
                    HStack(spacing: 8) {
                        Image(systemName: "folder.badge.questionmark")
                            .foregroundStyle(.secondary)
                        TextField("输入绝对路径进行 Rust 护栏校验", text: $probePath)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                    }
                    .padding(.horizontal, 12)
                    .frame(height: 34)
                    .ohMyMacGlassBubble(isSelected: false, isInteractive: false, in: Capsule())

                    GlassBubbleButton(
                        "立即校验",
                        systemImage: "checkmark.seal",
                        tint: OhMyMacTheme.accentBlue,
                        isProminent: true,
                        fixedWidth: 100
                    ) {
                        runSafetyProbe()
                    }
                }

                // Fixed-height result zone avoids card height jumps when switching results.
                ZStack(alignment: .leading) {
                    if let probeResult {
                        HStack(spacing: 9) {
                            Image(systemName: probeResult.allowed ? "checkmark.circle.fill" : "hand.raised.fill")
                                .font(.system(size: 15))
                                .foregroundStyle(probeResult.allowed ? OhMyMacTheme.safeEmerald : OhMyMacTheme.dangerCoral)

                            Text(probeResult.message)
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(probeResult.allowed ? Color.primary : OhMyMacTheme.dangerCoral)
                                .lineLimit(2)
                                .truncationMode(.middle)
                                .help(probeResult.message)
                        }
                    } else {
                        HStack(spacing: 8) {
                            Image(systemName: "info.circle")
                                .foregroundStyle(.secondary)
                            Text("点击“立即校验”或选择右上角快捷路径，实时测试 Rust SafetyGuard 跨 FFI 拦截效果。")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                    }
                }
                .padding(.horizontal, 12)
                .frame(maxWidth: .infinity, minHeight: 48, alignment: .leading)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            }
        }
    }

    private var uninstallPolicyCard: some View {
        GlassSurfaceCard(padding: 16, cornerRadius: 16) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("残留扫描与置信度分级（M2 即将接入）")
                        .font(.system(size: 14, weight: .semibold))
                    Spacer()
                    StatusBadge("安全红线已就绪", systemImage: "shield.checkered", tint: OhMyMacTheme.safeEmerald)
                }

                HStack(spacing: 10) {
                    policyBadge(
                        title: "精确匹配 (Exact)",
                        detail: "严格按 Bundle ID、Containers、Group Containers 命中，默认勾选。",
                        tint: OhMyMacTheme.accentBlue
                    )
                    policyBadge(
                        title: "启发式匹配 (Heuristic)",
                        detail: "按应用名与厂商名推断，默认不自动勾选，需人工复核。",
                        tint: OhMyMacTheme.brewAmber
                    )
                    policyBadge(
                        title: "可撤销删除",
                        detail: "全部走 macOS FileManager.trashItem 移入废纸篓，不做静默 rm -rf。",
                        tint: OhMyMacTheme.safeEmerald
                    )
                }
            }
        }
    }

    private func policyBadge(title: String, detail: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(tint)
                .lineLimit(1)
            Text(detail)
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
                .lineLimit(3)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(11)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(tint.opacity(0.07), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func runSafetyProbe() {
        do {
            _ = try engine.validateRemovablePath(probePath)
            probeResult = ProbeResult(
                allowed: true,
                message: "通过 Rust SafetyGuard 校验：允许在用户确认后移入废纸篓（\(probePath)）。"
            )
        } catch {
            probeResult = ProbeResult(
                allowed: false,
                message: "已拦截：\(error.localizedDescription)"
            )
        }
    }

    private func launchLiveCoachFlow() {
        FullDiskAccessCoachController.shared.start { latest in
            fdaStatus = latest
        }
    }

    private func refreshFDAStatus() {
        isRefreshingFDA = true
        fdaStatus = MacOSHostServices.fullDiskAccessStatus()
        Task {
            try? await Task.sleep(for: .milliseconds(250))
            isRefreshingFDA = false
        }
    }
}

#Preview("Uninstaller Guided") {
    UninstallerHomeView(
        engine: MockOhMyMacEngine(),
        initialProbeResult: .init(allowed: false, message: "已拦截：受保护的系统路径不可修改：/System/Applications/Safari.app"),
        initialHasFDA: false
    )
    .background(UnifiedAppBackdrop())
    .frame(width: 920, height: 680)
}
