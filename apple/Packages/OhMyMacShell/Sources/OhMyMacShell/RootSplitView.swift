import FeatureCleanup
import FeatureSoftware
import FeatureUninstaller
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// Unified seamless Surge-style root shell:
/// - Single continuous translucent backdrop across sidebar, header, main pane, and inspector
/// - Zero harsh vertical/horizontal separator lines
/// - Floating Liquid Glass bubble navigation buttons
public struct RootSplitView: View {
    private let engine: any OhMyMacEngineProtocol
    @State private var selectedSection: AppSection
    @State private var softwareStore: SoftwareStore
    @State private var cleanupStore: CleanupStore
    @State private var health: CoreHealthInfo
    @State private var hoveredSection: AppSection?
    private let uninstallerProbePath: String
    private let uninstallerProbeResult: UninstallerHomeView.ProbeResult?
    private let uninstallerHasFDA: Bool?

    public init(
        engine: any OhMyMacEngineProtocol,
        initialSection: AppSection = .software,
        softwareStore: SoftwareStore? = nil,
        cleanupStore: CleanupStore? = nil,
        uninstallerProbePath: String = "/System/Applications/Safari.app",
        uninstallerProbeResult: UninstallerHomeView.ProbeResult? = nil,
        uninstallerHasFDA: Bool? = nil
    ) {
        self.engine = engine
        _selectedSection = State(initialValue: initialSection)
        _softwareStore = State(initialValue: softwareStore ?? SoftwareStore(engine: engine))
        _cleanupStore = State(initialValue: cleanupStore ?? CleanupStore(engine: engine))
        _health = State(initialValue: engine.health())
        self.uninstallerProbePath = uninstallerProbePath
        self.uninstallerProbeResult = uninstallerProbeResult
        self.uninstallerHasFDA = uninstallerHasFDA
    }

    public var body: some View {
        ZStack {
            UnifiedAppBackdrop()

            HStack(spacing: 0) {
                unifiedSidebar
                    .frame(width: OhMyMacTheme.sidebarWidth)
                    .background(
                        LinearGradient(
                            colors: [
                                Color.primary.opacity(0.03),
                                Color.clear,
                            ],
                            startPoint: .leading,
                            endPoint: .trailing
                        )
                    )

                // Seamless transition into main content without any hard 1px divider line.
                detailContent
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .padding(.top, 14)
            }
        }
        .ignoresSafeArea(.container, edges: .top)
        .frame(minWidth: 920, minHeight: 600)
    }

    // MARK: - Translucent Floating Bubble Sidebar

    private var unifiedSidebar: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Clearance for native macOS traffic lights under hidden titlebar.
            HStack(spacing: 9) {
                Image(systemName: "macbook.gen2")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(OhMyMacTheme.accentBlue)
                    .frame(width: 28, height: 28)
                    .ohMyMacGlassBubble(
                        tint: OhMyMacTheme.accentBlue,
                        isSelected: true,
                        isInteractive: false,
                        in: RoundedRectangle(cornerRadius: 9, style: .continuous)
                    )

                VStack(alignment: .leading, spacing: 1) {
                    Text("OhMyMac")
                        .font(.system(size: 14.5, weight: .semibold, design: .rounded))
                    Text("macOS 工具台")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.top, 38)
            .padding(.horizontal, 14)

            VStack(spacing: 6) {
                ForEach(AppSection.allCases) { section in
                    sidebarBubbleButton(for: section)
                }
            }
            .padding(.horizontal, 12)

            Spacer()

            // Surge-style bottom live core status card inside sidebar.
            Button {
                withAnimation(.snappy(duration: 0.2)) {
                    selectedSection = .diagnostics
                    health = engine.health()
                }
            } label: {
                GlassSurfaceCard(padding: 11, cornerRadius: 14, tint: OhMyMacTheme.safeEmerald) {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 6) {
                            Circle()
                                .fill(OhMyMacTheme.safeEmerald)
                                .frame(width: 7, height: 7)
                            Text("Rust Core")
                                .font(.system(size: 12, weight: .semibold))
                                .fixedSize()
                            Spacer(minLength: 4)
                            TruncatedTooltipText(
                                "v\(health.engineVersion)",
                                font: .system(size: 10.5, design: .monospaced),
                                color: .secondary
                            )
                            .frame(maxWidth: 74, alignment: .trailing)
                        }

                        HStack(spacing: 6) {
                            TruncatedTooltipText(
                                health.rustTarget,
                                font: .system(size: 10.5),
                                color: .secondary,
                                truncationMode: .middle
                            )
                            Spacer(minLength: 4)
                            Text("\(health.registeredProviders.count) 源")
                                .font(.system(size: 10.5, weight: .medium))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                                .fixedSize()
                        }
                    }
                }
            }
            .buttonStyle(.plain)
            .help("查看 Rust 内核运行状态与已注册软件源")
            .padding(.horizontal, 12)
            .padding(.bottom, 14)
        }
    }

    private func sidebarBubbleButton(for section: AppSection) -> some View {
        let isSelected = selectedSection == section
        let isHovered = hoveredSection == section

        return Button {
            withAnimation(.snappy(duration: 0.2)) {
                selectedSection = section
            }
        } label: {
            HStack(spacing: 10) {
                Image(systemName: section.systemImage)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(isSelected ? OhMyMacTheme.accentBlue : .secondary)
                    .frame(width: 20)

                Text(section.title)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .medium))
                    .foregroundStyle(isSelected ? .primary : .secondary)
                    .lineLimit(1)
                    .fixedSize()

                Spacer(minLength: 4)

                if section == .software && !softwareStore.items.isEmpty {
                    Text("\(softwareStore.items.count)")
                        .font(.system(size: 11, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.primary.opacity(0.06), in: Capsule())
                } else if section == .deepCleanup && cleanupStore.totalReclaimableBytes > 0 {
                    Text(Self.compactBytesBadge(cleanupStore.totalReclaimableBytes))
                        .font(.system(size: 10, weight: .semibold))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize()
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.primary.opacity(0.06), in: Capsule())
                }
            }
            .padding(.horizontal, 12)
            .frame(height: 36)
            .contentShape(Capsule())
            .background {
                if isSelected {
                    Color.clear
                        .ohMyMacGlassBubble(
                            tint: OhMyMacTheme.accentBlue,
                            isSelected: true,
                            isInteractive: true,
                            in: Capsule()
                        )
                } else if isHovered {
                    Capsule()
                        .fill(Color.primary.opacity(0.055))
                }
            }
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            withAnimation(.easeOut(duration: 0.14)) {
                hoveredSection = hovering ? section : (hoveredSection == section ? nil : hoveredSection)
            }
        }
    }

    @ViewBuilder
    private var detailContent: some View {
        switch selectedSection {
        case .software:
            SoftwareDashboardView(store: softwareStore)
        case .uninstaller:
            UninstallerHomeView(
                engine: engine,
                initialProbePath: uninstallerProbePath,
                initialProbeResult: uninstallerProbeResult,
                initialHasFDA: uninstallerHasFDA
            )
        case .deepCleanup:
            DeepCleanupDashboardView(store: cleanupStore)
        case .diagnostics:
            CoreDiagnosticsView(engine: engine, health: $health)
        }
    }

    private static func compactBytesBadge(_ bytes: UInt64) -> String {
        let b = Double(bytes)
        if b >= 1_000_000_000 {
            return String(format: "%.1fG", b / 1_000_000_000)
        } else if b >= 1_000_000 {
            return String(format: "%.0fM", b / 1_000_000)
        } else if b >= 1_000 {
            return String(format: "%.0fK", b / 1_000)
        }
        return "\(bytes)B"
    }
}

// MARK: - Surge-Style Rust Core Diagnostics Scene

public struct CoreDiagnosticsView: View {
    let engine: any OhMyMacEngineProtocol
    @Binding var health: CoreHealthInfo
    @State private var isRefreshing = false

    public init(engine: any OhMyMacEngineProtocol, health: Binding<CoreHealthInfo>) {
        self.engine = engine
        self._health = health
    }

    public var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                HStack(spacing: 10) {
                    Text("内核诊断")
                        .font(.system(size: 19, weight: .semibold, design: .rounded))
                        .lineLimit(1)
                        .fixedSize()

                    FixedStatusPill(
                        mode: isRefreshing
                            ? .busy(message: "正在拉取 Rust 心跳...", fraction: 0.65)
                            : .idle(text: "UniFFI 通道正常 · \(health.uptimeMs) ms", tint: OhMyMacTheme.safeEmerald)
                    )
                }
                .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

                GlassBubbleButton(
                    "刷新心跳",
                    systemImage: "arrow.clockwise",
                    tooltip: "重新查询 Rust Core 运行指标",
                    tint: OhMyMacTheme.accentBlue,
                    isSpinning: isRefreshing,
                    isDisabled: isRefreshing,
                    fixedWidth: 96
                ) {
                    isRefreshing = true
                    health = engine.health()
                    Task {
                        try? await Task.sleep(for: .milliseconds(220))
                        isRefreshing = false
                    }
                }
            }
            .padding(.horizontal, 18)
            .frame(height: OhMyMacTheme.headerHeight)

            OhMyMacScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    LazyVGrid(
                        columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 3),
                        spacing: 10
                    ) {
                        SceneMetricCard(
                            title: "引擎版本",
                            value: "v\(health.engineVersion)",
                            subtitle: "omm-engine",
                            systemImage: "cpu.fill",
                            tint: OhMyMacTheme.accentBlue
                        )
                        SceneMetricCard(
                            title: "宿主架构",
                            value: health.hostArch,
                            subtitle: health.rustTarget,
                            systemImage: "memorychip.fill",
                            tint: OhMyMacTheme.caskViolet
                        )
                        SceneMetricCard(
                            title: "已注册软件源",
                            value: "\(health.registeredProviders.count)",
                            subtitle: health.registeredProviders.isEmpty ? "暂无软件源" : "Trait 插件",
                            systemImage: "puzzlepiece.extension.fill",
                            tint: OhMyMacTheme.safeEmerald,
                            isDimmed: health.registeredProviders.isEmpty
                        )
                    }

                    GlassSurfaceCard(padding: 16, cornerRadius: 16) {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("已注册 SoftwareProvider 插件")
                                .font(.system(size: 14, weight: .semibold))

                            if health.registeredProviders.isEmpty {
                                Text("当前尚未注册任何软件源插件。")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(.secondary)
                            } else {
                                GlassFlowLayout(horizontalSpacing: 8, verticalSpacing: 8) {
                                    ForEach(health.registeredProviders, id: \.self) { provider in
                                        StatusBadge(
                                            provider,
                                            systemImage: "puzzlepiece.extension",
                                            tint: OhMyMacTheme.accentBlue,
                                            maxWidth: 220
                                        )
                                    }
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    GlassSurfaceCard(padding: 16, cornerRadius: 16) {
                        VStack(spacing: 10) {
                            diagnosticRow("FFI 桥接方式", "Mozilla UniFFI → OhMyMacCoreFFI.xcframework")
                            diagnosticRow("构建目标", health.rustTarget)
                            diagnosticRow("完整版本号", health.engineVersion)
                            diagnosticRow("引擎运行时长", "\(health.uptimeMs) ms")
                        }
                    }
                }
                .padding(.horizontal, 18)
                .padding(.top, 2)
                .padding(.bottom, 18)
            }
        }
    }

    private func diagnosticRow(_ label: String, _ value: String) -> some View {
        HStack(spacing: 12) {
            Text(label)
                .font(.system(size: 12.5))
                .foregroundStyle(.secondary)
                .fixedSize()
            Spacer(minLength: 10)
            TruncatedTooltipText(
                value,
                font: .system(size: 12.5, weight: .medium, design: .monospaced),
                color: .primary,
                truncationMode: .middle
            )
        }
    }
}
