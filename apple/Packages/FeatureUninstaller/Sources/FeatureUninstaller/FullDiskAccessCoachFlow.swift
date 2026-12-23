import AppKit
import Observation
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// Progressive single-step states for the Codex-style live floating permission coach.
public enum FDACoachStep: Int, CaseIterable, Identifiable, Sendable {
    /// Required on macOS 27.3+ where `Privacy_AllFiles` opens top-level Privacy & Security.
    case openFullDiskAccessPane = 0
    case addApp = 1
    case enableToggle = 2
    case relaunch = 3
    case granted = 4

    public var id: Int { rawValue }

    public var shortLabel: String {
        switch self {
        case .openFullDiskAccessPane: "进入完全磁盘访问权限"
        case .addApp: "添加应用"
        case .enableToggle: "开启权限"
        case .relaunch: "重新打开"
        case .granted: "已完成"
        }
    }

    public static func guideSteps(requiresManualDrillDown: Bool) -> [FDACoachStep] {
        if requiresManualDrillDown {
            return [.openFullDiskAccessPane, .addApp, .enableToggle, .relaunch]
        }
        return [.addApp, .enableToggle, .relaunch]
    }
}

/// Shared observable state synchronizing the floating Coach Panel and the click-through Spotlight Overlay.
@MainActor
@Observable
public final class FDACoachSession {
    public var currentStep: FDACoachStep
    public var fdaStatus: FullDiskAccessStatus
    public let requiresManualDrillDown: Bool
    public var showSpotlightOverlay: Bool
    public var dockEdge: MacOSHostServices.DockEdge
    public var isSystemSettingsVisible: Bool
    public var isCheckingStatus = false
    public var hasDraggedApp = false

    public init(
        fdaStatus: FullDiskAccessStatus = MacOSHostServices.fullDiskAccessStatus(),
        requiresManualDrillDown: Bool = MacOSHostServices.requiresManualFullDiskAccessDrillDown,
        initialStep: FDACoachStep? = nil,
        showSpotlightOverlay: Bool = true,
        dockEdge: MacOSHostServices.DockEdge = .trailingOfTarget,
        isSystemSettingsVisible: Bool = true
    ) {
        self.fdaStatus = fdaStatus
        self.requiresManualDrillDown = requiresManualDrillDown
        if let initialStep {
            self.currentStep = initialStep
        } else if fdaStatus.isGranted {
            self.currentStep = .granted
        } else {
            self.currentStep = requiresManualDrillDown ? .openFullDiskAccessPane : .addApp
        }
        self.showSpotlightOverlay = showSpotlightOverlay
        self.dockEdge = dockEdge
        self.isSystemSettingsVisible = isSystemSettingsVisible
    }

    public var guideSteps: [FDACoachStep] {
        FDACoachStep.guideSteps(requiresManualDrillDown: requiresManualDrillDown)
    }

    public func stepNumber(for step: FDACoachStep) -> Int {
        guard let idx = guideSteps.firstIndex(of: step) else { return guideSteps.count }
        return idx + 1
    }

    public func advanceStep() {
        guard let idx = guideSteps.firstIndex(of: currentStep), idx + 1 < guideSteps.count else {
            return
        }
        currentStep = guideSteps[idx + 1]
    }

    public func previousStep() {
        if currentStep == .granted {
            currentStep = guideSteps.first ?? .addApp
            return
        }
        guard let idx = guideSteps.firstIndex(of: currentStep), idx > 0 else {
            return
        }
        currentStep = guideSteps[idx - 1]
    }
}

// MARK: - Panel A: Click-Through Spotlight Highlight Drawn Over macOS System Settings

/// Only the outline floats over System Settings. All instructions stay in the companion panel.
public struct SystemSettingsSpotlightOverlayView: View {
    @Bindable var session: FDACoachSession
    let glowPadding: CGFloat
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(session: FDACoachSession, glowPadding: CGFloat = 16) {
        self.session = session
        self.glowPadding = glowPadding
    }

    public var body: some View {
        GeometryReader { proxy in
            let width = max(proxy.size.width - glowPadding * 2, 320)
            let height = max(proxy.size.height - glowPadding * 2, 260)
            let sidebar = min(max(width * 0.30, 195), 235)
            let detailX = glowPadding + sidebar + 14
            let detailWidth = max(width - sidebar - 30, 180)
            let list = CGRect(x: detailX, y: glowPadding + 88,
                              width: detailWidth, height: max(height - 154, 110))

            ZStack(alignment: .topLeading) {
                switch session.currentStep {
                case .openFullDiskAccessPane:
                    outline(CGRect(x: detailX, y: glowPadding + 52, width: detailWidth, height: 82))
                case .addApp:
                    outline(list)
                    outline(CGRect(x: detailX, y: glowPadding + height - 50, width: 64, height: 32), dashed: true)
                case .enableToggle:
                    outline(CGRect(x: list.maxX - 72, y: list.minY, width: 68, height: list.height))
                case .relaunch:
                    let dialogWidth = min(detailWidth * 0.82, 320)
                    outline(CGRect(x: glowPadding + (width - dialogWidth) / 2, y: glowPadding + 84,
                                   width: dialogWidth, height: 176))
                case .granted:
                    outline(CGRect(x: glowPadding, y: glowPadding, width: width, height: height),
                            tint: OhMyMacTheme.safeEmerald)
                }
            }
            .animation(reduceMotion ? nil : .easeOut(duration: 0.17), value: session.currentStep)
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    private func outline(_ rect: CGRect, tint: Color = OhMyMacTheme.accentBlue, dashed: Bool = false) -> some View {
        RoundedRectangle(cornerRadius: dashed ? 9 : 14, style: .continuous)
            .strokeBorder(tint, style: StrokeStyle(lineWidth: 2, dash: dashed ? [6, 4] : []))
            .shadow(color: tint.opacity(0.15), radius: 4)
            .frame(width: rect.width, height: rect.height)
            .position(x: rect.midX, y: rect.midY)
    }
}

// MARK: - Floating permission guide

public struct FullDiskAccessCoachCardView: View {
    @Bindable var session: FDACoachSession
    let onOpenSettings: () -> Void
    let onCheckNow: () -> Void
    let onRelaunch: () -> Void
    let onClose: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    public init(
        session: FDACoachSession,
        onOpenSettings: @escaping () -> Void = { MacOSHostServices.openFullDiskAccessSettings() },
        onCheckNow: @escaping () -> Void = {},
        onRelaunch: @escaping () -> Void = { MacOSHostServices.relaunchCurrentApp() },
        onClose: @escaping () -> Void = {}
    ) {
        self.session = session
        self.onOpenSettings = onOpenSettings
        self.onCheckNow = onCheckNow
        self.onRelaunch = onRelaunch
        self.onClose = onClose
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            if session.currentStep == .granted {
                MacArtwork.crystal.view(72).frame(maxWidth: .infinity).padding(.vertical, 26)
            } else {
                progress.padding(.vertical, 8)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.system(size: 19, weight: .semibold))
                    .accessibilityAddTraits(.isHeader)
                Text(instruction)
                    .foregroundStyle(OhMyMacTheme.detail)
                    .lineSpacing(3)
                    .fixedSize(horizontal: false, vertical: true)
                stepContent.padding(.top, 9)
            }
            .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: session.currentStep)
            Spacer(minLength: 10)

            MacControlGroup {
                HStack {
                    if session.currentStep != session.guideSteps.first && session.currentStep != .granted {
                        Button("上一步") { session.previousStep() }.buttonStyle(MacButtonStyle())
                    }
                    Spacer()
                    if session.currentStep == .granted {
                        Button("完成", action: onClose).buttonStyle(MacButtonStyle(.primary))
                    } else if session.currentStep == .relaunch {
                        Button("重新打开 OhMyMac", action: onRelaunch)
                            .buttonStyle(MacButtonStyle(.primary))
                            .disabled(session.fdaStatus.appBundleURL.pathExtension != "app")
                    } else {
                        Button("下一步") { session.advanceStep() }.buttonStyle(MacButtonStyle(.primary))
                    }
                }
            }
            .padding(.bottom, 14)

            if session.currentStep != .granted {
                MacRule()
                HStack(spacing: 8) {
                    Text(session.isSystemSettingsVisible ? "等待授权" : "设置未打开")
                        .font(.system(size: 12))
                        .foregroundStyle(OhMyMacTheme.detail)
                    Spacer()
                    MacControlGroup {
                        HStack(spacing: 6) {
                            Button("重开设置", action: onOpenSettings)
                            Button(session.isCheckingStatus ? "检测中…" : "重新检测", action: onCheckNow)
                                .disabled(session.isCheckingStatus)
                        }
                        .buttonStyle(MacButtonStyle(.link))
                    }
                }
                .padding(.top, 9)
            }
        }
        .padding(.top, 14).padding(.horizontal, 16).padding(.bottom, 12)
        .frame(width: 356, height: 392)
        .font(.system(size: 13))
        .foregroundStyle(OhMyMacTheme.ink)
        .macGlassPanel(cornerRadius: 26)
    }

    private var header: some View {
        HStack(spacing: 9) {
            MacArtwork.mark.view(26)
            Text("磁盘权限引导").fontWeight(.semibold)
            if session.currentStep != .granted {
                Text("\(session.stepNumber(for: session.currentStep)) / \(session.guideSteps.count)")
                    .font(.system(size: 12).monospacedDigit()).foregroundStyle(OhMyMacTheme.detail)
            }
            Spacer()
            MacControlGroup(spacing: 6) {
                HStack(spacing: 8) {
                    MacIconButton(session.showSpotlightOverlay ? "隐藏高亮框" : "显示高亮框",
                                  symbol: session.showSpotlightOverlay ? "viewfinder.circle.fill" : "viewfinder.circle",
                                  style: .accessory) { session.showSpotlightOverlay.toggle() }
                    MacIconButton("关闭引导", symbol: "xmark", style: .close, action: onClose)
                        .keyboardShortcut(.cancelAction)
                }
            }
        }
    }

    private var progress: some View {
        HStack(spacing: 4) {
            ForEach(session.guideSteps) { step in
                Button { session.currentStep = step } label: {
                    Capsule()
                        .fill(step.rawValue <= session.currentStep.rawValue ? OhMyMacTheme.primaryButton : OhMyMacTheme.edge)
                        .frame(height: 4)
                        .frame(height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(step.shortLabel)
                .accessibilityLabel("第 \(session.stepNumber(for: step)) 步，\(step.shortLabel)")
                .accessibilityAddTraits(step == session.currentStep ? .isSelected : [])
            }
        }
    }

    private var title: String {
        switch session.currentStep {
        case .openFullDiskAccessPane: "进入完全磁盘访问权限"
        case .addApp: "添加 OhMyMac"
        case .enableToggle: "打开应用开关"
        case .relaunch: "退出并重新打开"
        case .granted: "权限已开启"
        }
    }

    private var instruction: String {
        switch session.currentStep {
        case .openFullDiskAccessPane:
            "在“隐私与安全性”中选择“完全磁盘访问权限”。"
        case .addApp:
            "将应用拖入设置列表，或点「＋」后按 ⌘⇧G 粘贴路径。列表中已有时可直接继续。"
        case .enableToggle:
            "找到 OhMyMac，开启右侧开关，按系统提示验证身份并允许访问。"
        case .relaunch:
            "在系统提示中选择“退出并重新打开”。如果选择了“稍后”，也可以用下方按钮重新启动。"
        case .granted:
            "已检测到授权，OhMyMac 可以读取受保护的应用数据。"
        }
    }

    @ViewBuilder
    private var stepContent: some View {
        switch session.currentStep {
        case .openFullDiskAccessPane:
            exampleRow {
                Image(systemName: "checkmark.shield").foregroundStyle(OhMyMacTheme.accentBlue)
                Text("Full Disk Access")
                Spacer()
                Image(systemName: "chevron.right")
            }
        case .addApp:
            exampleRow {
                MacArtwork.mark.view(34)
                Text("\(session.fdaStatus.appDisplayName).app").lineLimit(1)
                Spacer()
                Image(systemName: session.hasDraggedApp ? "arrow.up.doc" : "circle.grid.2x2.fill")
                    .foregroundStyle(OhMyMacTheme.detail)
            }
            .contentShape(Rectangle())
            .onDrag {
                session.hasDraggedApp = true
                return NSItemProvider(object: session.fdaStatus.appBundleURL as NSURL)
            }
            .help("拖入系统设置列表，或点击加号并粘贴路径：\(session.fdaStatus.appPath)")
            AccessPathActions(status: session.fdaStatus)
        case .enableToggle:
            exampleRow {
                MacArtwork.mark.view(32)
                Text("OhMyMac")
                Spacer()
                AccessSwitchIllustration()
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("开关示意，请在系统设置中开启")
        case .relaunch:
            exampleRow {
                Image(systemName: "arrow.clockwise")
                Text("退出并重新打开 · Quit & Reopen")
            }
        case .granted:
            EmptyView()
        }
    }

    private func exampleRow<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
        return HStack(spacing: 10) { content() }
            .padding(.horizontal, 13)
            .frame(maxWidth: .infinity, minHeight: 56, alignment: .leading)
            .background {
                if reduceTransparency {
                    shape.fill(OhMyMacTheme.paper)
                } else {
                    shape.fill(.thinMaterial)
                }
            }
            .overlay(shape.strokeBorder(OhMyMacTheme.edge, lineWidth: 0.8))
    }
}

// MARK: - Live Two-Panel Floating Coach Coordinator

/// Coordinates launching macOS System Settings together with:
/// 1. A click-through floating Spotlight Overlay tracking System Settings' live window bounds.
/// 2. A floating non-activating Liquid Glass Coach Card docked cleanly beside System Settings.
@MainActor
public final class FullDiskAccessCoachController {
    public static let shared = FullDiskAccessCoachController()

    private let coachSize = CGSize(width: 356, height: 392)
    private let spotlightGlowPadding: CGFloat = 16

    private var session: FDACoachSession?
    private var coachPanel: NSPanel?
    private var spotlightPanel: NSPanel?
    private var trackingTask: Task<Void, Never>?
    private var onStatusChanged: ((FullDiskAccessStatus) -> Void)?
    private var canRelaunch: () -> Bool = { true }
    private var userDraggedCoachPanel = false
    private var lastAppliedCoachOrigin: CGPoint?

    private init() {}

    public var isRunning: Bool {
        coachPanel != nil
    }

    public func start(
        canRelaunch: @escaping () -> Bool = { true },
        onStatusChanged: ((FullDiskAccessStatus) -> Void)? = nil
    ) {
        self.canRelaunch = canRelaunch
        self.onStatusChanged = onStatusChanged

        // Always jump System Settings directly to Privacy & Security -> Full Disk Access.
        MacOSHostServices.openFullDiskAccessSettings()

        if let existingPanel = coachPanel, let existingSession = session {
            refreshStatus(for: existingSession)
            existingPanel.orderFrontRegardless()
            return
        }

        let initialStatus = MacOSHostServices.fullDiskAccessStatus()
        let newSession = FDACoachSession(
            fdaStatus: initialStatus,
            showSpotlightOverlay: true,
            isSystemSettingsVisible: true
        )
        self.session = newSession
        self.userDraggedCoachPanel = false
        self.lastAppliedCoachOrigin = nil

        setupPanels(for: newSession)
        startTrackingLoop()
    }

    public func stop() {
        trackingTask?.cancel()
        trackingTask = nil

        spotlightPanel?.orderOut(nil)
        spotlightPanel?.close()
        spotlightPanel = nil

        coachPanel?.orderOut(nil)
        coachPanel?.close()
        coachPanel = nil

        session = nil
        onStatusChanged = nil
    }

    private func setupPanels(for session: FDACoachSession) {
        // 1. Click-through Spotlight Overlay Panel (never steals clicks or focus)
        let spotlight = NSPanel(
            contentRect: CGRect(x: 100, y: 100, width: 700, height: 500),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        spotlight.isReleasedWhenClosed = false
        spotlight.level = .floating
        spotlight.backgroundColor = .clear
        spotlight.isOpaque = false
        spotlight.hasShadow = false
        spotlight.ignoresMouseEvents = true
        spotlight.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]

        let spotlightHost = NSHostingView(
            rootView: SystemSettingsSpotlightOverlayView(
                session: session,
                glowPadding: spotlightGlowPadding
            )
        )
        spotlightHost.sizingOptions = []
        spotlight.contentView = spotlightHost
        self.spotlightPanel = spotlight

        // 2. Interactive Floating Liquid Glass Coach Card Panel (stays above System Settings!)
        let initialScreen = NSScreen.main?.visibleFrame ?? CGRect(x: 0, y: 0, width: 1440, height: 900)
        let fallbackRect = CGRect(
            x: initialScreen.maxX - coachSize.width - 28,
            y: initialScreen.maxY - coachSize.height - 48,
            width: coachSize.width,
            height: coachSize.height
        )

        let coach = NSPanel(
            contentRect: fallbackRect,
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        coach.isReleasedWhenClosed = false
        coach.level = .floating
        coach.backgroundColor = .clear
        coach.isOpaque = false
        coach.hasShadow = true
        coach.isMovableByWindowBackground = true
        coach.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

        let coachView = FullDiskAccessCoachCardView(
            session: session,
            onOpenSettings: {
                MacOSHostServices.openFullDiskAccessSettings()
            },
            onCheckNow: { [weak self] in
                guard let self, let current = self.session else { return }
                current.isCheckingStatus = true
                self.refreshStatus(for: current)
                Task { @MainActor in
                    try? await Task.sleep(for: .milliseconds(250))
                    current.isCheckingStatus = false
                }
            },
            onRelaunch: { [weak self] in
                guard self?.canRelaunch() ?? true else { return }
                MacOSHostServices.relaunchCurrentApp()
            },
            onClose: { [weak self] in
                self?.stop()
            }
        )
        .frame(width: coachSize.width)

        let coachHost = NSHostingView(rootView: coachView)
        coachHost.sizingOptions = [.intrinsicContentSize]
        coach.contentView = coachHost
        coach.orderFrontRegardless()
        self.coachPanel = coach
    }

    private func startTrackingLoop() {
        trackingTask?.cancel()
        trackingTask = Task { @MainActor [weak self] in
            var tickCount = 0
            while !Task.isCancelled {
                guard let self, let session = self.session else { break }

                self.syncWindowPositions(session: session)

                // Poll real TCC status every ~1 second (every 5th 200ms tick).
                if tickCount % 5 == 0 {
                    self.refreshStatus(for: session)
                }
                tickCount += 1

                try? await Task.sleep(for: .milliseconds(200))
            }
        }
    }

    private func syncWindowPositions(session: FDACoachSession) {
        guard let coachPanel, let spotlightPanel else { return }

        // Detect if the user manually dragged the coach panel away from our last docked origin.
        if let lastOrigin = lastAppliedCoachOrigin {
            let currentOrigin = coachPanel.frame.origin
            if hypot(currentOrigin.x - lastOrigin.x, currentOrigin.y - lastOrigin.y) > 8 {
                userDraggedCoachPanel = true
            }
        }

        guard let settingsInfo = MacOSHostServices.systemSettingsWindowInfo() else {
            session.isSystemSettingsVisible = false
            spotlightPanel.orderOut(nil)
            return
        }

        session.isSystemSettingsVisible = true

        // Update click-through Spotlight Overlay directly over System Settings when frontmost & enabled.
        if session.showSpotlightOverlay && settingsInfo.isFrontmost {
            let overlayFrame = settingsInfo.frame.insetBy(
                dx: -spotlightGlowPadding,
                dy: -spotlightGlowPadding
            )
            if spotlightPanel.frame != overlayFrame {
                spotlightPanel.setFrame(overlayFrame, display: true)
            }
            if !spotlightPanel.isVisible {
                spotlightPanel.orderFrontRegardless()
            }
        } else {
            spotlightPanel.orderOut(nil)
        }

        // Dock Coach Card cleanly next to System Settings unless manually repositioned by user.
        if !userDraggedCoachPanel {
            let containingScreen = NSScreen.screens.first(where: {
                $0.frame.intersects(settingsInfo.frame)
            }) ?? NSScreen.main
            let visibleFrame = containingScreen?.visibleFrame ?? CGRect(x: 0, y: 0, width: 1440, height: 900)
            let fittingHeight = max(coachPanel.contentView?.fittingSize.height ?? coachSize.height, 260)
            let placement = MacOSHostServices.computeCoachDockPlacement(
                targetFrame: settingsInfo.frame,
                panelSize: CGSize(width: coachSize.width, height: fittingHeight),
                visibleScreenFrame: visibleFrame
            )
            session.dockEdge = placement.edge
            if coachPanel.frame != placement.frame {
                coachPanel.setFrame(placement.frame, display: true)
            }
            lastAppliedCoachOrigin = coachPanel.frame.origin
        }
    }

    private func refreshStatus(for session: FDACoachSession) {
        let latest = MacOSHostServices.fullDiskAccessStatus()
        let wasGranted = session.fdaStatus.isGranted
        session.fdaStatus = latest
        if latest.isGranted && session.currentStep != .granted {
            session.currentStep = .granted
        } else if !latest.isGranted && session.currentStep == .granted {
            session.currentStep = session.guideSteps.first ?? .addApp
        }
        if latest.isGranted != wasGranted {
            onStatusChanged?(latest)
        }
    }
}
