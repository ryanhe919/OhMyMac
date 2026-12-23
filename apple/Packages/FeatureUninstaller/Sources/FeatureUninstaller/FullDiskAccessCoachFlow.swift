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
        case .openFullDiskAccessPane: "进子页"
        case .addApp: "添应用"
        case .enableToggle: "开开关"
        case .relaunch: "重启"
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
    public var copiedPath = false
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

/// Transparent, click-through overlay positioned directly over macOS System Settings.
/// Glides its glowing spotlight frame between the App List/+ Drop Zone -> Toggle Column -> Relaunch Dialog.
public struct SystemSettingsSpotlightOverlayView: View {
    @Bindable var session: FDACoachSession
    let glowPadding: CGFloat
    @State private var isPulsing = false

    public init(session: FDACoachSession, glowPadding: CGFloat = 16) {
        self.session = session
        self.glowPadding = glowPadding
    }

    public var body: some View {
        GeometryReader { proxy in
            let winW = max(proxy.size.width - glowPadding * 2, 320)
            let winH = max(proxy.size.height - glowPadding * 2, 260)
            let sidebarW = min(max(winW * 0.30, 195), 235)
            let detailX = glowPadding + sidebarW + 14
            let detailW = max(winW - sidebarW - 30, 180)

            ZStack(alignment: .topLeading) {
                switch session.currentStep {
                case .openFullDiskAccessPane:
                    // On macOS 27.3+, Privacy_AllFiles lands on top-level Privacy & Security with
                    // Full Disk Access scrolled near the top of the right list. Place the callout
                    // cleanly BELOW the spotlight so the Full Disk Access row stays 100% unobstructed.
                    let rowZone = CGRect(
                        x: detailX,
                        y: glowPadding + 52,
                        width: detailW,
                        height: 82
                    )
                    spotlightFrame(rect: rowZone, tint: OhMyMacTheme.brewAmber, cornerRadius: 14)

                    floatingCalloutPill(
                        stepBadge: "\(session.stepNumber(for: .openFullDiskAccessPane))",
                        text: "↑ 找到并点击「Full Disk Access / 完全磁盘访问权限」",
                        tint: OhMyMacTheme.brewAmber
                    )
                    .position(x: rowZone.midX, y: rowZone.maxY + 24)

                case .addApp:
                    // Primary spotlight: Full Disk Access app list & drag-drop target (covers row 1 down to above +/- bar)
                    let listRect = CGRect(
                        x: detailX,
                        y: glowPadding + 88,
                        width: detailW,
                        height: max(winH - 154, 120)
                    )
                    spotlightFrame(rect: listRect, tint: OhMyMacTheme.accentBlue, cornerRadius: 14)

                    floatingCalloutPill(
                        stepBadge: "\(session.stepNumber(for: .addApp))",
                        text: "在此列表中查找 OhMyMac，或直接把悬浮卡片拖到这里",
                        tint: OhMyMacTheme.accentBlue
                    )
                    .position(x: listRect.midX, y: max(glowPadding + 64, listRect.minY - 22))

                    // Secondary subtle pulse centered right on bottom-left `+` button area of right pane
                    let plusRect = CGRect(
                        x: detailX,
                        y: glowPadding + winH - 50,
                        width: 64,
                        height: 32
                    )
                    spotlightFrame(rect: plusRect, tint: OhMyMacTheme.brewAmber, cornerRadius: 9, dashed: true)

                    floatingCalloutPill(
                        stepBadge: "+",
                        text: "列表中没有时点这里添加",
                        tint: OhMyMacTheme.brewAmber
                    )
                    .position(x: plusRect.maxX + 96, y: plusRect.midY)

                case .enableToggle:
                    // Spotlight glides tightly over the right-side toggle switch column from row 1 downward
                    let toggleW: CGFloat = 68
                    let toggleRect = CGRect(
                        x: detailX + detailW - toggleW - 4,
                        y: glowPadding + 88,
                        width: toggleW,
                        height: max(winH - 154, 110)
                    )
                    spotlightFrame(rect: toggleRect, tint: OhMyMacTheme.safeEmerald, cornerRadius: 14)

                    floatingCalloutPill(
                        stepBadge: "\(session.stepNumber(for: .enableToggle))",
                        text: "打开 OhMyMac 右侧开关 → 验证密码并确认允许",
                        tint: OhMyMacTheme.safeEmerald
                    )
                    .position(
                        x: min(toggleRect.midX - 96, glowPadding + winW - 165),
                        y: max(glowPadding + 64, toggleRect.minY - 22)
                    )

                case .relaunch:
                    // Spotlight gently frames the center-top macOS "Quit & Reopen" prompt sheet area
                    let dialogW = min(detailW * 0.82, 320)
                    let dialogH: CGFloat = 176
                    let dialogRect = CGRect(
                        x: glowPadding + (winW - dialogW) / 2,
                        y: glowPadding + 84,
                        width: dialogW,
                        height: dialogH
                    )
                    spotlightFrame(rect: dialogRect, tint: OhMyMacTheme.storeIndigo, cornerRadius: 16)

                    floatingCalloutPill(
                        stepBadge: "\(session.stepNumber(for: .relaunch))",
                        text: "在系统弹窗中点击「退出并重新打开 / Quit & Reopen」",
                        tint: OhMyMacTheme.storeIndigo
                    )
                    .position(x: dialogRect.midX, y: max(glowPadding + 58, dialogRect.minY - 22))

                case .granted:
                    // Full window emerald completion ring with badge perched cleanly on top rim
                    let fullRect = CGRect(x: glowPadding, y: glowPadding, width: winW, height: winH)
                    spotlightFrame(rect: fullRect, tint: OhMyMacTheme.safeEmerald, cornerRadius: 16)

                    floatingCalloutPill(
                        stepBadge: "✓",
                        text: "完全磁盘访问权限已开启",
                        tint: OhMyMacTheme.safeEmerald
                    )
                    .position(x: fullRect.midX, y: glowPadding + 4)
                }
            }
            .animation(.spring(response: 0.42, dampingFraction: 0.84), value: session.currentStep)
        }
        .onAppear {
            withAnimation(.easeInOut(duration: 1.25).repeatForever(autoreverses: true)) {
                isPulsing = true
            }
        }
        .allowsHitTesting(false)
    }

    private func spotlightFrame(
        rect: CGRect,
        tint: Color,
        cornerRadius: CGFloat,
        dashed: Bool = false
    ) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        return ZStack {
            shape
                .fill(tint.opacity(isPulsing ? 0.10 : 0.05))

            if dashed {
                shape
                    .strokeBorder(
                        tint.opacity(isPulsing ? 0.95 : 0.60),
                        style: StrokeStyle(lineWidth: 2, dash: [6, 4])
                    )
            } else {
                shape
                    .strokeBorder(tint.opacity(isPulsing ? 0.96 : 0.68), lineWidth: 2.4)
                    .shadow(color: tint.opacity(isPulsing ? 0.65 : 0.30), radius: isPulsing ? 12 : 6)
            }
        }
        .frame(width: rect.width, height: rect.height)
        .position(x: rect.midX, y: rect.midY)
    }

    private func floatingCalloutPill(stepBadge: String, text: String, tint: Color) -> some View {
        HStack(spacing: 7) {
            Text(stepBadge)
                .font(.system(size: 11, weight: .bold, design: .rounded))
                .foregroundStyle(.white)
                .frame(width: 19, height: 19)
                .background(tint, in: Circle())

            Text(text)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(.white)
                .lineLimit(1)
        }
        .padding(.leading, 6)
        .padding(.trailing, 12)
        .frame(height: 30)
        .background(
            Color(red: 0.09, green: 0.11, blue: 0.16).opacity(0.92),
            in: Capsule()
        )
        .overlay {
            Capsule().strokeBorder(tint.opacity(0.85), lineWidth: 1.1)
        }
        .shadow(color: .black.opacity(0.35), radius: 10, y: 4)
    }
}

// MARK: - Panel B: Interactive Always-On-Top Floating Liquid Glass Coach Card

/// Compact floating step-by-step companion window docked right beside macOS System Settings.
/// Highlights only ONE focused step at a time, lets users drag OhMyMac.app straight into System Settings,
/// and automatically advances to success as soon as TCC grants Full Disk Access.
public struct FullDiskAccessCoachCardView: View {
    @Bindable var session: FDACoachSession
    let onOpenSettings: () -> Void
    let onCheckNow: () -> Void
    let onRelaunch: () -> Void
    let onClose: () -> Void

    @State private var animateCue = false
    @Environment(\.colorScheme) private var colorScheme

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
        GlassSurfaceCard(padding: 16, cornerRadius: 20, elevatedBackdrop: true) {
            VStack(alignment: .leading, spacing: 14) {
                headerRow
                stepProgressBar
                activeStepCard
                footerMicroBar
            }
        }
        .onAppear {
            withAnimation(.easeInOut(duration: 1.1).repeatForever(autoreverses: true)) {
                animateCue = true
            }
        }
    }

    // MARK: - Header

    private var headerRow: some View {
        HStack(spacing: 9) {
            Image(systemName: session.currentStep == .granted ? "checkmark.shield.fill" : "sparkles")
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(session.currentStep == .granted ? OhMyMacTheme.safeEmerald : OhMyMacTheme.accentBlue)
                .frame(width: 28, height: 28)
                .ohMyMacGlassBubble(
                    tint: session.currentStep == .granted ? OhMyMacTheme.safeEmerald : OhMyMacTheme.accentBlue,
                    isSelected: true,
                    isInteractive: false,
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )

            VStack(alignment: .leading, spacing: 1) {
                Text("磁盘权限分步引导")
                    .font(.system(size: 14, weight: .semibold, design: .rounded))
                    .lineLimit(1)

                HStack(spacing: 4) {
                    Image(systemName: session.dockEdge == .trailingOfTarget ? "arrow.left" : "arrow.right")
                        .font(.system(size: 9, weight: .bold))
                    Text(session.isSystemSettingsVisible
                        ? (session.dockEdge == .trailingOfTarget ? "已贴靠在系统设置右侧" : "已贴靠在系统设置左侧")
                        : "请先打开系统设置窗口")
                        .font(.system(size: 10.5))
                        .lineLimit(1)
                }
                .foregroundStyle(.secondary)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            GlassBubbleButton(
                systemImage: session.showSpotlightOverlay ? "viewfinder.circle.fill" : "viewfinder.circle",
                tooltip: session.showSpotlightOverlay ? "隐藏系统设置上的高亮引导框" : "显示系统设置上的高亮引导框",
                tint: session.showSpotlightOverlay ? OhMyMacTheme.accentBlue : nil,
                isProminent: session.showSpotlightOverlay,
                fixedWidth: 28
            ) {
                session.showSpotlightOverlay.toggle()
            }

            GlassBubbleButton(
                systemImage: "xmark",
                tooltip: "关闭悬浮引导",
                fixedWidth: 28,
                action: onClose
            )
        }
    }

    // MARK: - Interactive Step Pill Stepper (Adapts 4 Steps on macOS 27.3+ / 3 Steps on Older macOS)

    private var stepProgressBar: some View {
        let steps = session.guideSteps
        return HStack(spacing: 5) {
            ForEach(Array(steps.enumerated()), id: \.element.id) { index, step in
                let isCurrent = session.currentStep == step
                let isDone = session.currentStep.rawValue > step.rawValue

                Button {
                    withAnimation(.snappy(duration: 0.24)) {
                        session.currentStep = step
                    }
                } label: {
                    HStack(spacing: 4) {
                        ZStack {
                            Circle()
                                .fill(
                                    isDone
                                        ? OhMyMacTheme.safeEmerald
                                        : (isCurrent ? OhMyMacTheme.accentBlue : Color.primary.opacity(0.14))
                                )
                            if isDone {
                                Image(systemName: "checkmark")
                                    .font(.system(size: 8.5, weight: .bold))
                                    .foregroundStyle(.white)
                            } else {
                                Text("\(index + 1)")
                                    .font(.system(size: 9.5, weight: .bold, design: .rounded))
                                    .foregroundStyle(isCurrent ? .white : .secondary)
                            }
                        }
                        .frame(width: 15, height: 15)

                        Text(step.shortLabel)
                            .font(.system(size: 11, weight: isCurrent ? .semibold : .medium))
                            .foregroundStyle(isCurrent ? .primary : .secondary)
                            .lineLimit(1)
                    }
                    .padding(.horizontal, 6)
                    .frame(maxWidth: .infinity)
                    .frame(height: 28)
                    .background {
                        if isCurrent {
                            Capsule()
                                .fill(OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.22 : 0.14))
                                .overlay {
                                    Capsule().strokeBorder(OhMyMacTheme.accentBlue.opacity(0.45), lineWidth: 0.8)
                                }
                        } else {
                            Capsule().fill(Color.primary.opacity(0.04))
                        }
                    }
                }
                .buttonStyle(.plain)
            }
        }
    }

    // MARK: - Focused Single Active Step Content

    @ViewBuilder
    private var activeStepCard: some View {
        switch session.currentStep {
        case .openFullDiskAccessPane:
            step0OpenSubpaneView
        case .addApp:
            step1AddAppView
        case .enableToggle:
            step2EnableToggleView
        case .relaunch:
            step3RelaunchView
        case .granted:
            step4GrantedView
        }
    }

    private var step0OpenSubpaneView: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("第 \(session.stepNumber(for: .openFullDiskAccessPane)) 步 · 点击进入「完全磁盘访问权限」")
                    .font(.system(size: 14.5, weight: .semibold))
                Text("macOS 27.3+ 安全策略不允许第三方应用直接跳过一级页。请在左侧「Privacy & Security / 隐私与安全性」列表中上下微滚，点击下面这一行进入：")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            // Miniature visual preview of the exact row to click (bilingual for EN & ZH macOS)
            HStack(spacing: 10) {
                Image(systemName: "internaldrive.fill")
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 28, height: 28)
                    .background(Color.gray, in: RoundedRectangle(cornerRadius: 7, style: .continuous))

                VStack(alignment: .leading, spacing: 1.5) {
                    Text("Full Disk Access")
                        .font(.system(size: 13, weight: .semibold))
                    Text("完全磁盘访问权限")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(OhMyMacTheme.brewAmber)
                    .offset(x: animateCue ? 2.5 : -1)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(
                OhMyMacTheme.brewAmber.opacity(colorScheme == .dark ? 0.14 : 0.10),
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
            )
            .overlay {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(OhMyMacTheme.brewAmber.opacity(animateCue ? 0.85 : 0.45), lineWidth: 1.3)
            }

            HStack {
                Spacer()
                GlassBubbleButton(
                    "我已点进此页面，下一步",
                    systemImage: "arrow.right",
                    tint: OhMyMacTheme.brewAmber,
                    isProminent: true
                ) {
                    withAnimation(.snappy(duration: 0.25)) {
                        session.advanceStep()
                    }
                }
            }
        }
        .padding(14)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    private var step1AddAppView: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("第 \(session.stepNumber(for: .addApp)) 步 · 确认 OhMyMac 在列表中")
                    .font(.system(size: 14.5, weight: .semibold))
                Text("在 Full Disk Access 列表中查找 OhMyMac；若已在列表中直接点「下一步」，若没有，按住下方卡片直接拖进高亮列表区。")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            // Prominent draggable OhMyMac.app tile pointing toward System Settings
            HStack(spacing: 10) {
                if session.dockEdge == .trailingOfTarget {
                    Image(systemName: "arrow.left.circle.fill")
                        .font(.system(size: 16))
                        .foregroundStyle(OhMyMacTheme.accentBlue)
                        .offset(x: animateCue ? -3 : 1)
                }

                Image(nsImage: AppIconCache.shared.icon(forPath: session.fdaStatus.appPath))
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 34, height: 34)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))

                VStack(alignment: .leading, spacing: 2) {
                    Text("\(session.fdaStatus.appDisplayName).app")
                        .font(.system(size: 12.5, weight: .semibold))
                        .lineLimit(1)
                    Text(session.hasDraggedApp ? "松手放入列表后即可点下一步" : "按住我，直接拖进高亮的列表区")
                        .font(.system(size: 11))
                        .foregroundStyle(OhMyMacTheme.accentBlue)
                        .lineLimit(1)
                }
                .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

                if session.dockEdge == .leadingOfTarget {
                    Image(systemName: "arrow.right.circle.fill")
                        .font(.system(size: 16))
                        .foregroundStyle(OhMyMacTheme.accentBlue)
                        .offset(x: animateCue ? 3 : -1)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(
                OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.14 : 0.09),
                in: RoundedRectangle(cornerRadius: 13, style: .continuous)
            )
            .overlay {
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .strokeBorder(
                        OhMyMacTheme.accentBlue.opacity(animateCue ? 0.85 : 0.45),
                        style: StrokeStyle(lineWidth: 1.4, dash: [6, 4])
                    )
            }
            .help("按住直接拖拽到系统设置的「完全磁盘访问权限」列表中：\(session.fdaStatus.appPath)")
            .onDrag {
                session.hasDraggedApp = true
                return NSItemProvider(object: session.fdaStatus.appBundleURL as NSURL)
            }

            // Secondary helper for `+` button path entry
            VStack(alignment: .leading, spacing: 7) {
                Text("或点系统设置左下角「+」号后按 ⌘⇧G 粘贴路径：")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)

                HStack(spacing: 8) {
                    GlassBubbleButton(
                        session.copiedPath ? "已复制路径" : "复制路径",
                        systemImage: session.copiedPath ? "checkmark" : "doc.on.doc",
                        tooltip: session.fdaStatus.appPath,
                        tint: session.copiedPath ? OhMyMacTheme.safeEmerald : nil,
                        isProminent: session.copiedPath,
                        fixedWidth: 106
                    ) {
                        MacOSHostServices.copyCurrentAppPathToClipboard()
                        session.copiedPath = true
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            session.copiedPath = false
                        }
                    }

                    GlassBubbleButton(
                        "在 Finder 定位",
                        systemImage: "folder",
                        tooltip: "在 Finder 中高亮当前 OhMyMac.app"
                    ) {
                        MacOSHostServices.revealCurrentAppInFinder()
                    }
                }
            }

            HStack(spacing: 8) {
                if session.requiresManualDrillDown {
                    GlassBubbleButton("上一步", systemImage: "arrow.left", fixedWidth: 84) {
                        withAnimation(.snappy(duration: 0.25)) {
                            session.previousStep()
                        }
                    }
                }
                Spacer()
                GlassBubbleButton(
                    "已在列表中，下一步",
                    systemImage: "arrow.right",
                    tint: OhMyMacTheme.accentBlue,
                    isProminent: true
                ) {
                    withAnimation(.snappy(duration: 0.25)) {
                        session.advanceStep()
                    }
                }
            }
        }
        .padding(14)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    private var step2EnableToggleView: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("第 \(session.stepNumber(for: .enableToggle)) 步 · 打开 OhMyMac 右侧开关")
                    .font(.system(size: 14.5, weight: .semibold))
                Text("在绿色高亮列找到 OhMyMac，把开关拨至开启，验证密码/触控 ID，并在 macOS 安全确认弹窗中点击「允许 / Allow」。")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            // Live animated toggle demonstration card
            HStack(spacing: 10) {
                Image(systemName: "macbook.gen2")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(OhMyMacTheme.accentBlue)
                    .frame(width: 28, height: 28)
                    .background(OhMyMacTheme.accentBlue.opacity(0.16), in: RoundedRectangle(cornerRadius: 7, style: .continuous))

                Text(session.fdaStatus.appDisplayName)
                    .font(.system(size: 13, weight: .semibold))

                Spacer()

                ZStack(alignment: animateCue ? .trailing : .leading) {
                    Capsule()
                        .fill(animateCue ? OhMyMacTheme.safeEmerald : Color.primary.opacity(0.22))
                        .frame(width: 38, height: 21)
                    Circle()
                        .fill(.white)
                        .frame(width: 17, height: 17)
                        .padding(2)
                        .shadow(color: .black.opacity(0.2), radius: 2, y: 1)
                }
                .overlay {
                    Capsule()
                        .strokeBorder(OhMyMacTheme.safeEmerald.opacity(animateCue ? 0.85 : 0.25), lineWidth: 1.5)
                        .padding(-3)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(OhMyMacTheme.safeEmerald.opacity(0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(OhMyMacTheme.safeEmerald.opacity(0.32), lineWidth: 0.8)
            }

            HStack(spacing: 8) {
                GlassBubbleButton("上一步", systemImage: "arrow.left", fixedWidth: 88) {
                    withAnimation(.snappy(duration: 0.25)) {
                        session.previousStep()
                    }
                }
                Spacer()
                GlassBubbleButton(
                    "已打开开关，下一步",
                    systemImage: "arrow.right",
                    tint: OhMyMacTheme.safeEmerald,
                    isProminent: true
                ) {
                    withAnimation(.snappy(duration: 0.25)) {
                        session.advanceStep()
                    }
                }
            }
        }
        .padding(14)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    private var step3RelaunchView: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("第 \(session.stepNumber(for: .relaunch)) 步 · 点击「退出并重新打开」")
                    .font(.system(size: 14.5, weight: .semibold))
                Text("系统弹窗中请点击蓝色的「退出并重新打开 / Quit & Reopen」使权限生效；若刚才点了“稍后”，可直接点下方按钮一键重启。")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            // Miniature macOS alert preview highlighting "退出并重新打开"
            VStack(spacing: 8) {
                Text("“OhMyMac”需要退出后才能访问所有文件")
                    .font(.system(size: 11.5, weight: .semibold))
                    .lineLimit(1)
                HStack(spacing: 8) {
                    Text("稍后")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 4)
                        .background(Color.primary.opacity(0.08), in: Capsule())

                    Text("退出并重新打开")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 4)
                        .background(OhMyMacTheme.accentBlue, in: Capsule())
                        .overlay {
                            Capsule()
                                .strokeBorder(Color.white.opacity(animateCue ? 0.9 : 0.3), lineWidth: 1.4)
                                .padding(-2)
                        }
                }
            }
            .padding(11)
            .frame(maxWidth: .infinity)
            .background(OhMyMacTheme.storeIndigo.opacity(0.09), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(OhMyMacTheme.storeIndigo.opacity(0.32), lineWidth: 0.8)
            }

            HStack(spacing: 8) {
                GlassBubbleButton("上一步", systemImage: "arrow.left", fixedWidth: 84) {
                    withAnimation(.snappy(duration: 0.25)) {
                        session.previousStep()
                    }
                }
                Spacer()
                let canRelaunch = session.fdaStatus.appBundleURL.pathExtension == "app"
                GlassBubbleButton(
                    "立即重启生效",
                    systemImage: "arrow.trianglehead.2.clockwise.rotate.90",
                    tooltip: canRelaunch ? "立即重启 OhMyMac 使新权限生效" : "仅独立 .app 包支持重启",
                    tint: OhMyMacTheme.accentBlue,
                    isProminent: true,
                    isDisabled: !canRelaunch,
                    action: onRelaunch
                )
            }
        }
        .padding(14)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    private var step4GrantedView: some View {
        VStack(spacing: 12) {
            Image(systemName: "checkmark.seal.fill")
                .font(.system(size: 32))
                .foregroundStyle(OhMyMacTheme.safeEmerald)
                .padding(.top, 4)

            VStack(spacing: 4) {
                Text("完全磁盘访问权限已开启！")
                    .font(.system(size: 15, weight: .semibold))
                Text("OhMyMac 已自动检测到授权生效，现在可以安全深度扫描 ~/Library 关联残留。")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }

            GlassBubbleButton(
                "完成并关闭引导",
                systemImage: "checkmark",
                tint: OhMyMacTheme.safeEmerald,
                isProminent: true,
                action: onClose
            )
            .padding(.top, 2)
        }
        .padding(16)
        .frame(maxWidth: .infinity)
        .background(OhMyMacTheme.safeEmerald.opacity(0.10), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(OhMyMacTheme.safeEmerald.opacity(0.36), lineWidth: 0.9)
        }
    }

    // MARK: - Bottom Micro-Footer

    private var footerMicroBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 5) {
                Circle()
                    .fill(session.currentStep == .granted ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber)
                    .frame(width: 6.5, height: 6.5)
                Text(session.currentStep == .granted ? "授权已通过" : "每秒自动检测权限状态")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            Button("重开设置") {
                onOpenSettings()
            }
            .buttonStyle(.plain)
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(OhMyMacTheme.accentBlue)
            .help("重新打开或前置系统设置「完全磁盘访问权限」页面")

            Text("·").foregroundStyle(.tertiary)

            Button(session.isCheckingStatus ? "检测中…" : "立即检测") {
                onCheckNow()
            }
            .buttonStyle(.plain)
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(.secondary)
            .disabled(session.isCheckingStatus)
        }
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
    private var userDraggedCoachPanel = false
    private var lastAppliedCoachOrigin: CGPoint?

    private init() {}

    public var isRunning: Bool {
        coachPanel != nil
    }

    public func start(onStatusChanged: ((FullDiskAccessStatus) -> Void)? = nil) {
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
            onRelaunch: {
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
            withAnimation(.spring(response: 0.38, dampingFraction: 0.82)) {
                session.currentStep = .granted
            }
        }
        if latest.isGranted != wasGranted {
            onStatusChanged?(latest)
        }
    }
}
