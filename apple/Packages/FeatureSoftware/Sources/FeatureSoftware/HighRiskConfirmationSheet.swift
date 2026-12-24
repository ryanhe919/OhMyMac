import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// Unified model for every high-risk operation requiring explicit secondary user confirmation.
public struct PendingHighRiskAction: Identifiable, Sendable {
    public enum RiskLevel: Sendable {
        case elevated
        case destructive
    }

    public struct TargetSummary: Identifiable, Hashable, Sendable {
        public let id: String
        public let name: String
        public let badge: String
        public let detail: String
        public let commandPreview: String?
        public let requiresAdmin: Bool
        public let isRunning: Bool

        public init(
            id: String,
            name: String,
            badge: String,
            detail: String,
            commandPreview: String? = nil,
            requiresAdmin: Bool = false,
            isRunning: Bool = false
        ) {
            self.id = id
            self.name = name
            self.badge = badge
            self.detail = detail
            self.commandPreview = commandPreview
            self.requiresAdmin = requiresAdmin
            self.isRunning = isRunning
        }
    }

    public enum Kind: Sendable {
        case upgradeItems([SoftwareItem])
        case adoptUpToDateCask(item: SoftwareItem, token: String)
        case openTerminalUpgrade(
            item: SoftwareItem,
            token: String,
            isCask: Bool,
            isAdoptCask: Bool,
            forceOverwrite: Bool,
            appdir: String?,
            commandPreview: String
        )
        case toggleLaunchItem(app: SoftwareItem, record: LaunchItemRecord, targetEnabled: Bool)
        case resetTccPermission(app: SoftwareItem, permission: TccPermissionRecord)
        case installMasCLI
        case manifestRestore([ManifestRestoreItem])
        case cancelActiveUpgrade(itemName: String, stage: String, mayNeedManualFinish: Bool)
    }

    public let id = UUID()
    public let title: String
    public let subtitle: String
    public let riskLevel: RiskLevel
    public let confirmButtonTitle: String
    public let warnings: [String]
    public let targets: [TargetSummary]
    public let copyableCommand: String?
    public let kind: Kind

    public init(
        title: String,
        subtitle: String,
        riskLevel: RiskLevel,
        confirmButtonTitle: String,
        warnings: [String],
        targets: [TargetSummary],
        copyableCommand: String? = nil,
        kind: Kind
    ) {
        self.title = title
        self.subtitle = subtitle
        self.riskLevel = riskLevel
        self.confirmButtonTitle = confirmButtonTitle
        self.warnings = warnings
        self.targets = targets
        self.copyableCommand = copyableCommand
        self.kind = kind
    }
}

/// Native macOS 26 Liquid Glass secondary confirmation sheet gating all high-risk actions.
public struct HighRiskConfirmationSheet: View {
    let action: PendingHighRiskAction
    let isExecuting: Bool
    let onConfirm: () -> Void
    let onCancel: () -> Void

    @State private var copiedCommand = false

    public init(
        action: PendingHighRiskAction,
        isExecuting: Bool = false,
        onConfirm: @escaping () -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.action = action
        self.isExecuting = isExecuting
        self.onConfirm = onConfirm
        self.onCancel = onCancel
    }

    private var accentColor: Color {
        action.riskLevel == .destructive ? Theme.dangerCoral : Theme.brewAmber
    }

    private var headerSymbol: String {
        switch action.kind {
        case .openTerminalUpgrade: "terminal.fill"
        case .toggleLaunchItem: "bolt.shield.fill"
        case .resetTccPermission: "hand.raised.slash.fill"
        case .cancelActiveUpgrade: "exclamationmark.octagon.fill"
        case .manifestRestore: "shippingbox.and.arrow.backward.fill"
        default:
            action.riskLevel == .destructive ? "exclamationmark.shield.fill" : "checkmark.shield.fill"
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Header
            HStack(spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(accentColor.opacity(0.14))
                        .frame(width: 48, height: 48)
                    Image(systemName: headerSymbol)
                        .font(.system(size: 22, weight: .semibold))
                        .foregroundStyle(accentColor)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(action.title)
                        .font(.system(size: 17.5, weight: .semibold))
                    Text(action.subtitle)
                        .font(.system(size: 12.5))
                        .foregroundStyle(Theme.detail)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
            }
            .padding(.bottom, 14)

            // Explicit Impact Warnings
            if !action.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(Array(action.warnings.enumerated()), id: \.offset) { _, warning in
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: action.riskLevel == .destructive ? "exclamationmark.triangle.fill" : "info.circle.fill")
                                .font(.system(size: 12))
                                .foregroundStyle(accentColor)
                                .padding(.top, 1.5)
                            Text(warning)
                                .font(.system(size: 12))
                                .foregroundStyle(Theme.ink)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(accentColor.opacity(0.10), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(accentColor.opacity(0.24), lineWidth: 0.8)
                )
                .padding(.bottom, 14)
            }

            // Affected Targets List
            if !action.targets.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    MacSectionTitle("影响范围（\(action.targets.count) 项）")
                    OhMyMacScrollView(trailingInset: 0) {
                        MacGroup(cornerRadius: 14, horizontalPadding: 12) {
                            ForEach(Array(action.targets.enumerated()), id: \.element.id) { idx, target in
                                if idx > 0 { MacRule() }
                                targetRow(target)
                            }
                        }
                    }
                    .frame(maxHeight: 220)
                }
                .padding(.bottom, action.copyableCommand != nil ? 12 : 0)
            }

            // Previewable Shell Command Box
            if let cmd = action.copyableCommand, !cmd.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        MacSectionTitle("将执行的命令预览")
                        Spacer()
                        Button {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(cmd, forType: .string)
                            copiedCommand = true
                        } label: {
                            Label(copiedCommand ? "已复制命令" : "复制命令", systemImage: copiedCommand ? "checkmark" : "doc.on.doc")
                                .font(.system(size: 11.5, weight: .medium))
                        }
                        .buttonStyle(MacButtonStyle(.link))
                    }

                    Text(cmd)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(Theme.ink)
                        .textSelection(.enabled)
                        .help(cmd)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Theme.field.opacity(0.8), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .strokeBorder(Theme.edge, lineWidth: 0.7)
                        )
                }
            }

            MacRule()
                .padding(.top, 14)

            // Footer Buttons
            HStack(spacing: 10) {
                Text("高危操作需二次确认后才会执行")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.detail)
                Spacer()

                Button("取消", action: onCancel)
                    .buttonStyle(MacButtonStyle(.secondary))
                    .keyboardShortcut(.cancelAction)
                    .disabled(isExecuting)

                Button(action: onConfirm) {
                    HStack(spacing: 6) {
                        if isExecuting { ProgressView().controlSize(.small) }
                        Text(isExecuting ? "正在执行…" : action.confirmButtonTitle)
                    }
                }
                .buttonStyle(MacButtonStyle(action.riskLevel == .destructive ? .destructive : .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(isExecuting)
            }
            .padding(.top, 14)
        }
        .padding(.horizontal, 24)
        .padding(.top, 22)
        .padding(.bottom, 18)
        .frame(width: 580)
        .macSheetSurface()
        .interactiveDismissDisabled(isExecuting)
        .overlay(alignment: .topTrailing) {
            MacIconButton("关闭确认窗口", symbol: "xmark", style: .close, action: onCancel)
                .padding(14)
                .disabled(isExecuting)
        }
        .task(id: copiedCommand) {
            guard copiedCommand else { return }
            try? await Task.sleep(for: .seconds(1.8))
            if !Task.isCancelled { copiedCommand = false }
        }
    }

    private func targetRow(_ target: PendingHighRiskAction.TargetSummary) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(target.name)
                    .font(.system(size: 13, weight: .semibold))
                    .lineLimit(1)
                Text(target.badge)
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(Theme.accentBlue)
                    .padding(.horizontal, 6.5)
                    .padding(.vertical, 1.5)
                    .background(Theme.accentBlue.opacity(0.12), in: Capsule())

                if target.isRunning {
                    Text("运行中·将先关闭")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(Theme.brewAmber)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Theme.brewAmber.opacity(0.14), in: Capsule())
                }

                if target.requiresAdmin {
                    HStack(spacing: 3) {
                        Image(systemName: "lock.fill").font(.system(size: 8.5))
                        Text("需管理员")
                    }
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(Theme.dangerCoral)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1.5)
                    .background(Theme.dangerCoral.opacity(0.12), in: Capsule())
                }
                Spacer(minLength: 0)
            }

            Text(target.detail)
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.detail)
                .lineLimit(2)
                .help(target.detail)

            if let cmd = target.commandPreview, !cmd.isEmpty {
                Text(cmd)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(Theme.detail)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(cmd)
            }
        }
        .padding(.vertical, 8)
    }
}
