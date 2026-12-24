import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// Safe Trash Confirmation Sheet with Running-App Guard, Risk-Grouped Categories, and Destructive Reset Warnings.
public struct TrashConfirmationSheet: View {
    let request: TrashConfirmationRequest
    let isExecuting: Bool
    let onConfirm: ([AssociatedArtifact], [SoftwareItem]) -> Void
    let onCancel: () -> Void

    @State private var selectedIDs: Set<String>
    @State private var quitRunningBeforeClean: Bool

    public init(
        request: TrashConfirmationRequest,
        isExecuting: Bool,
        onConfirm: @escaping ([AssociatedArtifact], [SoftwareItem]) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.request = request
        self.isExecuting = isExecuting
        self.onConfirm = onConfirm
        self.onCancel = onCancel
        _selectedIDs = State(initialValue: Set(request.artifacts.filter(\.isSelectableForRemoval).map(\.id)))
        // Audit fix: default true for destructive uninstall/reset, false for safe cache cleanups
        _quitRunningBeforeClean = State(initialValue: request.isDestructiveAction)
    }

    private var exactItems: [AssociatedArtifact] {
        request.artifacts.filter { $0.confidence == .exact && $0.isSelectableForRemoval }
    }

    private var binaryItems: [AssociatedArtifact] {
        exactItems.filter { $0.category == .appBinary }
    }

    private var userDataItems: [AssociatedArtifact] {
        exactItems.filter { [.userData, .preferences, .container, .groupContainer].contains($0.category) }
    }

    private var backgroundItems: [AssociatedArtifact] {
        exactItems.filter { [.launchAgent, .privilegedHelper].contains($0.category) }
    }

    private var cacheItems: [AssociatedArtifact] {
        exactItems.filter { $0.category.isSafeCache }
    }

    private var heuristicItems: [AssociatedArtifact] {
        request.artifacts.filter { $0.confidence == .heuristic && $0.isSelectableForRemoval }
    }

    private var skippedProtectedCount: Int {
        request.artifacts.filter { !$0.isSelectableForRemoval }.count
    }

    private var chosenArtifacts: [AssociatedArtifact] {
        request.artifacts.filter { selectedIDs.contains($0.id) && $0.isSelectableForRemoval }
    }

    private var chosenBytes: UInt64 {
        chosenArtifacts.reduce(0) { $0 &+ ($1.sizeBytes ?? 0) }
    }

    /// Audit fix: dynamically narrow running apps to those actually referenced by currently selected artifacts.
    private var activeRunningAppsForSelection: [SoftwareItem] {
        guard !request.runningApps.isEmpty, !chosenArtifacts.isEmpty else { return [] }
        if request.runningApps.count == 1 {
            return request.runningApps
        }
        return request.runningApps.filter { app in
            chosenArtifacts.contains { art in
                art.path == app.installPath
                    || (app.bundleID.map { art.path.localizedCaseInsensitiveContains($0) } ?? false)
                    || art.path.localizedCaseInsensitiveContains(app.name)
            }
        }
    }

    private var hasDestructiveSelection: Bool {
        request.isDestructiveAction
            || chosenArtifacts.contains { $0.category == .appBinary || !$0.category.isSafeCache }
    }

    private var confirmButtonTitle: String {
        if isExecuting { return "正在移入废纸篓…" }
        if request.isDestructiveUninstall || chosenArtifacts.contains(where: { $0.category == .appBinary }) {
            return "确认彻底卸载（移入废纸篓）"
        }
        if request.isDestructiveReset {
            return "确认重置应用（移入废纸篓）"
        }
        return "确认移入废纸篓"
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 14) {
                if let app = request.relatedApps.first {
                    SoftwareIcon(item: app, size: 48)
                } else {
                    Image(systemName: hasDestructiveSelection ? "trash.circle.fill" : "sparkles")
                        .font(.system(size: 32))
                        .foregroundStyle(hasDestructiveSelection ? Theme.dangerCoral : Theme.accentBlue)
                        .frame(width: 48, height: 48)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text(request.title)
                        .font(.system(size: 18, weight: .semibold))
                    Text(request.subtitle)
                        .font(.system(size: 12.5))
                        .foregroundStyle(Theme.detail)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
            }
            .padding(.bottom, 14)

            if request.isDestructiveReset {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(Theme.dangerCoral)
                        .padding(.top, 1.5)
                    Text("重置应用将移除该应用的本地配置、偏好设置与登录状态，并同步清理系统偏好缓存（cfprefsd）。所有文件均先移入废纸篓可恢复，应用本体将保持完好。")
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.ink)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(11)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.dangerCoral.opacity(0.10), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Theme.dangerCoral.opacity(0.24), lineWidth: 0.8))
                .padding(.bottom, 12)
            }

            // Running-App Guard Banner
            let runningNow = activeRunningAppsForSelection
            if !runningNow.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(Theme.brewAmber)
                        Text("检测到 \(runningNow.count) 个关联应用正在运行（\(runningNow.map(\.name).joined(separator: "、"))）")
                            .font(.system(size: 12.5, weight: .semibold))
                    }
                    Toggle("操作前先优雅退出运行中的应用（若应用拒绝退出，将自动跳过其文件以防数据损坏）", isOn: $quitRunningBeforeClean)
                        .toggleStyle(.checkbox)
                        .font(.system(size: 12))
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.brewAmber.opacity(0.11), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .padding(.bottom, 14)
            }

            OhMyMacScrollView(trailingInset: 0) {
                VStack(alignment: .leading, spacing: 14) {
                    artifactSection("应用程序本体", badge: "卸载目标", tint: Theme.dangerCoral, items: binaryItems)
                    artifactSection("用户数据、容器与偏好设置", badge: "包含配置与登录态", tint: Theme.brewAmber, items: userDataItems)
                    artifactSection("后台启动项与辅助工具", badge: nil, tint: Theme.detail, items: backgroundItems)
                    artifactSection("安全缓存与运行日志", badge: "可重建", tint: Theme.safeEmerald, items: cacheItems)
                    artifactSection("可能相关（启发式）", badge: "请人工核对路径", tint: Theme.brewAmber, items: heuristicItems)
                }
            }
            .frame(maxHeight: 290)

            if skippedProtectedCount > 0 {
                Label("已自动跳过 \(skippedProtectedCount) 项受系统保护或需管理员权限的文件", systemImage: "lock")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.detail)
                    .padding(.top, 10)
            }

            MacRule()
                .padding(.top, 12)

            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("已选 \(chosenArtifacts.count) 项 · \(ByteCountFormatter.string(fromByteCount: Int64(clamping: chosenBytes), countStyle: .file))")
                        .font(.system(size: 13, weight: .semibold).monospacedDigit())
                    Text("所有文件仅移入 macOS 废纸篓，随时可恢复。")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.detail)
                }
                Spacer()
                Button("取消", action: onCancel)
                    .buttonStyle(MacButtonStyle(.secondary))
                    .keyboardShortcut(.cancelAction)
                    .disabled(isExecuting)

                Button {
                    onConfirm(chosenArtifacts, quitRunningBeforeClean ? activeRunningAppsForSelection : [])
                } label: {
                    HStack(spacing: 6) {
                        if isExecuting { ProgressView().controlSize(.small) }
                        Text(confirmButtonTitle)
                    }
                }
                .buttonStyle(MacButtonStyle(hasDestructiveSelection ? .destructive : .primary))
                .disabled(chosenArtifacts.isEmpty || isExecuting)
            }
            .padding(.top, 14)
        }
        .padding(.horizontal, 24)
        .padding(.top, 22)
        .padding(.bottom, 18)
        .frame(width: 610)
        .macSheetSurface()
        .interactiveDismissDisabled(isExecuting)
        .overlay(alignment: .topTrailing) {
            MacIconButton("关闭", symbol: "xmark", style: .close, action: onCancel)
                .padding(14)
                .disabled(isExecuting)
        }
    }

    @ViewBuilder
    private func artifactSection(_ title: String, badge: String?, tint: Color, items: [AssociatedArtifact]) -> some View {
        if !items.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    MacSectionTitle("\(title)（\(items.count)）")
                    if let badge {
                        Text(badge)
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(tint)
                            .padding(.horizontal, 6.5)
                            .padding(.vertical, 1.5)
                            .background(tint.opacity(0.12), in: Capsule())
                    }
                }
                MacGroup(cornerRadius: 14, horizontalPadding: 12) {
                    ForEach(Array(items.enumerated()), id: \.element.id) { idx, item in
                        if idx > 0 { MacRule() }
                        row(item)
                    }
                }
            }
        }
    }

    private func row(_ item: AssociatedArtifact) -> some View {
        let checked = selectedIDs.contains(item.id)
        return HStack(spacing: 10) {
            Button {
                if checked { selectedIDs.remove(item.id) } else { selectedIDs.insert(item.id) }
            } label: {
                Image(systemName: checked ? "checkmark.square.fill" : "square")
                    .font(.system(size: 15))
                    .foregroundStyle(checked ? Theme.primaryButton : Theme.detail)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("选择 \(item.displayName)")
            .accessibilityValue(checked ? "已选中" : "未选中")

            VStack(alignment: .leading, spacing: 2) {
                Text(item.displayName)
                    .font(.system(size: 12.5, weight: .medium))
                    .lineLimit(1)
                Text(item.shortDisplayPath)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(Theme.detail)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(item.path)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            Text(item.sizeBytes.map { ByteCountFormatter.string(fromByteCount: Int64(clamping: $0), countStyle: .file) } ?? "—")
                .font(.system(size: 12).monospacedDigit())
                .foregroundStyle(Theme.detail)

            MacIconButton("在 Finder 中显示", symbol: "folder", style: .quiet) {
                MacOSHostServices.revealInFinder(path: item.path)
            }
        }
        .padding(.vertical, 8)
    }
}
