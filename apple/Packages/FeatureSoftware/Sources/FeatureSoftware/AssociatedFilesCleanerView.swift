import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// Stitch Screen 13: CleanMyMac-inspired 2-pane deep associated directory & cache cleaner.
struct AssociatedFilesCleanerView: View {
    enum CleanPreset: String, CaseIterable, Identifiable {
        case cachesOnly = "仅选缓存"
        case resetApp = "重置应用"
        case fullUninstall = "彻底卸载"

        var id: String { rawValue }
    }

    @Bindable var store: SoftwareStore
    let target: SoftwareItem

    @State private var selectedArtifactIDs: Set<String> = []
    @State private var activePreset: CleanPreset? = .cachesOnly
    @State private var compactSourceFilter: SoftwareFilter = .all
    @Environment(\.colorScheme) private var scheme

    private var breakdown: AppStorageBreakdown? {
        store.breakdowns[target.id]
    }

    private var isLoading: Bool {
        store.loadingBreakdownIDs.contains(target.id)
    }

    private var artifacts: [AssociatedArtifact] {
        breakdown?.artifacts ?? []
    }

    private var selectedArtifacts: [AssociatedArtifact] {
        artifacts.filter { selectedArtifactIDs.contains($0.id) && $0.isSelectableForRemoval }
    }

    private var selectedBytes: UInt64 {
        selectedArtifacts.reduce(0) { $0 &+ ($1.sizeBytes ?? 0) }
    }

    private var includesBinary: Bool {
        selectedArtifacts.contains { $0.category == .appBinary }
    }

    private var isDestructiveResetSelection: Bool {
        !includesBinary && (
            activePreset == .resetApp
                || selectedArtifacts.contains { [.userData, .preferences, .container, .groupContainer].contains($0.category) }
        )
    }

    private var compactApps: [SoftwareItem] {
        let q = store.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return store.visibleUniverse.filter { item in
            let matchFilter: Bool = switch compactSourceFilter {
            case .all: true
            case .appStore: item.source == .appStore
            case .brewCask: item.source == .homebrewCask || item.source == .homebrewFormula
            case .independent: item.source == .appBundle
            case .system: item.source == .system
            default: true
            }
            guard matchFilter else { return false }
            if q.isEmpty { return true }
            return item.name.localizedCaseInsensitiveContains(q)
                || item.installPath.localizedCaseInsensitiveContains(q)
        }
        .sorted { (store.totalBytes(for: $0) ?? 0) > (store.totalBytes(for: $1) ?? 0) }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 18) {
            leftCompactSwitcher
                .frame(width: 268)

            rightFileCleanerPanel
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .task(id: target.id) {
            await store.loadBreakdown(for: target)
            let initial: CleanPreset = switch store.pendingInitialCleanerPreset {
            case .cachesOnly: .cachesOnly
            case .resetApp: .resetApp
            case .fullUninstall: target.isProtected ? .resetApp : .fullUninstall
            }
            applyPreset(initial)
        }
    }

    // MARK: - Left Compact App Switcher

    private var leftCompactSwitcher: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 4) {
                ForEach([SoftwareFilter.all, .appStore, .brewCask, .independent, .system]) { filter in
                    let isSelected = compactSourceFilter == filter
                    Button {
                        compactSourceFilter = filter
                    } label: {
                        Text(compactLabel(for: filter))
                            .font(.system(size: 11.5, weight: isSelected ? .semibold : .medium))
                            .foregroundStyle(isSelected ? Color.white : Theme.detail)
                            .padding(.horizontal, 9)
                            .frame(height: 24)
                            .background(isSelected ? Theme.primaryButton : Theme.field, in: Capsule())
                    }
                    .buttonStyle(.plain)
                }
            }

            OhMyMacScrollView(trailingInset: 0) {
                LazyVStack(spacing: 4) {
                    ForEach(compactApps) { item in
                        let isCurrent = item.id == target.id
                        let cacheSize = store.cacheBytesForApp(item.id)
                        Button {
                            store.openDeepFileCleaner(for: item)
                        } label: {
                            HStack(spacing: 9) {
                                SoftwareIcon(item: item, size: 34)
                                VStack(alignment: .leading, spacing: 2) {
                                    TruncatedTooltipText(item.name, font: .system(size: 13, weight: .medium), color: Theme.ink)
                                    HStack(spacing: 4) {
                                        Text(item.sourceTitle)
                                        if item.isProtected {
                                            Image(systemName: "lock").font(.system(size: 9.5))
                                        }
                                    }
                                    .font(.system(size: 11))
                                    .foregroundStyle(Theme.detail)
                                }
                                Spacer(minLength: 4)
                                VStack(alignment: .trailing, spacing: 2) {
                                    Text(formatBytes(store.totalBytes(for: item) ?? 0))
                                        .font(.system(size: 12, weight: .semibold).monospacedDigit())
                                    if let cacheSize, cacheSize >= 1_000_000 {
                                        Text("缓存 \(formatBytes(cacheSize))")
                                            .font(.system(size: 10.5).monospacedDigit())
                                            .foregroundStyle(Theme.accentBlue)
                                    }
                                }
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .background(
                                isCurrent ? Theme.selection : Color.clear,
                                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                            )
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    private func compactLabel(for filter: SoftwareFilter) -> String {
        switch filter {
        case .all: "全部"
        case .appStore: "商店"
        case .brewCask: "Brew"
        case .independent: "独立"
        case .system: "系统"
        default: filter.rawValue
        }
    }

    // MARK: - Right Spacious Categorized File & Cache Cleaner

    private var rightFileCleanerPanel: some View {
        let shape = RoundedRectangle(cornerRadius: 24, style: .continuous)
        return VStack(spacing: 0) {
            panelHeader
                .padding(.horizontal, 20)
                .padding(.top, 16)
                .padding(.bottom, 12)

            StorageCompositionBar(
                segments: [
                    .init(id: "bin", label: "本体", bytes: breakdown?.binaryBytes ?? (target.diskBytes ?? 0), color: Theme.primaryButton),
                    .init(id: "data", label: "用户数据", bytes: breakdown?.userDataBytes ?? 0, color: Theme.storeIndigo),
                    .init(id: "cache", label: "缓存与日志", bytes: breakdown?.cacheBytes ?? 0, color: Theme.safeEmerald),
                ],
                showLegend: true
            )
            .padding(.horizontal, 20)
            .padding(.bottom, 12)

            presetToolbar
                .padding(.horizontal, 20)
                .padding(.bottom, 12)

            MacRule()

            if isLoading && artifacts.isEmpty {
                VStack(spacing: 10) {
                    ProgressView()
                    Text("正在深度扫描 \(target.name) 的关联用户目录、容器与缓存…")
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.detail)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                OhMyMacScrollView(trailingInset: 2) {
                    VStack(alignment: .leading, spacing: 12) {
                        if let restricted = breakdown?.restrictedDirCount, restricted > 0 {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.shield")
                                    .foregroundStyle(Theme.brewAmber)
                                Text("扫描中跳过了 \(restricted) 个受 macOS 隐私权限保护的目录；授予「完全磁盘访问权限」可获取完整统计。")
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(Theme.detail)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Theme.brewAmber.opacity(0.09), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                        }

                        artifactGroupSection(
                            title: "缓存与日志",
                            badge: "安全可清理",
                            badgeTint: Theme.safeEmerald,
                            subtitle: nil,
                            items: artifacts.filter { $0.category.isSafeCache && $0.confidence == .exact }
                        )

                        artifactGroupSection(
                            title: "用户数据与容器",
                            badge: nil,
                            badgeTint: Theme.detail,
                            subtitle: "包含应用配置、登录态与本地数据",
                            items: artifacts.filter {
                                [.userData, .preferences, .container, .groupContainer].contains($0.category)
                                    && $0.confidence == .exact
                            }
                        )

                        artifactGroupSection(
                            title: "后台服务与辅助项",
                            badge: nil,
                            badgeTint: Theme.detail,
                            subtitle: nil,
                            items: artifacts.filter {
                                [.launchAgent, .privilegedHelper].contains($0.category)
                                    && $0.confidence == .exact
                            }
                        )

                        artifactGroupSection(
                            title: "启发式疑似关联",
                            badge: "默认不勾选",
                            badgeTint: Theme.brewAmber,
                            subtitle: "仅按名称推断，请人工确认路径后再勾选",
                            items: artifacts.filter { $0.confidence == .heuristic }
                        )

                        artifactGroupSection(
                            title: "应用程序本体",
                            badge: target.isProtected ? "系统保护只读" : nil,
                            badgeTint: Theme.detail,
                            subtitle: nil,
                            items: artifacts.filter { $0.category == .appBinary }
                        )
                    }
                    .padding(18)
                }
            }

            MacRule()
            stickyFooter
                .padding(.horizontal, 20)
                .padding(.vertical, 12)
        }
        .background {
            ZStack {
                shape.fill(.thinMaterial)
                shape.fill(Theme.soft.opacity(scheme == .dark ? 0.72 : 0.78))
            }
        }
        .clipShape(shape)
        .overlay(shape.strokeBorder(Theme.edge, lineWidth: 0.8))
    }

    private var panelHeader: some View {
        HStack(spacing: 12) {
            SoftwareIcon(item: target, size: 44)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(target.name)
                        .font(.system(size: 17, weight: .semibold))
                        .lineLimit(1)

                    HStack(spacing: 3) {
                        Button("概览") { store.closeDeepFileCleaner() }
                            .buttonStyle(.plain)
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(Theme.detail)
                            .padding(.horizontal, 8)
                            .frame(height: 22)

                        Text("关联文件与缓存 (\(artifacts.count))")
                            .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
                            .foregroundStyle(Theme.accentBlue)
                            .padding(.horizontal, 9)
                            .frame(height: 22)
                            .background(Theme.selection, in: Capsule())
                    }
                    .padding(2)
                    .background(Theme.field, in: Capsule())
                }

                Text("v\(target.version ?? "未知") · \(target.sourceTitle)" + (target.bundleID.map { " · \($0)" } ?? ""))
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.detail)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 8)
            Text(formatBytes(breakdown?.totalBytes ?? (target.diskBytes ?? 0)))
                .font(.system(size: 16, weight: .semibold, design: .rounded).monospacedDigit())

            MacIconButton("返回总览", symbol: "xmark", style: .close) {
                store.closeDeepFileCleaner()
            }
        }
    }

    private var presetToolbar: some View {
        let cacheSum = artifacts.filter { $0.safeToClean && $0.confidence == .exact }
            .reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }
        let resetSum = artifacts.filter { $0.category != .appBinary && $0.confidence == .exact && $0.isSelectableForRemoval }
            .reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }
        let fullSum = artifacts.filter { $0.confidence == .exact && $0.isSelectableForRemoval }
            .reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }

        return HStack(spacing: 8) {
            presetButton(.cachesOnly, title: "仅选缓存 (\(formatBytes(cacheSum)))", tint: Theme.primaryButton, enabled: cacheSum > 0)
            presetButton(.resetApp, title: "重置应用 (\(formatBytes(resetSum)))", tint: Theme.accentBlue, enabled: resetSum > 0)
            if !target.isProtected {
                presetButton(.fullUninstall, title: "彻底卸载 (\(formatBytes(fullSum)))", tint: Theme.dangerCoral, enabled: fullSum > 0)
            }
            Spacer()
            Button(selectedArtifactIDs.isEmpty ? "全选精确项" : "取消全选") {
                if selectedArtifactIDs.isEmpty {
                    applyPreset(target.isProtected ? .resetApp : .fullUninstall)
                } else {
                    selectedArtifactIDs.removeAll()
                    activePreset = nil
                }
            }
            .buttonStyle(MacButtonStyle(.link))
            .font(.system(size: 12))
        }
    }

    private func presetButton(_ preset: CleanPreset, title: String, tint: Color, enabled: Bool) -> some View {
        let active = activePreset == preset
        return Button {
            applyPreset(preset)
        } label: {
            Text(title)
                .font(.system(size: 12, weight: .semibold).monospacedDigit())
                .foregroundStyle(active ? Color.white : (preset == .fullUninstall ? Theme.dangerCoral : Theme.ink))
                .padding(.horizontal, 12)
                .frame(height: 29)
                .background(
                    active
                        ? tint
                        : (preset == .fullUninstall ? Theme.dangerCoral.opacity(0.08) : Theme.paper.opacity(0.85)),
                    in: Capsule()
                )
                .overlay(
                    Capsule().strokeBorder(
                        active ? Color.clear : (preset == .fullUninstall ? Theme.dangerCoral.opacity(0.30) : Theme.edge),
                        lineWidth: 0.75
                    )
                )
        }
        .buttonStyle(.plain)
        .disabled(!enabled)
        .opacity(enabled ? 1 : 0.45)
    }

    @ViewBuilder
    private func artifactGroupSection(
        title: String,
        badge: String?,
        badgeTint: Color,
        subtitle: String?,
        items: [AssociatedArtifact]
    ) -> some View {
        if !items.isEmpty {
            let checkedCount = items.filter { selectedArtifactIDs.contains($0.id) }.count
            let groupBytes = items.reduce(0 as UInt64) { $0 &+ ($1.sizeBytes ?? 0) }

            MacGroup(cornerRadius: 15, horizontalPadding: 14) {
                HStack(spacing: 8) {
                    Text(title)
                        .font(.system(size: 13, weight: .semibold))
                    if let badge {
                        Text(badge)
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(badgeTint)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(badgeTint.opacity(0.12), in: Capsule())
                    }
                    if let subtitle {
                        Text(subtitle)
                            .font(.system(size: 11))
                            .foregroundStyle(Theme.detail)
                            .lineLimit(1)
                    }
                    Spacer()
                    Text("已选 \(checkedCount) / \(items.count) · \(formatBytes(groupBytes))")
                        .font(.system(size: 11.5).monospacedDigit())
                        .foregroundStyle(Theme.detail)
                }
                .padding(.vertical, 10)

                ForEach(items) { artifact in
                    MacRule()
                    artifactRow(artifact)
                }
            }
        }
    }

    private func artifactRow(_ artifact: AssociatedArtifact) -> some View {
        let checked = selectedArtifactIDs.contains(artifact.id)
        return HStack(spacing: 10) {
            Button {
                guard artifact.isSelectableForRemoval else { return }
                activePreset = nil
                if checked {
                    selectedArtifactIDs.remove(artifact.id)
                } else {
                    selectedArtifactIDs.insert(artifact.id)
                }
            } label: {
                Image(systemName: artifact.isSelectableForRemoval
                      ? (checked ? "checkmark.square.fill" : "square")
                      : "lock.fill")
                    .font(.system(size: artifact.isSelectableForRemoval ? 15 : 12))
                    .foregroundStyle(
                        !artifact.isSelectableForRemoval
                            ? Theme.detail.opacity(0.55)
                            : (checked ? Theme.primaryButton : Theme.detail)
                    )
                    .frame(width: 20)
            }
            .buttonStyle(.plain)
            .disabled(!artifact.isSelectableForRemoval)
            .accessibilityLabel("选择 \(artifact.displayName)")
            .accessibilityValue(checked ? "已选中" : "未选中")

            Image(systemName: artifact.category.systemImage)
                .font(.system(size: 13))
                .foregroundStyle(Theme.detail)
                .frame(width: 18)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(artifact.displayName)
                        .font(.system(size: 12.5, weight: .medium))
                        .lineLimit(1)
                    Text(artifact.confidence.displayName)
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(artifact.confidence == .exact ? Theme.detail : Theme.brewAmber)
                        .padding(.horizontal, 5.5)
                        .padding(.vertical, 1.5)
                        .background(
                            (artifact.confidence == .exact ? Theme.field : Theme.brewAmber.opacity(0.14)),
                            in: Capsule()
                        )
                    if artifact.requiresAdmin {
                        Label("需管理员权限", systemImage: "lock")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(Theme.brewAmber)
                    }
                }
                Text(artifact.shortDisplayPath)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(Theme.detail)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(artifact.path)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            Text(artifact.sizeBytes.map(formatBytes) ?? "受限")
                .font(.system(size: 12, weight: .medium).monospacedDigit())
                .foregroundStyle(artifact.sizeBytes == nil ? Theme.brewAmber : Theme.ink)
                .fixedSize()

            MacIconButton("在 Finder 中显示", symbol: "folder", style: .quiet) {
                MacOSHostServices.revealInFinder(path: artifact.path)
            }
        }
        .padding(.vertical, 8)
    }

    private var stickyFooter: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("已选 \(selectedArtifacts.count) 项 · 预计释放 \(formatBytes(selectedBytes))")
                    .font(.system(size: 13, weight: .semibold).monospacedDigit())
                Text(includesBinary
                     ? "将把应用本体与所选关联项安全移入废纸篓，可恢复"
                     : "通过废纸篓安全移除，可恢复 · 保留应用本体")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.detail)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            Button("重置选择") {
                selectedArtifactIDs.removeAll()
                activePreset = nil
            }
            .buttonStyle(MacButtonStyle(.secondary))
            .disabled(selectedArtifactIDs.isEmpty)

            Button {
                let isReset = isDestructiveResetSelection
                let title = includesBinary
                    ? "彻底卸载 \(target.name)"
                    : (isReset ? "重置 \(target.name) 至初始状态" : "清理 \(target.name) 所选缓存")
                let subtitle = includesBinary
                    ? "包含应用本体与所选关联目录，均通过 macOS 废纸篓可撤销移除"
                    : (isReset
                       ? "保留应用本体，将配置、登录态与偏好移入废纸篓并刷新系统偏好缓存（cfprefsd）"
                       : "保留应用本体与个人配置，仅将安全缓存移入废纸篓")
                store.requestTrash(
                    artifacts: selectedArtifacts,
                    title: title,
                    subtitle: subtitle,
                    isDestructiveUninstall: includesBinary,
                    isDestructiveReset: isReset,
                    relatedApps: [target]
                )
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: includesBinary ? "trash" : (isDestructiveResetSelection ? "arrow.counterclockwise" : "sparkles"))
                    Text(includesBinary
                         ? "彻底卸载 (\(formatBytes(selectedBytes)))…"
                         : (isDestructiveResetSelection
                            ? "重置应用 (\(formatBytes(selectedBytes)))…"
                            : "清理所选 (\(formatBytes(selectedBytes)))…"))
                }
            }
            .buttonStyle(MacButtonStyle((includesBinary || isDestructiveResetSelection) ? .destructive : .primary))
            .disabled(selectedArtifacts.isEmpty)
        }
    }

    private func applyPreset(_ preset: CleanPreset) {
        activePreset = preset
        let selectable = artifacts.filter(\.isSelectableForRemoval)
        switch preset {
        case .cachesOnly:
            selectedArtifactIDs = Set(
                selectable
                    .filter { $0.safeToClean && $0.confidence == .exact }
                    .map(\.id)
            )
        case .resetApp:
            selectedArtifactIDs = Set(
                selectable
                    .filter { $0.category != .appBinary && $0.confidence == .exact }
                    .map(\.id)
            )
        case .fullUninstall:
            selectedArtifactIDs = Set(
                selectable
                    .filter { $0.confidence == .exact }
                    .map(\.id)
            )
        }
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }
}
