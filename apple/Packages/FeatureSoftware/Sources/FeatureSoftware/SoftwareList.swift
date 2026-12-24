import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension SoftwareItem {
    var sourceTitle: String {
        switch source {
        case .appStore: "App Store"
        case .appBundle: "独立安装"
        case .system: "系统自带"
        case .homebrewCask: "Brew Cask"
        case .homebrewFormula: "Formula"
        case .unknown: "未知"
        }
    }

    var sizeTitle: String {
        guard let diskBytes else { return "未知" }
        return ByteCountFormatter.string(fromByteCount: Int64(clamping: diskBytes), countStyle: .file)
    }

    var relativeLastUsedTitle: String {
        guard let date = lastUsedDate else { return "未知" }
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.unitsStyle = .short
        return formatter.localizedString(for: date, relativeTo: Date())
    }

    @MainActor func copyPath() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(installPath, forType: .string)
    }
}

struct SoftwareIcon: View {
    let item: SoftwareItem
    let size: CGFloat

    var body: some View {
        Group {
            if item.source == .homebrewFormula ||
                (item.source == .homebrewCask && !item.installPath.hasSuffix(".app")) {
                let formula = item.source == .homebrewFormula
                Image(systemName: formula ? "terminal" : "shippingbox")
                    .font(.system(size: size * 0.39, weight: .medium))
                    .foregroundStyle(.white)
                    .frame(width: size * 0.81, height: size * 0.81)
                    .background(
                        LinearGradient(colors: formula ? [.gray, .black] : [.indigo, .blue],
                                       startPoint: .topLeading, endPoint: .bottomTrailing),
                        in: RoundedRectangle(cornerRadius: size * 0.2, style: .continuous)
                    )
            } else {
                Image(nsImage: AppIconCache.shared.icon(forPath: item.installPath))
                    .resizable().interpolation(.high).scaledToFit()
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

struct SoftwareList: View {
    @Bindable var store: SoftwareStore
    let items: [SoftwareItem]
    let focused: FocusState<Bool>.Binding
    @Environment(\.macLayout) private var layout
    @Environment(\.controlActiveState) private var activeState

    var body: some View {
        GeometryReader { proxy in
            let focusID = store.focusedItemID.flatMap { id in items.contains(where: { $0.id == id }) ? id : nil } ?? items.first?.id
            let inset: CGFloat = layout.narrow ? 10 : 14
            let showStatusColumn = proxy.size.width >= 500
            let inner = proxy.size.width - 2 * inset
            let sourceWidth = max(84, min(110, inner * 0.17))
            let statusWidth = showStatusColumn ? max(112, min(142, inner * 0.22)) : 0
            let sizeWidth = max(78, min(96, inner * 0.14))

            VStack(spacing: 0) {
                HStack(spacing: 6) {
                    if store.isBatchSelectionMode {
                        Spacer().frame(width: 24)
                    }
                    sortButton("应用与版本", order: .nameAscending)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    sortButton("来源", order: .sourceThenName)
                        .frame(width: sourceWidth, alignment: .leading)
                    if showStatusColumn {
                        sortButton("版本状态", order: .updateFirst)
                            .frame(width: statusWidth, alignment: .leading)
                    }
                    sortButton("总占用", order: .sizeDescending)
                        .frame(width: sizeWidth, alignment: .trailing)
                }
                .padding(.horizontal, inset)
                .frame(height: 32)
                .overlay(alignment: .bottom) { MacRule() }
                .padding(.bottom, 4)

                ScrollViewReader { reader in
                    OhMyMacScrollView(trailingInset: 0) {
                        LazyVStack(spacing: 0) {
                            ForEach(items) { item in
                                SoftwareRow(
                                    item: item,
                                    selected: item.id == store.selectedItemID,
                                    isRunning: store.isRunning(item),
                                    updateStatus: store.updateStatus(for: item),
                                    totalBytes: store.totalBytes(for: item),
                                    cacheBytes: store.cacheBytesForApp(item.id),
                                    batchMode: store.isBatchSelectionMode,
                                    batchChecked: store.batchSelectedAppIDs.contains(item.id),
                                    showStatusColumn: showStatusColumn,
                                    sourceWidth: sourceWidth,
                                    statusWidth: statusWidth,
                                    sizeWidth: sizeWidth,
                                    inset: inset,
                                    onToggleBatch: {
                                        guard !item.isProtected else { return }
                                        if store.batchSelectedAppIDs.contains(item.id) {
                                            store.batchSelectedAppIDs.remove(item.id)
                                        } else {
                                            store.batchSelectedAppIDs.insert(item.id)
                                        }
                                    },
                                    onInspectFiles: { preset in store.openDeepFileCleaner(for: item, preset: preset) },
                                    select: {
                                        store.selectedItemID = store.selectedItemID == item.id ? nil : item.id
                                        if !layout.floatingInspector { focused.wrappedValue = true }
                                    }
                                )
                                .frame(height: layout.row)
                                .overlay {
                                    if activeState != .inactive && focused.wrappedValue && item.id == focusID &&
                                        !(layout.floatingInspector && store.selectedItemID != nil) {
                                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                                            .strokeBorder(Theme.accentBlue, lineWidth: 2)
                                            .allowsHitTesting(false)
                                    }
                                }
                                .id(item.id)
                            }
                        }
                    }
                    .focusable()
                    .focusEffectDisabled()
                    .focused(focused)
                    .accessibilityLabel("软件列表")
                    .onKeyPress(.upArrow) { move(-1, using: reader) }
                    .onKeyPress(.downArrow) { move(1, using: reader) }
                    .onChange(of: store.sortOrder) { scrollToFirst(using: reader) }
                    .onChange(of: store.selectedFilter) { scrollToFirst(using: reader) }
                    .onChange(of: store.searchText) { scrollToFirst(using: reader) }
                }
                footer
            }
        }
    }

    private func move(_ delta: Int, using reader: ScrollViewProxy) -> KeyPress.Result {
        guard let id = store.moveSelection(by: delta) else { return .ignored }
        reader.scrollTo(id)
        return .handled
    }

    private func scrollToFirst(using reader: ScrollViewProxy) {
        if let id = items.first?.id { reader.scrollTo(id, anchor: .top) }
    }

    private func sortButton(_ title: String, order: SoftwareSortOrder) -> some View {
        Button { store.sortOrder = order } label: {
            HStack(spacing: 4) {
                Text(title)
                if store.sortOrder == order {
                    Image(systemName: order == .sizeDescending ? "chevron.down" : "chevron.up")
                        .font(.system(size: 9, weight: .medium))
                }
            }
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
            .frame(minHeight: 28)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(order.rawValue)
        .accessibilityAddTraits(store.sortOrder == order ? .isSelected : [])
    }

    private var footer: some View {
        let totalDisk = ByteCountFormatter.string(
            fromByteCount: Int64(clamping: store.totalInventoryBytes),
            countStyle: .file
        )
        let cleanable = ByteCountFormatter.string(
            fromByteCount: Int64(clamping: store.totalCleanableCacheBytes),
            countStyle: .file
        )
        return HStack(spacing: 8) {
            if items.count == store.visibleUniverse.count {
                Text("共 \(items.count) 项 · 占用 \(totalDisk)" + (store.totalCleanableCacheBytes > 0 ? "（可清理 \(cleanable)）" : ""))
            } else {
                Text("显示 \(items.count) / \(store.visibleUniverse.count) 项")
            }
            Spacer(minLength: 0)
            if store.isScanning, let progress = store.progress {
                Text(progress.message).lineLimit(1).truncationMode(.middle).help(progress.message)
                ProgressView(value: progress.fractionCompleted)
                    .progressViewStyle(.linear).frame(width: 58)
                    .accessibilityLabel("扫描进度")
            } else {
                Text(store.sortOrder == .sizeDescending ? "按总占用降序" : store.sortOrder.rawValue)
            }
        }
        .font(.system(size: 12).monospacedDigit())
        .foregroundStyle(Theme.detail)
        .padding(.horizontal, 6)
        .frame(height: 33, alignment: .bottom)
        .overlay(alignment: .top) { MacRule() }
        .padding(.top, 6)
    }
}

private struct SoftwareRow: View {
    let item: SoftwareItem
    let selected: Bool
    let isRunning: Bool
    let updateStatus: SoftwareUpdateStatus
    let totalBytes: UInt64?
    let cacheBytes: UInt64?
    let batchMode: Bool
    let batchChecked: Bool
    let showStatusColumn: Bool
    let sourceWidth: CGFloat
    let statusWidth: CGFloat
    let sizeWidth: CGFloat
    let inset: CGFloat
    let onToggleBatch: () -> Void
    let onInspectFiles: (CleanerInitialPreset) -> Void
    let select: () -> Void

    @State private var hovered = false

    private var subtitleText: String {
        let ver = item.version ?? "版本未知"
        if let cache = cacheBytes, cache >= 1_000_000 {
            let formatted = ByteCountFormatter.string(fromByteCount: Int64(clamping: cache), countStyle: .file)
            return "\(ver) · 含 \(formatted) 缓存"
        }
        if item.source == .homebrewFormula {
            return "\(ver) · \(item.isTransitiveFormulaDependency ? "传递依赖" : "CLI 工具")"
        }
        return ver
    }

    private var sizeLabel: String {
        guard let bytes = totalBytes else { return "未知" }
        return ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }

    var body: some View {
        Button(action: batchMode ? onToggleBatch : select) {
            HStack(spacing: 6) {
                if batchMode {
                    Image(systemName: batchChecked ? "checkmark.square.fill" : "square")
                        .font(.system(size: 15))
                        .foregroundStyle(item.isProtected ? Theme.detail.opacity(0.35) : (batchChecked ? Theme.primaryButton : Theme.detail))
                        .frame(width: 22)
                }

                HStack(spacing: 10) {
                    ZStack(alignment: .bottomTrailing) {
                        SoftwareIcon(item: item, size: 42).padding(.leading, -4)
                        if isRunning {
                            Circle()
                                .fill(Theme.safeEmerald)
                                .frame(width: 9, height: 9)
                                .overlay(Circle().stroke(Theme.panel, lineWidth: 1.5))
                                .help("应用正在运行")
                        }
                    }

                    VStack(alignment: .leading, spacing: 2.5) {
                        TruncatedTooltipText(item.name, font: .system(size: 13.5, weight: .medium), color: Theme.ink)
                        TruncatedTooltipText(subtitleText, font: .system(size: 11.5), color: Theme.detail)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                HStack(spacing: 5) {
                    Text(item.sourceTitle)
                    if item.isProtected {
                        Image(systemName: "lock")
                            .font(.system(size: 10.5, weight: .medium))
                            .accessibilityLabel("受系统保护")
                    }
                }
                .font(.system(size: 12.5))
                .foregroundStyle(Theme.detail)
                .frame(width: sourceWidth, alignment: .leading)

                if showStatusColumn {
                    UpdateStatusPill(status: updateStatus)
                        .frame(width: statusWidth, alignment: .leading)
                }

                Text(sizeLabel)
                    .font(.system(size: 12.5, weight: .medium))
                    .monospacedDigit()
                    .frame(width: sizeWidth, alignment: .trailing)
            }
            .lineLimit(1)
            .padding(.horizontal, inset)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(selected ? Theme.selection : (hovered ? Theme.field : .clear),
                        in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityHint("显示软件详情")
        .help(item.installPath)
        .overlay(alignment: .bottom) {
            if !selected && !hovered { MacRule().padding(.leading, inset + 48).padding(.trailing, inset) }
        }
        .onHover { hovered = $0 }
        .contextMenu {
            Button("查看关联文件与缓存", systemImage: "folder.badge.minus") {
                onInspectFiles(.cachesOnly)
            }
            if !item.isProtected {
                Button("重置应用…", systemImage: "arrow.counterclockwise") {
                    onInspectFiles(.resetApp)
                }
                Button("彻底卸载…", systemImage: "trash", role: .destructive) {
                    onInspectFiles(.fullUninstall)
                }
            }
            Divider()
            Button("在 Finder 中显示", systemImage: "folder") {
                MacOSHostServices.revealInFinder(path: item.installPath)
            }
            Button("复制安装路径", systemImage: "doc.on.doc") {
                item.copyPath()
            }
        }
    }
}

struct UpdateStatusPill: View {
    let status: SoftwareUpdateStatus

    var body: some View {
        switch status {
        case .updateAvailable(let latest, _, _, _, _, _):
            HStack(spacing: 3) {
                Text("可更新 → \(latest)")
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .font(.system(size: 11, weight: .semibold).monospacedDigit())
            .foregroundStyle(Color.white)
            .padding(.horizontal, 8)
            .frame(height: 22)
            .background(Theme.primaryButton, in: Capsule())
            .help("发现新版本 \(latest)")

        case .upToDate(_, _, let note, let adoptable):
            HStack(spacing: 3) {
                Image(systemName: "checkmark")
                    .font(.system(size: 9.5, weight: .bold))
                Text(adoptable != nil ? "最新·可纳管" : "已是最新")
            }
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(Theme.safeEmerald)
            .padding(.horizontal, 8)
            .frame(height: 22)
            .background(Theme.safeEmerald.opacity(0.12), in: Capsule())
            .help(note ?? (adoptable.map { "已是最新版本，可无痛纳管至 Homebrew Cask (\($0))" } ?? "已是最新版本"))

        case .pinned(let latest, _, let token, _):
            HStack(spacing: 3) {
                Image(systemName: "pin.fill")
                    .font(.system(size: 9))
                Text("已锁定")
            }
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(Theme.brewAmber)
            .padding(.horizontal, 8)
            .frame(height: 22)
            .background(Theme.brewAmber.opacity(0.13), in: Capsule())
            .help(latest.map { "已通过 brew pin 锁定 \(token)（上游最新 \($0)）" } ?? "已锁定版本 \(token)")

        case .ignored(_, _, let rule):
            HStack(spacing: 3) {
                Image(systemName: "bell.slash")
                    .font(.system(size: 9))
                Text("已忽略")
            }
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(Theme.detail)
            .padding(.horizontal, 8)
            .frame(height: 22)
            .background(Theme.field, in: Capsule())
            .help(rule.displaySummary)

        case .systemManaged:
            Text("随系统更新")
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(Theme.detail)
                .padding(.horizontal, 8)
                .frame(height: 22)
                .background(Theme.field, in: Capsule())

        case .checking:
            HStack(spacing: 4) {
                ProgressView().controlSize(.mini)
                Text("检查中")
                    .font(.system(size: 11))
                    .foregroundStyle(Theme.detail)
            }

        case .unsupported(let reason):
            Text("暂无法检测")
                .font(.system(size: 11))
                .foregroundStyle(Theme.detail.opacity(0.8))
                .help(reason)

        case .unchecked:
            Text("—")
                .font(.system(size: 11))
                .foregroundStyle(Theme.detail.opacity(0.6))
        }
    }
}
