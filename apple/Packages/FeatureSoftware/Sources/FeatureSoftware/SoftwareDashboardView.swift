import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

public struct SoftwareDashboardView: View {
    @Bindable private var store: SoftwareStore
    @Environment(\.colorScheme) private var colorScheme

    public init(store: SoftwareStore) {
        self.store = store
    }

    public var body: some View {
        VStack(spacing: 0) {
            unifiedHeader

            GeometryReader { proxy in
                let availableWidth = proxy.size.width
                let dockInspectorSideBySide = availableWidth >= 820
                let mainColumnWidth = (dockInspectorSideBySide && store.selectedItem != nil)
                    ? max(availableWidth - OhMyMacTheme.inspectorWidth - 50, 360)
                    : max(availableWidth - 36, 360)

                ZStack(alignment: .trailing) {
                    HStack(alignment: .top, spacing: 6) {
                        mainColumn(
                            columnWidth: mainColumnWidth,
                            hasDockedInspector: dockInspectorSideBySide && store.selectedItem != nil
                        )
                        .frame(maxWidth: .infinity, maxHeight: .infinity)

                        if dockInspectorSideBySide, let item = store.selectedItem {
                            SoftwareInspectorCard(item: item, isFloatingOverlay: false) {
                                withAnimation(.snappy(duration: 0.22)) {
                                    store.selectedItemID = nil
                                }
                            }
                            .frame(width: OhMyMacTheme.inspectorWidth)
                            .padding(.top, 2)
                            .padding(.trailing, 18)
                            .padding(.bottom, 16)
                            .transition(.move(edge: .trailing).combined(with: .opacity))
                        }
                    }

                    // On narrower windows (e.g. 920×600), float the Inspector as a frosted glass drawer
                    // with an elevated backdrop so the scene cards stay spacious and text never bleeds through.
                    if !dockInspectorSideBySide, let item = store.selectedItem {
                        Color.black.opacity(colorScheme == .dark ? 0.34 : 0.16)
                            .ignoresSafeArea()
                            .onTapGesture {
                                withAnimation(.snappy(duration: 0.22)) {
                                    store.selectedItemID = nil
                                }
                            }
                            .transition(.opacity)

                        SoftwareInspectorCard(item: item, isFloatingOverlay: true) {
                            withAnimation(.snappy(duration: 0.22)) {
                                store.selectedItemID = nil
                            }
                        }
                        .frame(width: OhMyMacTheme.inspectorWidth)
                        .padding(.top, 2)
                        .padding(.trailing, 18)
                        .padding(.bottom, 16)
                        .transition(.move(edge: .trailing).combined(with: .opacity))
                    }
                }
                .animation(.snappy(duration: 0.22), value: store.selectedItemID != nil)
            }
        }
        .task {
            if store.autoRefreshOnAppear && store.items.isEmpty && !store.isScanning {
                await store.refresh()
            }
        }
    }

    // MARK: - Unified Borderless Header (Fixed Height = Zero Jitter on Refresh)

    private var unifiedHeader: some View {
        HStack(spacing: 10) {
            HStack(spacing: 10) {
                Text("软件总览")
                    .font(.system(size: 19, weight: .semibold, design: .rounded))
                    .lineLimit(1)
                    .fixedSize()

                FixedStatusPill(mode: headerStatusMode)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 8) {
                GlassSearchField(text: $store.searchText, prompt: "搜索名称、Bundle ID、路径")
                    .frame(minWidth: 150, idealWidth: 210, maxWidth: 225)

                GlassBubbleMenu(store.sortOrder.rawValue, systemImage: "arrow.up.arrow.down", tooltip: "排序与视图选项") {
                    Section("排序方式") {
                        ForEach(SoftwareSortOrder.allCases) { order in
                            Button {
                                store.sortOrder = order
                            } label: {
                                if store.sortOrder == order {
                                    Label(order.rawValue, systemImage: "checkmark")
                                } else {
                                    Text(order.rawValue)
                                }
                            }
                        }
                    }
                    Divider()
                    Button("重置筛选条件") {
                        store.clearFilters()
                    }
                    .disabled(store.searchText.isEmpty && store.selectedFilter == .all)
                }

                // Fixed width guarantees zero horizontal shift when toggling idle <-> scanning.
                GlassBubbleButton(
                    store.isScanning ? "扫描中" : "刷新",
                    systemImage: "arrow.clockwise",
                    tooltip: store.isScanning ? "Rust 引擎正在并行扫描" : "重新扫描本机已安装软件",
                    tint: OhMyMacTheme.accentBlue,
                    isProminent: store.isScanning,
                    isSpinning: store.isScanning,
                    isDisabled: store.isScanning,
                    fixedWidth: 88
                ) {
                    Task { await store.refresh() }
                }
            }
        }
        .padding(.horizontal, 18)
        .frame(height: OhMyMacTheme.headerHeight)
    }

    private var headerStatusMode: FixedStatusPill.Mode {
        if store.isScanning {
            let fraction = store.progress?.fractionCompleted ?? 0.15
            let message = store.progress?.message ?? "正在扫描已安装软件..."
            return .busy(message: message, fraction: fraction)
        }
        if let error = store.lastError {
            return .error(message: error)
        }
        if store.items.isEmpty {
            return .idle(text: "暂无软件记录", tint: .secondary)
        }
        return .idle(text: "已同步 · \(store.items.count) 项", tint: OhMyMacTheme.safeEmerald)
    }

    // MARK: - Main Scrollable Column

    private func mainColumn(columnWidth: CGFloat, hasDockedInspector: Bool) -> some View {
        let cardColumns = columnWidth >= 560 ? 4 : 2
        let useCompactSegments = columnWidth < 600

        return OhMyMacScrollView(trailingInset: 4) {
            VStack(alignment: .leading, spacing: 14) {
                sceneMetricCards(columns: cardColumns)
                filterToolbar(compact: useCompactSegments)
                softwareListSection
            }
            .padding(.leading, 18)
            .padding(.trailing, hasDockedInspector ? 12 : 18)
            .padding(.top, 2)
            .padding(.bottom, 18)
        }
    }

    // MARK: - Surge-Style Overview Scene Cards ("场景卡")

    private func sceneMetricCards(columns: Int) -> some View {
        LazyVGrid(
            columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: columns),
            spacing: 10
        ) {
            SceneMetricCard(
                title: "全部软件",
                value: "\(store.items.count)",
                subtitle: store.items.isEmpty ? "暂无数据" : "已纳管",
                systemImage: "square.grid.2x2.fill",
                tint: OhMyMacTheme.accentBlue,
                isSelected: store.selectedFilter == .all,
                isDimmed: store.items.isEmpty
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    store.selectedFilter = .all
                }
            }

            SceneMetricCard(
                title: "应用程序",
                value: "\(store.appCount)",
                subtitle: store.appStoreCount > 0 ? "含 \(store.appStoreCount) MAS" : (store.appCount == 0 ? "暂无应用" : ".app 包"),
                systemImage: "app.badge.fill",
                tint: OhMyMacTheme.storeIndigo,
                isSelected: store.selectedFilter == .apps,
                isDimmed: store.appCount == 0
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    store.selectedFilter = .apps
                }
            }

            SceneMetricCard(
                title: "Formula",
                value: "\(store.formulaCount)",
                subtitle: store.formulaCount == 0 ? "未检测到" : "Homebrew",
                systemImage: "terminal.fill",
                tint: OhMyMacTheme.brewAmber,
                isSelected: store.selectedFilter == .brewFormula,
                isDimmed: store.formulaCount == 0
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    store.selectedFilter = .brewFormula
                }
            }

            SceneMetricCard(
                title: "Brew Cask",
                value: "\(store.caskCount)",
                subtitle: store.caskCount == 0 ? "未检测到" : "Caskroom",
                systemImage: "shippingbox.fill",
                tint: OhMyMacTheme.caskViolet,
                isSelected: store.selectedFilter == .brewCask,
                isDimmed: store.caskCount == 0
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    store.selectedFilter = .brewCask
                }
            }
        }
    }

    // MARK: - Floating Glass Filter Bar

    private func filterToolbar(compact: Bool) -> some View {
        HStack(spacing: 10) {
            ScrollView(.horizontal, showsIndicators: false) {
                GlassSegmentedBar(
                    selection: $store.selectedFilter,
                    options: SoftwareFilter.allCases,
                    compact: compact,
                    title: { $0.rawValue },
                    icon: { $0.systemImage }
                )
            }
            .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 8)

            Text("显示 \(store.filteredItems.count) / \(store.items.count) 项")
                .font(.system(size: 11.5, weight: .medium))
                .monospacedDigit()
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .fixedSize()
        }
    }

    // MARK: - Software List Card / Empty States

    @ViewBuilder
    private var softwareListSection: some View {
        if store.items.isEmpty && !store.isScanning {
            GlassEmptyStateCard(
                title: "尚未发现已安装软件",
                subtitle: "点击下方按钮让 Rust 引擎高速扫描 /Applications 与 Homebrew 目录，也可稍后接入更多包管理源。",
                systemImage: "sparkles.rectangle.stack",
                tint: OhMyMacTheme.accentBlue,
                actionTitle: "立即扫描",
                actionIcon: "arrow.clockwise"
            ) {
                Task { await store.refresh() }
            }
        } else if store.filteredItems.isEmpty && !store.isScanning {
            GlassEmptyStateCard(
                title: "当前筛选下暂无匹配软件",
                subtitle: store.searchText.isEmpty
                    ? "该来源分类下暂无记录，可切换到“全部”查看其余软件。"
                    : "未找到包含“\(store.searchText)”的软件名称、路径或 Bundle ID。",
                systemImage: "magnifyingglass",
                tint: OhMyMacTheme.storeIndigo,
                actionTitle: "清除筛选",
                actionIcon: "line.3.horizontal.decrease.circle"
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    store.clearFilters()
                }
            }
        } else {
            GlassSurfaceCard(padding: 6, cornerRadius: OhMyMacTheme.cardCornerRadius) {
                LazyVStack(spacing: 2) {
                    ForEach(store.filteredItems) { item in
                        SoftwareRowView(
                            item: item,
                            isSelected: store.selectedItemID == item.id
                        ) {
                            withAnimation(.snappy(duration: 0.2)) {
                                if store.selectedItemID == item.id {
                                    store.selectedItemID = nil
                                } else {
                                    store.selectedItemID = item.id
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// MARK: - Software Row (Overflow-Safe & Tooltip-Backed)

private struct SoftwareRowView: View {
    let item: SoftwareItem
    let isSelected: Bool
    let onSelect: () -> Void

    @State private var isHovered = false
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        HStack(spacing: 11) {
            Image(nsImage: AppIconCache.shared.icon(forPath: item.installPath))
                .resizable()
                .interpolation(.high)
                .frame(width: 30, height: 30)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))

            VStack(alignment: .leading, spacing: 2.5) {
                HStack(spacing: 6) {
                    TruncatedTooltipText(
                        item.name,
                        font: .system(size: 13.5, weight: .medium),
                        color: .primary,
                        truncationMode: .tail
                    )
                    .frame(minWidth: 80, alignment: .leading)
                    .layoutPriority(0.8)

                    if let version = item.version, !version.isEmpty {
                        TruncatedTooltipText(
                            version,
                            font: .system(size: 10.5, weight: .medium, design: .monospaced),
                            color: .secondary,
                            truncationMode: .tail
                        )
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(Color.primary.opacity(0.06), in: Capsule())
                        .frame(minWidth: 42, maxWidth: 102, alignment: .leading)
                        .layoutPriority(1.0)
                    }

                    if item.isProtected {
                        Image(systemName: "lock.shield.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .fixedSize()
                            .help("受 macOS 系统保护（只读）")
                    }
                }

                TruncatedTooltipText(
                    item.installPath,
                    font: .system(size: 11.5),
                    color: .secondary,
                    truncationMode: .middle
                )
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 8) {
                if let diskBytes = item.diskBytes {
                    Text(ByteCountFormatter.string(fromByteCount: Int64(diskBytes), countStyle: .file))
                        .font(.system(size: 11.5, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize()
                }

                StatusBadge(
                    shortSourceLabel(for: item.source),
                    systemImage: item.source.systemImage,
                    tint: sourceTint(for: item.source),
                    maxWidth: 116
                )
                .help(item.source.displayName)
                .fixedSize()

                Button {
                    MacOSHostServices.revealInFinder(path: item.installPath)
                } label: {
                    Image(systemName: "folder")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                        .background(
                            Color.primary.opacity(isHovered ? 0.08 : 0.001),
                            in: Circle()
                        )
                }
                .buttonStyle(.plain)
                .help("在 Finder 中显示")
                .opacity(isHovered || isSelected ? 1.0 : 0.5)
            }
            .fixedSize()
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background {
            let shape = RoundedRectangle(cornerRadius: OhMyMacTheme.rowCornerRadius, style: .continuous)
            if isSelected {
                shape
                    .fill(OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.24 : 0.14))
                    .overlay {
                        shape.strokeBorder(OhMyMacTheme.accentBlue.opacity(0.42), lineWidth: 0.75)
                    }
            } else if isHovered {
                shape.fill(Color.primary.opacity(colorScheme == .dark ? 0.065 : 0.045))
            }
        }
        .contentShape(RoundedRectangle(cornerRadius: OhMyMacTheme.rowCornerRadius, style: .continuous))
        .onTapGesture(perform: onSelect)
        .onHover { hovering in
            withAnimation(.easeOut(duration: 0.12)) {
                isHovered = hovering
            }
        }
        .contextMenu {
            Button("在 Finder 中显示") {
                MacOSHostServices.revealInFinder(path: item.installPath)
            }
            Button("复制安装路径") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(item.installPath, forType: .string)
            }
        }
    }

    private func shortSourceLabel(for source: InstallSource) -> String {
        switch source {
        case .appBundle: "App"
        case .appStore: "App Store"
        case .homebrewCask: "Brew Cask"
        case .homebrewFormula: "Formula"
        case .system: "System"
        case .unknown: "Unknown"
        }
    }

    private func sourceTint(for source: InstallSource) -> Color {
        switch source {
        case .appBundle: OhMyMacTheme.accentBlue
        case .appStore: OhMyMacTheme.storeIndigo
        case .homebrewCask: OhMyMacTheme.caskViolet
        case .homebrewFormula: OhMyMacTheme.brewAmber
        case .system: .secondary
        case .unknown: .gray
        }
    }
}

// MARK: - In-Canvas Floating Glass Inspector (Zero NSWindow Resize Jitter)

private struct SoftwareInspectorCard: View {
    let item: SoftwareItem
    let isFloatingOverlay: Bool
    let onClose: () -> Void

    var body: some View {
        GlassSurfaceCard(padding: 16, cornerRadius: 18, elevatedBackdrop: isFloatingOverlay) {
            OhMyMacScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    HStack(alignment: .top, spacing: 10) {
                        Image(nsImage: AppIconCache.shared.icon(forPath: item.installPath))
                            .resizable()
                            .interpolation(.high)
                            .frame(width: 44, height: 44)
                            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.name)
                                .font(.system(size: 15, weight: .semibold))
                                .lineLimit(2)
                                .truncationMode(.tail)
                                .help(item.name)

                            StatusBadge(
                                item.source.displayName,
                                systemImage: item.source.systemImage,
                                tint: OhMyMacTheme.accentBlue,
                                maxWidth: 168
                            )
                        }
                        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

                        GlassBubbleButton(
                            systemImage: "xmark",
                            tooltip: "关闭详情面板",
                            fixedWidth: 28,
                            action: onClose
                        )
                    }

                    VStack(spacing: 8) {
                        inspectorRow(label: "版本", value: item.version ?? "待 M1 Info.plist 解析")
                        inspectorRow(label: "架构", value: item.architecture.displayName)
                        inspectorRow(
                            label: "占用空间",
                            value: item.diskBytes.map {
                                ByteCountFormatter.string(fromByteCount: Int64($0), countStyle: .file)
                            } ?? "待 M1 APFS 统计"
                        )
                        inspectorRow(label: "Bundle ID", value: item.bundleID ?? "无 / 待 M1 解析")
                        inspectorRow(label: "安全策略", value: item.isProtected ? "受系统保护（只读）" : "允许安全移入废纸篓")
                    }
                    .padding(12)
                    .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                    VStack(alignment: .leading, spacing: 5) {
                        Text("安装路径")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(.secondary)

                        Text(item.installPath)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(.primary)
                            .lineLimit(3)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                            .help(item.installPath)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }

                    HStack(spacing: 8) {
                        GlassBubbleButton(
                            "在 Finder 显示",
                            systemImage: "folder",
                            tint: OhMyMacTheme.accentBlue,
                            isProminent: true
                        ) {
                            MacOSHostServices.revealInFinder(path: item.installPath)
                        }

                        GlassBubbleButton(
                            "复制路径",
                            systemImage: "doc.on.doc",
                            tooltip: "复制完整安装路径"
                        ) {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(item.installPath, forType: .string)
                        }
                    }
                }
            }
        }
    }

    private func inspectorRow(label: String, value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .fixedSize()
            Spacer(minLength: 8)
            TruncatedTooltipText(
                value,
                font: .system(size: 12, weight: .medium),
                color: .primary,
                truncationMode: .middle
            )
            .multilineTextAlignment(.trailing)
        }
    }
}
