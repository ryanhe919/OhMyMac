import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

public struct DeepCleanupDashboardView: View {
    @Bindable private var store: CleanupStore
    @Environment(\.colorScheme) private var colorScheme
    @State private var isShowingSettings = false
    @State private var isShowingConfirmSheet = false

    public init(store: CleanupStore) {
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
                            CleanupInspectorCard(
                                item: item,
                                siblings: store.siblings(for: item),
                                selectedIDs: store.selectedIDs,
                                isFloatingOverlay: false,
                                onSelectSibling: { siblingID in
                                    withAnimation(.snappy(duration: 0.2)) {
                                        store.selectedItemID = siblingID
                                    }
                                },
                                onToggleCheck: {
                                    store.toggleSelection(for: item)
                                },
                                onIgnore: {
                                    withAnimation(.snappy(duration: 0.2)) {
                                        store.ignoreItem(item)
                                    }
                                },
                                onClose: {
                                    withAnimation(.snappy(duration: 0.22)) {
                                        store.selectedItemID = nil
                                    }
                                }
                            )
                            .frame(width: OhMyMacTheme.inspectorWidth)
                            .padding(.top, 2)
                            .padding(.trailing, 18)
                            .padding(.bottom, 16)
                            .transition(.move(edge: .trailing).combined(with: .opacity))
                        }
                    }

                    if !dockInspectorSideBySide, let item = store.selectedItem {
                        Color.black.opacity(colorScheme == .dark ? 0.34 : 0.16)
                            .ignoresSafeArea()
                            .onTapGesture {
                                withAnimation(.snappy(duration: 0.22)) {
                                    store.selectedItemID = nil
                                }
                            }
                            .transition(.opacity)

                        CleanupInspectorCard(
                            item: item,
                            siblings: store.siblings(for: item),
                            selectedIDs: store.selectedIDs,
                            isFloatingOverlay: true,
                            onSelectSibling: { siblingID in
                                withAnimation(.snappy(duration: 0.2)) {
                                    store.selectedItemID = siblingID
                                }
                            },
                            onToggleCheck: {
                                store.toggleSelection(for: item)
                            },
                            onIgnore: {
                                withAnimation(.snappy(duration: 0.2)) {
                                    store.ignoreItem(item)
                                }
                            },
                            onClose: {
                                withAnimation(.snappy(duration: 0.22)) {
                                    store.selectedItemID = nil
                                }
                            }
                        )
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
        .sheet(isPresented: $isShowingSettings) {
            CleanupSettingsSheet(
                initialConfig: store.config,
                onSave: { updated in
                    store.saveConfig(updated)
                    isShowingSettings = false
                },
                onReset: {
                    store.resetDefaultConfig()
                },
                onCancel: {
                    isShowingSettings = false
                }
            )
            .frame(width: 740, height: 620)
        }
        .sheet(isPresented: $isShowingConfirmSheet) {
            CleanupConfirmSheet(
                store: store,
                onClose: {
                    isShowingConfirmSheet = false
                }
            )
            .frame(width: 620, height: 520)
        }
    }

    // MARK: - Unified Borderless Header (Fixed 56pt Height = Zero Jitter)

    private var unifiedHeader: some View {
        HStack(spacing: 10) {
            HStack(spacing: 10) {
                Text("深度清理")
                    .font(.system(size: 19, weight: .semibold, design: .rounded))
                    .lineLimit(1)
                    .fixedSize()

                FixedStatusPill(mode: headerStatusMode)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 8) {
                GlassSearchField(text: $store.searchText, prompt: "搜索项目、路径、镜像")
                    .frame(minWidth: 140, idealWidth: 195, maxWidth: 215)

                GlassBubbleMenu(store.sortOrder.rawValue, systemImage: "arrow.up.arrow.down", tooltip: "排序与显示选项") {
                    Section("排序方式") {
                        ForEach(CleanupSortOrder.allCases) { order in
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
                    Toggle("显示运行中保护与只读提示", isOn: $store.showProtectedAndAdvisory)
                    Button("重置筛选条件") {
                        store.clearFilters()
                    }
                    .disabled(store.searchText.isEmpty && store.selectedFilter == .all && store.showProtectedAndAdvisory)
                }

                GlassBubbleButton(
                    systemImage: "slider.horizontal.3",
                    tooltip: "配置扫描目录、休眠天数与忽略名单",
                    fixedWidth: 32
                ) {
                    isShowingSettings = true
                }

                GlassBubbleButton(
                    store.isScanning ? "扫描中" : "扫描",
                    systemImage: "arrow.clockwise",
                    tooltip: store.isScanning ? "Rust 引擎正在并行深度扫描" : "运行深度清理扫描（只读，不自动删除）",
                    tint: OhMyMacTheme.accentBlue,
                    isProminent: store.report == nil || store.isScanning,
                    isSpinning: store.isScanning,
                    isDisabled: store.isScanning || store.isExecutingCleanup,
                    fixedWidth: 88
                ) {
                    Task { await store.scan() }
                }

                GlassBubbleButton(
                    store.selectedCount > 0 ? "清理 \(store.selectedCount)" : "清理",
                    systemImage: "trash",
                    tooltip: store.selectedCount > 0
                        ? "确认清理已选 \(store.selectedCount) 项（预计释放 \(formatBytes(store.selectedBytes))）"
                        : "请先勾选需要清理的条目",
                    tint: OhMyMacTheme.dangerCoral,
                    isProminent: store.selectedCount > 0,
                    isDisabled: store.selectedCount == 0 || store.isScanning || store.isExecutingCleanup,
                    fixedWidth: 86
                ) {
                    isShowingConfirmSheet = true
                }
            }
        }
        .padding(.horizontal, 18)
        .frame(height: OhMyMacTheme.headerHeight)
    }

    private var headerStatusMode: FixedStatusPill.Mode {
        if store.isScanning {
            let fraction = store.progress?.fractionCompleted ?? 0.12
            let message = store.progress?.message ?? "正在深度扫描..."
            return .busy(message: message, fraction: fraction)
        }
        if store.isExecutingCleanup {
            return .busy(message: store.executionStatusText ?? "正在执行清理...", fraction: 0.65)
        }
        if let error = store.lastError {
            return .error(message: error)
        }
        guard let report = store.report else {
            return .idle(text: "就绪 · 10 项策略待扫描", tint: OhMyMacTheme.accentBlue)
        }
        if report.items.isEmpty {
            return .idle(text: "扫描完成 · 未发现冗余", tint: OhMyMacTheme.safeEmerald)
        }
        return .idle(
            text: "可释放 \(formatBytes(report.totalReclaimableBytes)) · \(report.items.count) 项",
            tint: OhMyMacTheme.safeEmerald
        )
    }

    // MARK: - Main Scrollable Column

    private func mainColumn(columnWidth: CGFloat, hasDockedInspector: Bool) -> some View {
        let cardColumns = columnWidth >= 700 ? 4 : 2
        let useCompactSegments = columnWidth < 640

        return OhMyMacScrollView(trailingInset: 4) {
            VStack(alignment: .leading, spacing: 14) {
                sceneMetricCards(columns: cardColumns)

                if let notice = store.selectionGuardNotice {
                    inlineBanner(
                        text: notice,
                        systemImage: "shield.lefthalf.filled",
                        tint: OhMyMacTheme.brewAmber
                    ) {
                        store.dismissGuardNotice()
                    }
                }

                if let execSummary = store.lastExecutionSummary {
                    inlineBanner(
                        text: "清理完成：成功 \(execSummary.succeededCount) 项（释放约 \(formatBytes(execSummary.freedBytes))）\(execSummary.failedCount > 0 ? "，失败 \(execSummary.failedCount) 项" : "")",
                        systemImage: execSummary.failedCount == 0 ? "checkmark.circle.fill" : "exclamationmark.triangle.fill",
                        tint: execSummary.failedCount == 0 ? OhMyMacTheme.safeEmerald : OhMyMacTheme.brewAmber
                    ) {
                        store.dismissExecutionSummary()
                    }
                }

                if store.report != nil {
                    filterAndBatchToolbar(compact: useCompactSegments)
                }

                cleanupListSection
            }
            .padding(.leading, 18)
            .padding(.trailing, hasDockedInspector ? 12 : 18)
            .padding(.top, 2)
            .padding(.bottom, 18)
        }
    }

    // MARK: - Surge-Style Scene Metric Cards

    private func sceneMetricCards(columns: Int) -> some View {
        let staleSummary = store.summary(for: .staleProjectArtifacts)
        let dupBytes = store.bytes(for: [.duplicateFiles, .oldInstallers])
        let dupCount = store.itemCount(for: [.duplicateFiles])
        let instCount = store.itemCount(for: [.oldInstallers])
        let infraCategories: [CleanupCategory] = [
            .dockerSlimming,
            .devToolCaches,
            .xcodeAppleDev,
            .aiModelsAndCaches,
            .orphanedAppLeftovers,
            .largeOldFiles,
            .systemAndAppCaches,
        ]
        let infraBytes = store.bytes(for: infraCategories)
        let dockerLabel: String = {
            guard let report = store.report else { return "7 类专项策略" }
            if let rt = report.dockerRuntime, report.dockerAvailable {
                return "Docker: \(rt)"
            }
            return "缓存/AI/Xcode"
        }()

        return LazyVGrid(
            columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: columns),
            spacing: 10
        ) {
            SceneMetricCard(
                title: "总可释放空间",
                value: store.report == nil ? "待扫描" : formatBytes(store.totalReclaimableBytes),
                subtitle: store.selectedCount > 0
                    ? "已选 \(formatBytes(store.selectedBytes))"
                    : "共 \(store.allItems.count) 条记录",
                systemImage: "sparkles",
                tint: OhMyMacTheme.accentBlue,
                isSelected: store.selectedFilter == .all,
                isDimmed: store.totalReclaimableBytes == 0
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    store.selectedFilter = .all
                }
            }

            SceneMetricCard(
                title: "休眠项目依赖",
                value: store.report == nil ? "—" : formatBytes(staleSummary?.reclaimableBytes ?? 0),
                subtitle: {
                    let count = staleSummary?.itemCount ?? 0
                    let prot = staleSummary?.protectedCount ?? 0
                    if prot > 0 { return "\(count) 项 · \(prot) 活跃保护" }
                    return count == 0 ? "阈值 \(store.config.staleProjectDays) 天" : "\(count) 个休眠产物"
                }(),
                systemImage: "folder.badge.gearshape",
                tint: OhMyMacTheme.storeIndigo,
                isSelected: store.selectedFilter == .category(.staleProjectArtifacts),
                isDimmed: (staleSummary?.itemCount ?? 0) == 0
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    store.selectedFilter = .category(.staleProjectArtifacts)
                }
            }

            SceneMetricCard(
                title: "重复与旧安装包",
                value: store.report == nil ? "—" : formatBytes(dupBytes),
                subtitle: store.report == nil ? "Documents / Downloads" : "重复 \(dupCount) · 安装包 \(instCount)",
                systemImage: "doc.on.doc.fill",
                tint: OhMyMacTheme.brewAmber,
                isSelected: store.selectedFilter == .category(.duplicateFiles)
                    || store.selectedFilter == .category(.oldInstallers),
                isDimmed: (dupCount + instCount) == 0
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    if store.selectedFilter == .category(.duplicateFiles) {
                        store.selectedFilter = .category(.oldInstallers)
                    } else {
                        store.selectedFilter = .category(.duplicateFiles)
                    }
                }
            }

            SceneMetricCard(
                title: "Docker 与系统缓存",
                value: store.report == nil ? "—" : formatBytes(infraBytes),
                subtitle: dockerLabel,
                systemImage: "cube.transparent.fill",
                tint: OhMyMacTheme.caskViolet,
                isSelected: {
                    if case .category(let cat) = store.selectedFilter {
                        return infraCategories.contains(cat)
                    }
                    return false
                }(),
                isDimmed: infraBytes == 0
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    store.selectedFilter = .category(.dockerSlimming)
                }
            }
        }
    }

    // MARK: - Category Filter Bar & Batch Selection Strip

    private func filterAndBatchToolbar(compact: Bool) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                GlassSegmentedBar(
                    selection: $store.selectedFilter,
                    options: CleanupFilter.allCases,
                    compact: compact,
                    title: { $0.title },
                    icon: { $0.systemImage }
                )
            }
            .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 8) {
                if case .category(let cat) = store.selectedFilter,
                   let note = store.summary(for: cat)?.statusNote
                {
                    StatusBadge(note, systemImage: "info.circle", tint: OhMyMacTheme.accentBlue, maxWidth: 260)
                }

                Text("显示 \(store.filteredItems.count) / \(store.allItems.count) 项")
                    .font(.system(size: 11.5, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .fixedSize()

                Spacer(minLength: 6)

                Button("全选当前安全项") {
                    store.selectAllSafeInCurrentFilter()
                }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(OhMyMacTheme.accentBlue)
                .help("仅勾选当前分类中标记为「安全推荐」且非主副本的条目，绝不自动勾选需人工复核项")

                Text("·")
                    .foregroundStyle(.tertiary)

                Button("取消当前已选") {
                    store.clearSelectionInCurrentFilter()
                }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - List / Empty States

    @ViewBuilder
    private var cleanupListSection: some View {
        if store.report == nil && !store.isScanning {
            preScanOverviewCard
        } else if store.allItems.isEmpty && !store.isScanning {
            GlassEmptyStateCard(
                title: "磁盘很干净，未发现符合条件的冗余项",
                subtitle: "可在右上角「设置」中添加更多项目目录、扩展深度检测目录，或调低闲置天数阈值后重新扫描。",
                systemImage: "checkmark.seal.fill",
                tint: OhMyMacTheme.safeEmerald,
                actionTitle: "调整扫描设置",
                actionIcon: "slider.horizontal.3"
            ) {
                isShowingSettings = true
            }
        } else if store.filteredItems.isEmpty && !store.isScanning {
            GlassEmptyStateCard(
                title: "当前筛选下暂无匹配条目",
                subtitle: store.searchText.isEmpty
                    ? (categoryEmptyHint ?? "该分类下未发现可清理冗余，可切换回「全部」查看其余策略结果。")
                    : "未找到包含“\(store.searchText)”的项目、路径或镜像。",
                systemImage: "magnifyingglass",
                tint: OhMyMacTheme.storeIndigo,
                actionTitle: "查看全部结果",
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
                        CleanupItemRowView(
                            item: item,
                            isChecked: store.selectedIDs.contains(item.id),
                            canToggleOn: store.canSelect(item),
                            isFocused: store.selectedItemID == item.id,
                            onToggleCheck: {
                                store.toggleSelection(for: item)
                            },
                            onFocus: {
                                withAnimation(.snappy(duration: 0.2)) {
                                    store.selectedItemID = (store.selectedItemID == item.id) ? nil : item.id
                                }
                            },
                            onIgnore: {
                                withAnimation(.snappy(duration: 0.2)) {
                                    store.ignoreItem(item)
                                }
                            }
                        )
                    }
                }
            }
        }
    }

    private var categoryEmptyHint: String? {
        guard case .category(let cat) = store.selectedFilter else { return nil }
        return store.summary(for: cat)?.statusNote
    }

    /// Clean landing card before the user runs their first deep cleanup scan.
    private var preScanOverviewCard: some View {
        GlassSurfaceCard(padding: 20, cornerRadius: 18) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .center, spacing: 12) {
                    Image(systemName: "sparkles")
                        .font(.system(size: 22, weight: .semibold))
                        .foregroundStyle(OhMyMacTheme.accentBlue)
                        .frame(width: 46, height: 46)
                        .background(OhMyMacTheme.accentBlue.opacity(0.14), in: RoundedRectangle(cornerRadius: 13, style: .continuous))

                    VStack(alignment: .leading, spacing: 3) {
                        Text("一站式 macOS 开发者深度清理引擎")
                            .font(.system(size: 15.5, weight: .semibold))
                        Text("只读并行扫描，绝不静默删文件：自动避开运行中服务与常驻守护进程，文件类统一走废纸篓可撤销删除，Docker/Ollama 不可撤销项单独二次确认。")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
                }

                LazyVGrid(
                    columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
                    spacing: 8
                ) {
                    strategyPreviewPill(
                        icon: "folder.badge.gearshape",
                        title: "休眠项目依赖与构建",
                        detail: "Python / Node / Rust / Swift / Java / Flutter 等 · 自动识别运行中进程与 Launchd 服务防误删",
                        tint: OhMyMacTheme.storeIndigo
                    )
                    strategyPreviewPill(
                        icon: "doc.on.doc.fill",
                        title: "BLAKE3 重复文件 & 多版本安装包",
                        detail: "默认扫描 Documents / Downloads（可自定义），同组强制至少保留 1 份主副本 / 最新版本",
                        tint: OhMyMacTheme.brewAmber
                    )
                    strategyPreviewPill(
                        icon: "cube.transparent.fill",
                        title: "Docker 瘦身（OrbStack / Desktop / Colima）",
                        detail: "清理悬空镜像、超期无依赖镜像、BuildKit 缓存；孤立数据卷标注高风险人工复核",
                        tint: OhMyMacTheme.caskViolet
                    )
                    strategyPreviewPill(
                        icon: "brain.head.profile",
                        title: "工具链 · Xcode · AI 模型 · 残留 · 大文件",
                        detail: "覆盖 Homebrew / uv / Cargo / DerivedData / Hugging Face / Ollama / 无主残留与陈旧大文件",
                        tint: OhMyMacTheme.safeEmerald
                    )
                }

                HStack(spacing: 10) {
                    GlassBubbleButton(
                        "开始深度扫描",
                        systemImage: "sparkles",
                        tint: OhMyMacTheme.accentBlue,
                        isProminent: true
                    ) {
                        Task { await store.scan() }
                    }

                    GlassBubbleButton(
                        "配置目录与阈值",
                        systemImage: "slider.horizontal.3"
                    ) {
                        isShowingSettings = true
                    }

                    Spacer()

                    Text("当前已启用 \(store.config.enabledCategories.count) / \(CleanupCategory.allCases.count) 项策略 · 休眠阈值 \(store.config.staleProjectDays) 天")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        }
    }

    private func strategyPreviewPill(icon: String, title: String, detail: String, tint: Color) -> some View {
        HStack(alignment: .top, spacing: 9) {
            Image(systemName: icon)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: 26, height: 26)
                .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 12.5, weight: .semibold))
                    .lineLimit(1)
                Text(detail)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func inlineBanner(
        text: String,
        systemImage: String,
        tint: Color,
        onDismiss: @escaping () -> Void
    ) -> some View {
        GlassSurfaceCard(padding: 10, cornerRadius: 12, tint: tint) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(tint)
                Text(text)
                    .font(.system(size: 12, weight: .medium))
                    .lineLimit(2)
                Spacer()
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }
        }
    }
}

// MARK: - Cleanup Row View

private struct CleanupItemRowView: View {
    let item: CleanupItem
    let isChecked: Bool
    let canToggleOn: Bool
    let isFocused: Bool
    let onToggleCheck: () -> Void
    let onFocus: () -> Void
    let onIgnore: () -> Void

    @State private var isHovered = false
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        HStack(spacing: 10) {
            // Selection / Protection indicator
            Button(action: onToggleCheck) {
                Group {
                    if !item.isSelectable {
                        Image(systemName: item.protectionReason != nil ? "lock.shield.fill" : "info.circle.fill")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(item.protectionReason != nil ? OhMyMacTheme.accentBlue : .secondary)
                    } else if isChecked {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(item.action.isIrreversibleCLI ? OhMyMacTheme.dangerCoral : OhMyMacTheme.accentBlue)
                    } else {
                        Image(systemName: "circle")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(canToggleOn ? Color.secondary : Color.secondary.opacity(0.35))
                    }
                }
                .frame(width: 22, height: 22)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!item.isSelectable)
            .help(selectionTooltip)

            // Category Icon
            Image(systemName: item.category.systemImage)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(categoryTint)
                .frame(width: 28, height: 28)
                .background(categoryTint.opacity(0.13), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            // Title, tags, and path
            VStack(alignment: .leading, spacing: 2.5) {
                HStack(spacing: 6) {
                    TruncatedTooltipText(
                        item.title,
                        font: .system(size: 13, weight: .medium),
                        color: item.isSelectable ? .primary : .secondary,
                        truncationMode: .tail
                    )
                    .frame(minWidth: 70, alignment: .leading)
                    .layoutPriority(0.8)

                    if item.isGroupPrimary {
                        StatusBadge("建议保留", systemImage: "pin.fill", tint: OhMyMacTheme.safeEmerald, maxWidth: 84)
                    } else {
                        StatusBadge(
                            riskBadgeTitle,
                            systemImage: riskBadgeIcon,
                            tint: riskBadgeTint,
                            maxWidth: 96
                        )
                    }

                    if item.action.isIrreversibleCLI {
                        StatusBadge("CLI 不可撤销", tint: OhMyMacTheme.dangerCoral, maxWidth: 94)
                    }

                    if let days = item.inactiveDays, days > 0 {
                        Text("\(days)天未动")
                            .font(.system(size: 10.5, weight: .medium))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(Color.primary.opacity(0.055), in: Capsule())
                            .fixedSize()
                    }
                }

                HStack(spacing: 6) {
                    Text(item.subcategory)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(categoryTint)
                        .lineLimit(1)
                        .fixedSize()

                    Text("·")
                        .foregroundStyle(.tertiary)

                    TruncatedTooltipText(
                        item.protectionReason ?? item.targetPath,
                        font: .system(size: 11),
                        color: .secondary,
                        truncationMode: .middle
                    )
                }
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            // Right size & quick Finder button
            HStack(spacing: 8) {
                if item.sizeBytes > 0 {
                    Text(formatBytes(item.sizeBytes))
                        .font(.system(size: 12, weight: .semibold))
                        .monospacedDigit()
                        .foregroundStyle(item.isGroupPrimary || !item.isSelectable ? .secondary : .primary)
                        .lineLimit(1)
                        .fixedSize()
                } else {
                    Text("提示")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.secondary)
                        .fixedSize()
                }

                if item.isFilesystemPath {
                    Button {
                        MacOSHostServices.revealInFinder(path: item.targetPath)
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
                    .opacity(isHovered || isFocused ? 1.0 : 0.48)
                }
            }
            .fixedSize()
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background {
            let shape = RoundedRectangle(cornerRadius: OhMyMacTheme.rowCornerRadius, style: .continuous)
            if isFocused {
                shape
                    .fill(OhMyMacTheme.accentBlue.opacity(colorScheme == .dark ? 0.22 : 0.13))
                    .overlay {
                        shape.strokeBorder(OhMyMacTheme.accentBlue.opacity(0.40), lineWidth: 0.75)
                    }
            } else if isHovered {
                shape.fill(Color.primary.opacity(colorScheme == .dark ? 0.065 : 0.045))
            }
        }
        .contentShape(RoundedRectangle(cornerRadius: OhMyMacTheme.rowCornerRadius, style: .continuous))
        .onTapGesture(perform: onFocus)
        .onHover { hovering in
            withAnimation(.easeOut(duration: 0.12)) {
                isHovered = hovering
            }
        }
        .contextMenu {
            if item.isSelectable {
                Button(isChecked ? "取消勾选" : "勾选待清理") {
                    onToggleCheck()
                }
            }
            if item.isFilesystemPath {
                Button("在 Finder 中显示") {
                    MacOSHostServices.revealInFinder(path: item.targetPath)
                }
            }
            Button("复制路径/标识") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(item.targetPath, forType: .string)
            }
            Divider()
            Button("加入永久忽略名单") {
                onIgnore()
            }
        }
    }

    private var selectionTooltip: String {
        if let prot = item.protectionReason {
            return "受保护不可删除：\(prot)"
        }
        if !item.isSelectable {
            return "只读提示项，不可勾选删除"
        }
        if !canToggleOn && !isChecked {
            return "重复文件组必须至少保留 1 份副本"
        }
        return isChecked ? "取消勾选" : "勾选加入待清理清单"
    }

    private var riskBadgeTitle: String {
        switch item.risk {
        case .safe: "安全推荐"
        case .reviewRequired: "需复核"
        case .protected: item.protectionReason != nil ? "活跃保护" : "只读提示"
        }
    }

    private var riskBadgeIcon: String {
        switch item.risk {
        case .safe: "checkmark.shield"
        case .reviewRequired: "exclamationmark.triangle"
        case .protected: "lock.shield"
        }
    }

    private var riskBadgeTint: Color {
        switch item.risk {
        case .safe: OhMyMacTheme.safeEmerald
        case .reviewRequired: OhMyMacTheme.brewAmber
        case .protected: OhMyMacTheme.accentBlue
        }
    }

    private var categoryTint: Color {
        cleanupCategoryTint(item.category)
    }
}

// MARK: - Responsive Floating Inspector Card

private struct CleanupInspectorCard: View {
    let item: CleanupItem
    let siblings: [CleanupItem]
    let selectedIDs: Set<String>
    let isFloatingOverlay: Bool
    let onSelectSibling: (String) -> Void
    let onToggleCheck: () -> Void
    let onIgnore: () -> Void
    let onClose: () -> Void

    var body: some View {
        GlassSurfaceCard(padding: 16, cornerRadius: 18, elevatedBackdrop: isFloatingOverlay) {
            OhMyMacScrollView {
                VStack(alignment: .leading, spacing: 13) {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: item.category.systemImage)
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(cleanupCategoryTint(item.category))
                            .frame(width: 40, height: 40)
                            .background(
                                cleanupCategoryTint(item.category).opacity(0.14),
                                in: RoundedRectangle(cornerRadius: 11, style: .continuous)
                            )

                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.title)
                                .font(.system(size: 14.5, weight: .semibold))
                                .lineLimit(2)
                                .truncationMode(.tail)
                                .help(item.title)

                            StatusBadge(
                                item.category.displayName,
                                systemImage: item.category.systemImage,
                                tint: cleanupCategoryTint(item.category),
                                maxWidth: 160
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

                    if let protection = item.protectionReason {
                        VStack(alignment: .leading, spacing: 4) {
                            Label("活跃服务保护已生效", systemImage: "lock.shield.fill")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(OhMyMacTheme.accentBlue)
                            Text(protection)
                                .font(.system(size: 11.5))
                                .foregroundStyle(.primary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(OhMyMacTheme.accentBlue.opacity(0.11), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                    }

                    VStack(spacing: 7) {
                        inspectorRow(label: "占用空间", value: item.sizeBytes > 0 ? formatBytes(item.sizeBytes) : "只读提醒")
                        inspectorRow(label: "风险分级", value: item.isGroupPrimary ? "建议保留主副本" : item.risk.displayName)
                        inspectorRow(label: "清理方式", value: item.action.displayName)
                        if let days = item.inactiveDays {
                            inspectorRow(label: "闲置时长", value: "\(days) 天未修改")
                        }
                        inspectorRow(label: "细分类型", value: item.subcategory)
                    }
                    .padding(11)
                    .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                    VStack(alignment: .leading, spacing: 5) {
                        Text("检测原因")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(.secondary)
                        Text(item.reason)
                            .font(.system(size: 12))
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    if let hint = item.rebuildHint {
                        VStack(alignment: .leading, spacing: 4) {
                            Label(item.action.isIrreversibleCLI ? "风险与恢复提示" : "重建 / 恢复说明", systemImage: item.action.isIrreversibleCLI ? "exclamationmark.triangle.fill" : "arrow.uturn.backward.circle.fill")
                                .font(.system(size: 11.5, weight: .semibold))
                                .foregroundStyle(item.action.isIrreversibleCLI ? OhMyMacTheme.brewAmber : OhMyMacTheme.safeEmerald)
                            Text(hint)
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            (item.action.isIrreversibleCLI ? OhMyMacTheme.brewAmber : OhMyMacTheme.safeEmerald).opacity(0.09),
                            in: RoundedRectangle(cornerRadius: 11, style: .continuous)
                        )
                    }

                    VStack(alignment: .leading, spacing: 5) {
                        Text(item.isFilesystemPath ? "目标路径" : "资源标识")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(.secondary)
                        Text(item.targetPath)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                            .lineLimit(4)
                            .truncationMode(.middle)
                            .help(item.targetPath)
                            .padding(9)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }

                    if !item.metadataNotes.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("附加信息")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(.secondary)
                            ForEach(item.metadataNotes, id: \.self) { note in
                                Text("• \(note)")
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }

                    if siblings.count > 1 {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(item.groupTitle ?? "同组条目对比（\(siblings.count) 项）")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(.secondary)

                            VStack(spacing: 4) {
                                ForEach(siblings) { sibling in
                                    Button {
                                        onSelectSibling(sibling.id)
                                    } label: {
                                        HStack(spacing: 6) {
                                            Image(systemName: sibling.isGroupPrimary ? "pin.fill" : (selectedIDs.contains(sibling.id) ? "trash" : "circle"))
                                                .font(.system(size: 10, weight: .semibold))
                                                .foregroundStyle(sibling.isGroupPrimary ? OhMyMacTheme.safeEmerald : (selectedIDs.contains(sibling.id) ? OhMyMacTheme.dangerCoral : .secondary))
                                                .frame(width: 14)

                                            TruncatedTooltipText(
                                                sibling.title,
                                                font: .system(size: 11.5, weight: sibling.id == item.id ? .semibold : .regular),
                                                color: .primary
                                            )
                                            Spacer(minLength: 4)
                                            Text(sibling.isGroupPrimary ? "保留" : (selectedIDs.contains(sibling.id) ? "待清理" : "未选"))
                                                .font(.system(size: 10, weight: .medium))
                                                .foregroundStyle(.secondary)
                                                .fixedSize()
                                        }
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 5)
                                        .background(
                                            (sibling.id == item.id ? OhMyMacTheme.accentBlue.opacity(0.14) : Color.primary.opacity(0.035)),
                                            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        )
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                        }
                    }

                    VStack(spacing: 8) {
                        HStack(spacing: 8) {
                            if item.isFilesystemPath {
                                GlassBubbleButton(
                                    "Finder 显示",
                                    systemImage: "folder",
                                    tint: OhMyMacTheme.accentBlue,
                                    isProminent: true
                                ) {
                                    MacOSHostServices.revealInFinder(path: item.targetPath)
                                }
                            }

                            GlassBubbleButton(
                                "复制路径",
                                systemImage: "doc.on.doc"
                            ) {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(item.targetPath, forType: .string)
                            }
                        }

                        HStack(spacing: 8) {
                            if item.isSelectable {
                                GlassBubbleButton(
                                    selectedIDs.contains(item.id) ? "取消勾选" : "勾选待清理",
                                    systemImage: selectedIDs.contains(item.id) ? "minus.circle" : "checkmark.circle",
                                    tint: OhMyMacTheme.accentBlue,
                                    action: onToggleCheck
                                )
                            }

                            GlassBubbleButton(
                                "永久忽略",
                                systemImage: "eye.slash",
                                tooltip: "加入忽略名单，后续扫描不再提示该条目",
                                action: onIgnore
                            )
                        }
                    }
                }
            }
        }
    }

    private func inspectorRow(label: String, value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
                .fixedSize()
            Spacer(minLength: 8)
            TruncatedTooltipText(
                value,
                font: .system(size: 11.5, weight: .medium),
                color: .primary,
                truncationMode: .middle
            )
            .multilineTextAlignment(.trailing)
        }
    }
}

// MARK: - Shared Formatting Helpers

func formatBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)
}

func cleanupCategoryTint(_ category: CleanupCategory) -> Color {
    switch category {
    case .staleProjectArtifacts: OhMyMacTheme.storeIndigo
    case .duplicateFiles: OhMyMacTheme.brewAmber
    case .oldInstallers: OhMyMacTheme.accentBlue
    case .dockerSlimming: OhMyMacTheme.caskViolet
    case .devToolCaches: OhMyMacTheme.safeEmerald
    case .xcodeAppleDev: OhMyMacTheme.accentBlue
    case .aiModelsAndCaches: OhMyMacTheme.caskViolet
    case .orphanedAppLeftovers: OhMyMacTheme.brewAmber
    case .largeOldFiles: OhMyMacTheme.dangerCoral
    case .systemAndAppCaches: OhMyMacTheme.safeEmerald
    }
}
