import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

public struct SoftwareDashboardView: View {
    @Bindable private var store: SoftwareStore
    @Environment(\.macLayout) private var layout
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @FocusState private var listFocused: Bool

    public init(store: SoftwareStore) {
        self.store = store
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header

            if let receipt = store.lastTrashReceipt {
                trashReceiptBanner(receipt)
                    .padding(.bottom, 10)
            }

            if let error = store.lastError {
                errorNotice(error)
                    .padding(.bottom, 10)
            }

            Group {
                switch store.mode {
                case .allApps:
                    if let target = store.inspectingFilesItem {
                        AssociatedFilesCleanerView(store: store, target: target)
                    } else {
                        allAppsWorkspace
                    }
                case .updates:
                    SoftwareUpdaterView(store: store)
                case .spaceCleanup:
                    SpaceCleanupView(store: store)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
        .task {
            store.refreshRunningApplications()
            guard store.autoRefreshOnAppear, store.refreshCount == 0 else { return }
            if store.items.isEmpty && !store.isScanning {
                await store.refresh()
            } else {
                Task { await store.loadGlobalSpace() }
                Task { await store.checkUpdates() }
            }
            if !layout.floatingInspector, store.selectedItemID == nil,
               store.searchText.isEmpty, store.selectedFilter == .all {
                store.selectedItemID = store.filteredItems.first?.id
            }
        }
        .onChange(of: store.searchText) { store.reconcileSelection() }
        .onChange(of: store.selectedFilter) { store.reconcileSelection() }
        .onChange(of: store.quickInsight) { store.reconcileSelection() }
        .onChange(of: store.showFormulaDependencies) { store.reconcileSelection() }
        .onChange(of: store.selectedItemID) { old, new in
            if old != nil && new == nil && layout.floatingInspector { listFocused = true }
            if let item = store.selectedItem {
                Task { await store.loadBreakdown(for: item) }
            }
        }
        .onChange(of: store.mode) { _, newMode in
            if newMode != .allApps {
                store.closeDeepFileCleaner()
            }
            if newMode == .spaceCleanup && store.spaceReport == nil {
                Task { await store.loadGlobalSpace() }
            }
            if newMode == .updates && store.lastUpdateCheckDate == nil && !store.items.isEmpty {
                Task { await store.checkUpdates() }
            }
        }
    }

    // MARK: - Unified Borderless Toolbar (Screens 11–15)

    private var header: some View {
        MacToolbar("应用管理") {
            statusIndicator

            MacFloatingGlassBar(
                selection: $store.mode,
                options: AppManagementMode.allCases,
                title: { $0.rawValue },
                badge: { mode in
                    if mode == .updates && store.outdatedCount > 0 {
                        return "\(store.outdatedCount)"
                    }
                    return nil
                }
            )

            Spacer(minLength: 4)

            MacControlGroup(spacing: 8) {
                HStack(spacing: 8) {
                    if store.mode == .allApps || store.mode == .spaceCleanup {
                        GlassSearchField(
                            text: $store.searchText,
                            prompt: store.mode == .spaceCleanup ? "筛选缓存或残余" : "搜索应用或路径"
                        )
                        .frame(width: layout.narrow ? 172 : 212)
                    }

                    if store.mode == .allApps && store.inspectingFilesItem == nil {
                        Menu {
                            Picker("排序方式", selection: $store.sortOrder) {
                                ForEach(SoftwareSortOrder.allCases) { order in
                                    Text(order.rawValue).tag(order)
                                }
                            }
                            .pickerStyle(.inline)
                            Divider()
                            Toggle(
                                "显示 Formula 传递依赖（+\(store.transitiveDependencyCount)）",
                                isOn: $store.showFormulaDependencies
                            )
                            Toggle("批量多选卸载模式", isOn: $store.isBatchSelectionMode)
                            Divider()
                            Button("重置筛选条件") { store.clearFilters() }
                                .disabled(store.selectedFilter == .all && store.searchText.isEmpty && store.quickInsight == .none)
                        } label: {
                            Image(systemName: "arrow.up.arrow.down")
                        }
                        .macGlassMenu(iconOnly: true)
                        .accessibilityLabel("排序与视图选项")
                        .help("排序、批量选择与依赖显示选项")
                    }

                    Menu {
                        Button("导出本机清单 / Brewfile…", systemImage: "square.and.arrow.up") {
                            store.openManifestSheet(tab: .export)
                        }
                        Button("导入清单并换机恢复…", systemImage: "square.and.arrow.down") {
                            store.openManifestSheet(tab: .restore)
                        }
                    } label: {
                        Image(systemName: "doc.badge.gearshape")
                    }
                    .macGlassMenu(iconOnly: true)
                    .accessibilityLabel("换机清单与环境备份")
                    .help("导出 OhMyMac 清单 / Brewfile 或从清单恢复软件")

                    if store.mode == .updates {
                        Button {
                            Task { await store.checkUpdates() }
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "arrow.clockwise")
                                    .symbolEffect(.rotate, isActive: store.isCheckingUpdates && !reduceMotion)
                                Text(store.isCheckingUpdates ? "检查中…" : "重新检查更新")
                            }
                            .font(.system(size: 12.5, weight: .medium))
                        }
                        .buttonStyle(MacButtonStyle(.secondary))
                        .keyboardShortcut("r", modifiers: .command)
                        .disabled(store.isCheckingUpdates)
                    } else {
                        Button {
                            Task { await store.refresh() }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 13, weight: .medium))
                                .symbolEffect(.rotate, isActive: store.isScanning && !reduceMotion)
                                .frame(width: 20, height: 20)
                                .contentShape(Circle())
                        }
                        .buttonStyle(MacButtonStyle(.toolbar))
                        .help("重新扫描已安装软件与空间 (⌘R)")
                        .accessibilityLabel("刷新")
                        .keyboardShortcut("r", modifiers: .command)
                        .disabled(store.isScanning)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var statusIndicator: some View {
        HStack(spacing: 5) {
            if store.isScanning {
                ProgressView().controlSize(.small)
                Text("扫描中…")
            } else if store.lastError != nil {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(Theme.dangerCoral)
                Text("更新失败")
            } else if !store.items.isEmpty && !layout.narrow {
                Image(systemName: "checkmark.circle").foregroundStyle(Theme.safeEmerald)
                Text("已同步 · \(store.visibleUniverse.count) 项")
                    .monospacedDigit()
            }
        }
        .font(.system(size: 12))
        .foregroundStyle(Theme.detail)
        .fixedSize()
        .accessibilityElement(children: .combine)
    }

    // MARK: - Mode 1: All Apps Workspace (Screens 11 & 12)

    private var allAppsWorkspace: some View {
        HStack(alignment: .top, spacing: layout.gap) {
            VStack(alignment: .leading, spacing: 0) {
                insightStrip
                    .padding(.bottom, layout.short ? 10 : 14)

                sourceFilterRow
                    .padding(.bottom, layout.short ? 10 : 14)

                if store.isBatchSelectionMode {
                    batchSelectionBar
                        .padding(.bottom, 10)
                }

                results
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            if !layout.floatingInspector, let item = store.selectedItem {
                SoftwareInspector(item: item, store: store) {
                    store.selectedItemID = nil
                    listFocused = true
                }
                .frame(width: layout.inspector)
            }
        }
    }

    private var insightStrip: some View {
        let columns = Array(repeating: GridItem(.flexible(), spacing: 10), count: 4)
        return LazyVGrid(columns: columns, spacing: 10) {
            MacInsightCard(
                title: "可更新",
                value: store.isCheckingUpdates ? "检测中…" : "\(store.outdatedCount) 款",
                symbol: "arrow.down.circle",
                tint: Theme.accentBlue,
                isSelected: store.quickInsight == .updatable
            ) {
                if store.outdatedCount > 0 {
                    store.mode = .updates
                } else {
                    store.quickInsight = store.quickInsight == .updatable ? .none : .updatable
                }
            }

            MacInsightCard(
                title: "可清理缓存",
                value: store.isScanningSpace && store.spaceReport == nil
                    ? "计算中…"
                    : formatBytes(store.totalCleanableCacheBytes),
                symbol: "sparkles",
                tint: Theme.safeEmerald,
                isSelected: false
            ) {
                store.mode = .spaceCleanup
            }

            MacInsightCard(
                title: "大体积 / 久未用",
                value: "\(store.largeOrUnusedCount) 款",
                symbol: "clock.arrow.circlepath",
                tint: Theme.brewAmber,
                isSelected: store.quickInsight == .largeOrUnused
            ) {
                withAnimation(.snappy(duration: 0.2)) {
                    store.quickInsight = store.quickInsight == .largeOrUnused ? .none : .largeOrUnused
                }
            }

            MacInsightCard(
                title: "孤立残余",
                value: store.isScanningSpace && store.spaceReport == nil
                    ? "扫描中…"
                    : formatBytes(store.totalOrphanBytes),
                symbol: "trash.slash",
                tint: Theme.caskViolet,
                isSelected: false
            ) {
                store.mode = .spaceCleanup
            }
        }
    }

    private var sourceFilterRow: some View {
        HStack(spacing: 10) {
            ScrollView(.horizontal, showsIndicators: false) {
                MacFloatingGlassBar(
                    selection: $store.selectedFilter,
                    options: SoftwareFilter.managerFilters,
                    title: { $0.rawValue },
                    badge: { store.count(for: $0).formatted() },
                    help: { $0.rawValue }
                )
            }
            .fixedSize(horizontal: false, vertical: true)

            if store.selectedFilter == .brewFormula && store.transitiveDependencyCount > 0 {
                Toggle(isOn: $store.showFormulaDependencies) {
                    Text("含依赖库 (+\(store.transitiveDependencyCount))")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.detail)
                }
                .toggleStyle(.checkbox)
                .fixedSize()
            }
        }
    }

    private var batchSelectionBar: some View {
        HStack(spacing: 10) {
            Image(systemName: "checklist")
                .foregroundStyle(Theme.accentBlue)
            Text("批量卸载模式：已选 \(store.batchSelectedAppIDs.count) 款应用")
                .font(.system(size: 12.5, weight: .medium))
                .monospacedDigit()
            Spacer()
            Button("取消多选") {
                store.isBatchSelectionMode = false
                store.batchSelectedAppIDs.removeAll()
            }
            .buttonStyle(MacButtonStyle(.secondary))

            Button("卸载所选 (\(store.batchSelectedAppIDs.count))") {
                Task { await store.requestBatchUninstallSelectedApps() }
            }
            .buttonStyle(MacButtonStyle(.destructive))
            .disabled(store.batchSelectedAppIDs.isEmpty)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .macGlassPanel(cornerRadius: 14)
    }

    @ViewBuilder
    private var results: some View {
        let visible = store.filteredItems
        if visible.isEmpty {
            emptyState
        } else {
            SoftwareList(store: store, items: visible, focused: $listFocused)
        }
    }

    // MARK: - Banners & Empty States

    private func trashReceiptBanner(_ receipt: TrashExecutionReport) -> some View {
        HStack(spacing: 10) {
            Image(systemName: receipt.failures.isEmpty ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                .foregroundStyle(receipt.failures.isEmpty ? Theme.safeEmerald : Theme.brewAmber)
            VStack(alignment: .leading, spacing: 2) {
                Text("已将 \(receipt.movedCount) 项移入废纸篓，释放约 \(formatBytes(receipt.freedBytes))")
                    .font(.system(size: 12.5, weight: .semibold))
                if !receipt.failures.isEmpty {
                    let previewReasons = receipt.failures.prefix(2).map { "\(($0.path as NSString).lastPathComponent)：\($0.reason)" }.joined(separator: "；")
                    let allReasons = receipt.failures.map { "\($0.path)：\($0.reason)" }.joined(separator: "\n")
                    Text("另有 \(receipt.failures.count) 项未移除（\(previewReasons)）")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.detail)
                        .lineLimit(2)
                        .help(allReasons)
                }
            }
            Spacer(minLength: 8)
            Button("在废纸篓查看") {
                MacOSHostServices.openTrashInFinder()
            }
            .buttonStyle(MacButtonStyle(.link))

            MacIconButton("关闭提示", symbol: "xmark", style: .close) {
                store.dismissTrashReceipt()
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .macGlassPanel(cornerRadius: 14)
    }

    private func errorNotice(_ error: String) -> some View {
        HStack(spacing: 10) {
            Label("扫描未完成", systemImage: "exclamationmark.triangle")
                .foregroundStyle(Theme.dangerCoral)
                .fixedSize()
            Text(error)
                .lineLimit(2)
                .truncationMode(.middle)
                .help(error)
            Spacer(minLength: 0)
            Button("重试") { Task { await store.refresh() } }
                .buttonStyle(MacButtonStyle(.link))
            MacIconButton("关闭错误提示", symbol: "xmark", style: .close) {
                store.dismissError()
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
        .background {
            if reduceTransparency {
                Capsule().fill(Theme.soft)
            } else {
                Capsule().fill(.thinMaterial)
            }
        }
        .overlay(Capsule().strokeBorder(Theme.edge, lineWidth: 0.8))
    }

    private var emptyState: some View {
        let firstRun = store.items.isEmpty
        return VStack(spacing: 10) {
            if store.isScanning {
                ProgressView()
                Text(store.progress?.message ?? "正在扫描软件…")
            } else {
                EmptySoftwareMark()
                    .padding(.bottom, 18)
                Text(firstRun ? "尚无软件记录" : "没有匹配的软件")
                    .font(.system(size: 19, weight: .semibold))
                Text(firstRun
                     ? "扫描「应用程序」、系统应用与 Homebrew，建立本机完整软件资产清单。"
                     : store.searchText.isEmpty
                        ? "当前筛选条件下暂无记录，试试切换来源或清除筛选。"
                        : "未找到与“\(store.searchText)”匹配的名称、版本、Bundle ID 或路径。")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(Theme.detail)
                    .lineLimit(3).truncationMode(.middle)
                    .frame(maxWidth: 420)
                if !firstRun || store.lastError == nil {
                    Button(firstRun ? "立即扫描" : "清除筛选") {
                        if firstRun {
                            Task { await store.refresh() }
                        } else {
                            store.clearFilters()
                        }
                    }
                    .buttonStyle(MacButtonStyle(.primary)).padding(.top, 10)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }
}

private struct EmptySoftwareMark: View {
    var body: some View {
        Grid(horizontalSpacing: 6, verticalSpacing: 6) {
            GridRow {
                tile(.cyan, .blue)
                tile(.white, .cyan).rotationEffect(.degrees(21)).offset(x: 6, y: -4)
            }
            GridRow {
                tile(.blue, .indigo)
                tile(.cyan, .indigo)
            }
        }
        .rotationEffect(.degrees(-9))
        .shadow(color: Color.blue.opacity(0.15), radius: 11, y: 11)
        .accessibilityHidden(true)
    }

    private func tile(_ start: Color, _ end: Color) -> some View {
        let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
        return shape.fill(LinearGradient(colors: [start, end], startPoint: .topLeading, endPoint: .bottomTrailing))
            .overlay(shape.strokeBorder(Color.white.opacity(0.5), lineWidth: 1))
            .frame(width: 37, height: 37)
    }
}
