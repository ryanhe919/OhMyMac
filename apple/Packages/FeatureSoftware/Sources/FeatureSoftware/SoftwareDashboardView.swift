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
            filters.padding(.bottom, layout.short ? 13 : 21)
            if let error = store.lastError {
                errorNotice(error).padding(.bottom, 10)
            }
            HStack(alignment: .top, spacing: layout.gap) {
                results
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                if !layout.floatingInspector, let item = store.selectedItem {
                    SoftwareInspector(item: item) {
                        store.selectedItemID = nil
                        listFocused = true
                    }
                    .frame(width: layout.inspector)
                }
            }
        }
        .task {
            guard store.autoRefreshOnAppear, store.refreshCount == 0 else { return }
            if store.items.isEmpty && !store.isScanning {
                await store.refresh()
            }
            if !layout.floatingInspector, store.selectedItemID == nil,
               store.searchText.isEmpty, store.selectedFilter == .all {
                store.selectedItemID = store.filteredItems.first?.id
            }
        }
        .onChange(of: store.searchText) { store.reconcileSelection() }
        .onChange(of: store.selectedFilter) { store.reconcileSelection() }
        .onChange(of: store.selectedItemID) { old, new in
            if old != nil && new == nil && layout.floatingInspector { listFocused = true }
        }
    }

    private var header: some View {
        MacToolbar("软件总览") {
            HStack(spacing: 5) {
                if store.isScanning {
                    ProgressView().controlSize(.small)
                    Text("正在扫描…")
                } else if store.lastError != nil {
                    Image(systemName: "exclamationmark.triangle").foregroundStyle(Theme.dangerCoral)
                    Text("更新失败")
                } else if !store.items.isEmpty {
                    Image(systemName: "checkmark.circle").foregroundStyle(Theme.safeEmerald)
                    Text("已同步")
                }
            }
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
            .accessibilityElement(children: .combine)
            Spacer(minLength: 4)
            MacControlGroup(spacing: 8) {
                HStack(spacing: 8) {
                    GlassSearchField(text: $store.searchText, prompt: "搜索软件")
                        .frame(width: layout.narrow ? 202 : 226)
                    Menu {
                        Picker("排序方式", selection: $store.sortOrder) {
                            ForEach(SoftwareSortOrder.allCases) { order in
                                Text(order.rawValue).tag(order)
                            }
                        }
                        .pickerStyle(.inline)
                        Divider()
                        Button("重置筛选") { store.clearFilters() }
                            .disabled(store.selectedFilter == .all && store.searchText.isEmpty)
                    } label: {
                        Image(systemName: "arrow.up.arrow.down")
                    }
                    .macGlassMenu(iconOnly: true)
                    .accessibilityLabel("排序与筛选")
                    .help("排序与筛选")
                    Button { refresh() } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 13, weight: .medium))
                            .symbolEffect(.rotate, isActive: store.isScanning && !reduceMotion)
                            .frame(width: 20, height: 20)
                            .contentShape(Circle())
                    }
                    .buttonStyle(MacButtonStyle(.toolbar))
                    .help("重新扫描已安装软件 (⌘R)")
                    .accessibilityLabel("刷新")
                    .keyboardShortcut("r", modifiers: .command)
                    .disabled(store.isScanning)
                }
            }
        }
    }

    private var filters: some View {
        MacFloatingGlassBar(
            selection: $store.selectedFilter,
            options: SoftwareFilter.allCases,
            title: { $0.rawValue },
            badge: { store.count(for: $0).formatted() },
            help: { $0 == .appStore ? "应用程序中来自 App Store 的软件" : $0.rawValue }
        )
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

    private func refresh() {
        Task { await store.refresh() }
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
            Button("重试") { refresh() }
                .buttonStyle(MacButtonStyle(.link))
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
                Text(firstRun ? "扫描「应用程序」和 Homebrew，建立本机软件清单。" :
                        store.searchText.isEmpty ? "试试其他来源，或清除当前筛选。" :
                        "未找到与“\(store.searchText)”匹配的名称、版本或路径。")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(Theme.detail)
                    .lineLimit(3).truncationMode(.middle)
                    .frame(maxWidth: 420)
                if !firstRun || store.lastError == nil {
                    Button(firstRun ? "立即扫描" : "清除筛选") {
                        if firstRun { refresh() } else { store.clearFilters() }
                    }
                    .buttonStyle(MacButtonStyle(.primary)).padding(.top, 10)
                }
            }
        }
        .padding(24)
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
