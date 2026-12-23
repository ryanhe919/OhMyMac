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
        case .system: "系统应用"
        case .homebrewCask: "Cask"
        case .homebrewFormula: "Formula"
        case .unknown: "未知"
        }
    }

    var sizeTitle: String {
        guard let diskBytes else { return "未知" }
        return ByteCountFormatter.string(fromByteCount: Int64(clamping: diskBytes), countStyle: .file)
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
            let inner = proxy.size.width - 2 * inset
            let sourceWidth = max(92, inner * (layout.narrow ? 0.25 : 0.24))
            let sizeWidth = max(83, inner * (layout.narrow ? 0.2 : 0.16))
            VStack(spacing: 0) {
                HStack(spacing: 5) {
                    sortButton("名称", order: .nameAscending)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    sortButton("来源", order: .sourceThenName).frame(width: sourceWidth, alignment: .leading)
                    sortButton("占用空间", order: .sizeDescending).frame(width: sizeWidth, alignment: .trailing)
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
                                    sourceWidth: sourceWidth,
                                    sizeWidth: sizeWidth,
                                    inset: inset
                                ) {
                                    store.selectedItemID = store.selectedItemID == item.id ? nil : item.id
                                    if !layout.floatingInspector { focused.wrappedValue = true }
                                }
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
                    // Draw focus on the current row, not an AppKit ring above the entire drawer.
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
        HStack(spacing: 8) {
            if items.count == store.items.count {
                Text("共 \(items.count) 项")
            } else {
                Text("显示 \(items.count) / \(store.items.count) 项")
            }
            Spacer(minLength: 0)
            if store.isScanning, let progress = store.progress {
                Text(progress.message).lineLimit(1).truncationMode(.middle).help(progress.message)
                ProgressView(value: progress.fractionCompleted)
                    .progressViewStyle(.linear).frame(width: 58)
                    .accessibilityLabel("扫描进度")
            } else {
                Text(store.sortOrder == .sizeDescending ? "按占用空间排序" : store.sortOrder.rawValue)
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
    let sourceWidth: CGFloat
    let sizeWidth: CGFloat
    let inset: CGFloat
    let select: () -> Void

    @State private var hovered = false

    var body: some View {
        Button(action: select) {
            HStack(spacing: 5) {
                HStack(spacing: 10) {
                    SoftwareIcon(item: item, size: 44).padding(.leading, -4)
                    VStack(alignment: .leading, spacing: 3) {
                        TruncatedTooltipText(item.name, font: .system(size: 14, weight: .medium), color: Theme.ink)
                        TruncatedTooltipText(item.version ?? "版本未知", font: .system(size: 12), color: Theme.detail)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.trailing, 28)
                }
                HStack(spacing: 6) {
                    Text(item.sourceTitle)
                    if item.isProtected {
                        Image(systemName: "lock").font(.system(size: 11))
                            .accessibilityLabel("受系统保护")
                    }
                }
                .foregroundStyle(Theme.detail)
                .frame(width: sourceWidth, alignment: .leading)
                Text(item.sizeTitle).monospacedDigit().frame(width: sizeWidth, alignment: .trailing)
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
            if !selected && !hovered { MacRule().padding(.leading, inset + 50).padding(.trailing, inset) }
        }
        .overlay(alignment: .trailing) {
            if hovered {
                MacIconButton("在 Finder 中显示 \(item.name)", symbol: "folder", style: .quiet) {
                    MacOSHostServices.revealInFinder(path: item.installPath)
                }
                .padding(.trailing, inset + sizeWidth + sourceWidth + 10)
            }
        }
        .onHover { hovered = $0 }
        .contextMenu {
            Button("在 Finder 中显示", systemImage: "folder") {
                MacOSHostServices.revealInFinder(path: item.installPath)
            }
            Button("复制安装路径", systemImage: "doc.on.doc") {
                item.copyPath()
            }
        }
    }
}
