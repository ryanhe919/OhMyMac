import Foundation
import Observation
import OhMyMacCore

public enum SoftwareFilter: String, CaseIterable, Identifiable, Sendable {
    case all = "全部"
    case apps = "应用程序"
    case appStore = "App Store"
    case brewFormula = "Formula"
    case brewCask = "Cask"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .all: "square.grid.2x2"
        case .apps: "app.dashed"
        case .appStore: "bag"
        case .brewFormula: "terminal"
        case .brewCask: "shippingbox"
        }
    }
}

public enum SoftwareSortOrder: String, CaseIterable, Identifiable, Sendable {
    case nameAscending = "按名称 A–Z"
    case sourceThenName = "按来源分组"
    case sizeDescending = "按占用体积"

    public var id: String { rawValue }
}

@MainActor
@Observable
public final class SoftwareStore {
    public private(set) var items: [SoftwareItem] = []
    public private(set) var isScanning = false
    public private(set) var progress: ScanProgressEvent?
    public private(set) var lastError: String?
    public private(set) var refreshCount = 0
    public var searchText = ""
    public var selectedFilter: SoftwareFilter = .all
    public var sortOrder: SoftwareSortOrder = .nameAscending
    // Keep keyboard focus on the originating row when the inspector closes.
    public private(set) var focusedItemID: SoftwareItem.ID?
    public var selectedItemID: SoftwareItem.ID? {
        didSet {
            if let selectedItemID { focusedItemID = selectedItemID }
        }
    }

    private let engine: any OhMyMacEngineProtocol
    public let autoRefreshOnAppear: Bool

    public init(
        engine: any OhMyMacEngineProtocol,
        autoRefreshOnAppear: Bool = true,
        initialItems: [SoftwareItem]? = nil,
        initialIsScanning: Bool = false,
        initialProgress: ScanProgressEvent? = nil,
        initialError: String? = nil,
        initialSearch: String = "",
        initialFilter: SoftwareFilter = .all,
        initialSelection: SoftwareItem.ID? = nil,
        initialSort: SoftwareSortOrder = .nameAscending
    ) {
        self.engine = engine
        self.autoRefreshOnAppear = autoRefreshOnAppear
        self.items = initialItems ?? engine.cachedSoftware()
        self.isScanning = initialIsScanning
        self.progress = initialProgress
        self.lastError = initialError
        self.searchText = initialSearch
        self.sortOrder = initialSort
        self.selectedFilter = initialFilter
        self.selectedItemID = initialSelection
        self.focusedItemID = initialSelection
    }

    public var filteredItems: [SoftwareItem] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let filtered = items.filter { item in
            let matchesFilter: Bool = switch selectedFilter {
            case .all:
                true
            case .apps:
                item.source == .appBundle || item.source == .appStore || item.source == .system
            case .appStore:
                item.source == .appStore
            case .brewFormula:
                item.source == .homebrewFormula
            case .brewCask:
                item.source == .homebrewCask
            }

            guard matchesFilter else { return false }
            if query.isEmpty { return true }
            return item.name.localizedCaseInsensitiveContains(query)
                || item.installPath.localizedCaseInsensitiveContains(query)
                || (item.bundleID?.localizedCaseInsensitiveContains(query) ?? false)
                || (item.version?.localizedCaseInsensitiveContains(query) ?? false)
        }

        switch sortOrder {
        case .nameAscending:
            return filtered.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        case .sourceThenName:
            return filtered.sorted {
                if $0.source.rawValue != $1.source.rawValue {
                    return $0.source.rawValue < $1.source.rawValue
                }
                return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
            }
        case .sizeDescending:
            return filtered.sorted {
                switch ($0.diskBytes, $1.diskBytes) {
                case let (lhs?, rhs?) where lhs != rhs: return lhs > rhs
                case (_?, nil): return true
                case (nil, _?): return false
                default: break
                }
                return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
            }
        }
    }

    public var selectedItem: SoftwareItem? {
        guard let selectedItemID else { return nil }
        return items.first(where: { $0.id == selectedItemID })
    }

    public func count(for filter: SoftwareFilter) -> Int {
        switch filter {
        case .all: items.count
        case .apps: appCount
        case .appStore: appStoreCount
        case .brewFormula: formulaCount
        case .brewCask: caskCount
        }
    }

    public func reconcileSelection() {
        if let id = selectedItemID, !filteredItems.contains(where: { $0.id == id }) {
            selectedItemID = nil
        }
    }

    @discardableResult
    public func moveSelection(by delta: Int) -> SoftwareItem.ID? {
        let visible = filteredItems
        guard !visible.isEmpty else { return nil }
        let index = visible.firstIndex { $0.id == (selectedItemID ?? focusedItemID) } ?? (delta > 0 ? -1 : visible.count)
        let next = min(max(index + delta, 0), visible.count - 1)
        selectedItemID = visible[next].id
        return selectedItemID
    }

    public var appCount: Int {
        items.filter { $0.source == .appBundle || $0.source == .appStore || $0.source == .system }.count
    }

    public var appStoreCount: Int {
        items.filter { $0.source == .appStore }.count
    }

    public var formulaCount: Int {
        items.filter { $0.source == .homebrewFormula }.count
    }

    public var caskCount: Int {
        items.filter { $0.source == .homebrewCask }.count
    }

    public func clearFilters() {
        searchText = ""
        selectedFilter = .all
    }

    /// Refreshes software inventory using stale-while-revalidate so existing rows and
    /// inspector selection never disappear or cause window/layout jitter mid-refresh.
    public func refresh() async {
        guard !isScanning else { return }
        isScanning = true
        lastError = nil
        progress = ScanProgressEvent(
            stage: "starting",
            message: "正在扫描已安装软件...",
            completedSteps: 0,
            totalSteps: 2,
            discoveredCount: UInt32(items.count)
        )

        do {
            let scanned = try await engine.scanSoftware { [weak self] event in
                Task { @MainActor in
                    self?.progress = event
                }
            }
            self.items = scanned
            self.refreshCount += 1
            reconcileSelection()
        } catch {
            self.lastError = error.localizedDescription
        }

        isScanning = false
    }
}
