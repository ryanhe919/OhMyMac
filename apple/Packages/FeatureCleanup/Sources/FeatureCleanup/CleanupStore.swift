import Foundation
import Observation
import OhMyMacCore

public enum CleanupFilter: Hashable, Identifiable, Sendable {
    case all
    case category(CleanupCategory)

    public var id: String {
        switch self {
        case .all: "all"
        case .category(let cat): cat.rawValue
        }
    }

    public var title: String {
        switch self {
        case .all: "全部"
        case .category(let cat): cat.displayName
        }
    }

    public var systemImage: String {
        switch self {
        case .all: "sparkles"
        case .category(let cat): cat.systemImage
        }
    }

    public static var allCases: [CleanupFilter] {
        [.all] + CleanupCategory.allCases.map { .category($0) }
    }
}

public enum CleanupSortOrder: String, CaseIterable, Identifiable, Sendable {
    case sizeDescending = "按体积降序"
    case inactiveDaysDescending = "按闲置时长"
    case riskThenSize = "按安全级别"
    case nameAscending = "按名称 A–Z"

    public var id: String { rawValue }
}

public struct CleanupExecutionSummary: Equatable, Sendable {
    public let succeededCount: Int
    public let failedCount: Int
    public let freedBytes: UInt64
    public let outcomes: [CleanupActionOutcome]

    public init(
        succeededCount: Int,
        failedCount: Int,
        freedBytes: UInt64,
        outcomes: [CleanupActionOutcome]
    ) {
        self.succeededCount = succeededCount
        self.failedCount = failedCount
        self.freedBytes = freedBytes
        self.outcomes = outcomes
    }
}

@MainActor
@Observable
public final class CleanupStore {
    public private(set) var config: CleanupConfig
    public private(set) var report: CleanupScanReport?
    public private(set) var selectedIDs: Set<String> = []
    public private(set) var isScanning = false
    public private(set) var progress: ScanProgressEvent?
    public private(set) var lastError: String?
    public private(set) var isExecutingCleanup = false
    public private(set) var executionStatusText: String?
    public private(set) var lastExecutionSummary: CleanupExecutionSummary?
    public private(set) var selectionGuardNotice: String?

    public var selectedFilter: CleanupFilter = .all
    public var sortOrder: CleanupSortOrder = .sizeDescending
    public var searchText = ""
    public var showProtectedAndAdvisory = true
    public var selectedItemID: CleanupItem.ID?

    private let engine: any OhMyMacEngineProtocol

    public init(
        engine: any OhMyMacEngineProtocol,
        initialConfig: CleanupConfig? = nil,
        initialReport: CleanupScanReport? = nil,
        initialIsScanning: Bool = false,
        initialProgress: ScanProgressEvent? = nil,
        initialError: String? = nil,
        initialFilter: CleanupFilter = .all,
        initialSelection: CleanupItem.ID? = nil
    ) {
        self.engine = engine
        self.config = initialConfig ?? engine.cleanupConfig()
        let resolvedReport = initialReport ?? engine.cachedCleanupReport()
        self.report = resolvedReport
        self.isScanning = initialIsScanning
        self.progress = initialProgress
        self.lastError = initialError
        self.selectedFilter = initialFilter
        self.selectedItemID = initialSelection

        if let resolvedReport {
            self.selectedIDs = Self.defaultSelection(for: resolvedReport.items)
        }
    }

    public var allItems: [CleanupItem] {
        report?.items ?? []
    }

    public var filteredItems: [CleanupItem] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)

        let filtered = allItems.filter { item in
            if !showProtectedAndAdvisory && !item.isSelectable {
                return false
            }

            switch selectedFilter {
            case .all:
                break
            case .category(let cat):
                guard item.category == cat else { return false }
            }

            guard !query.isEmpty else { return true }
            return item.title.localizedCaseInsensitiveContains(query)
                || item.targetPath.localizedCaseInsensitiveContains(query)
                || item.subcategory.localizedCaseInsensitiveContains(query)
                || item.reason.localizedCaseInsensitiveContains(query)
                || (item.groupTitle?.localizedCaseInsensitiveContains(query) ?? false)
        }

        switch sortOrder {
        case .sizeDescending:
            return filtered.sorted { lhs, rhs in
                if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
                if lhs.groupID != rhs.groupID { return (lhs.groupID ?? "") < (rhs.groupID ?? "") }
                if lhs.isGroupPrimary != rhs.isGroupPrimary { return lhs.isGroupPrimary && !rhs.isGroupPrimary }
                return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
            }
        case .inactiveDaysDescending:
            return filtered.sorted { lhs, rhs in
                let ld = lhs.inactiveDays ?? 0
                let rd = rhs.inactiveDays ?? 0
                if ld != rd { return ld > rd }
                return lhs.sizeBytes > rhs.sizeBytes
            }
        case .riskThenSize:
            return filtered.sorted { lhs, rhs in
                let lr = riskRank(lhs.risk)
                let rr = riskRank(rhs.risk)
                if lr != rr { return lr < rr }
                return lhs.sizeBytes > rhs.sizeBytes
            }
        case .nameAscending:
            return filtered.sorted {
                $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending
            }
        }
    }

    public var selectedItem: CleanupItem? {
        guard let selectedItemID else { return nil }
        return allItems.first(where: { $0.id == selectedItemID })
    }

    public var selectedItems: [CleanupItem] {
        allItems.filter { selectedIDs.contains($0.id) && $0.isSelectable }
    }

    public var selectedTrashItems: [CleanupItem] {
        selectedItems.filter { $0.action == .moveToTrash }
    }

    public var selectedIrreversibleCLIItems: [CleanupItem] {
        selectedItems.filter { $0.action.isIrreversibleCLI }
    }

    public var selectedCount: Int {
        selectedItems.count
    }

    public var selectedBytes: UInt64 {
        selectedItems.reduce(0) { $0 + $1.sizeBytes }
    }

    public var totalReclaimableBytes: UInt64 {
        report?.totalReclaimableBytes ?? 0
    }

    public func summary(for category: CleanupCategory) -> CategorySummary? {
        report?.categorySummaries.first(where: { $0.category == category })
    }

    public func bytes(for categories: [CleanupCategory]) -> UInt64 {
        categories.reduce(0) { acc, cat in
            acc + (summary(for: cat)?.reclaimableBytes ?? 0)
        }
    }

    public func itemCount(for categories: [CleanupCategory]) -> Int {
        categories.reduce(0) { acc, cat in
            acc + Int(summary(for: cat)?.itemCount ?? 0)
        }
    }

    public func siblings(for item: CleanupItem) -> [CleanupItem] {
        guard let groupID = item.groupID else { return [] }
        return allItems.filter { $0.groupID == groupID }
    }

    /// Ensures duplicate file groups always keep at least 1 unselected copy.
    public func canSelect(_ item: CleanupItem) -> Bool {
        guard item.isSelectable else { return false }
        if selectedIDs.contains(item.id) { return true }

        if item.category == .duplicateFiles, let groupID = item.groupID {
            let groupMembers = allItems.filter { $0.groupID == groupID }
            if groupMembers.count >= 2 {
                let remainingUnselectedAfterSelect = groupMembers.filter {
                    $0.id != item.id && !selectedIDs.contains($0.id)
                }
                if remainingUnselectedAfterSelect.isEmpty {
                    return false
                }
            }
        }
        return true
    }

    public func toggleSelection(for item: CleanupItem) {
        selectionGuardNotice = nil
        guard item.isSelectable else { return }

        if selectedIDs.contains(item.id) {
            selectedIDs.remove(item.id)
        } else if canSelect(item) {
            selectedIDs.insert(item.id)
        } else {
            selectionGuardNotice = "重复文件组必须至少保留 1 份副本：请先取消勾选同组其他副本后再切换。"
        }
    }

    public func selectAllSafeInCurrentFilter() {
        selectionGuardNotice = nil
        for item in filteredItems where item.risk == .safe && !item.isGroupPrimary && item.isSelectable {
            if canSelect(item) {
                selectedIDs.insert(item.id)
            }
        }
    }

    public func clearSelectionInCurrentFilter() {
        selectionGuardNotice = nil
        let visibleIDs = Set(filteredItems.map(\.id))
        selectedIDs.subtract(visibleIDs)
    }

    public func clearFilters() {
        searchText = ""
        selectedFilter = .all
        showProtectedAndAdvisory = true
    }

    public func dismissExecutionSummary() {
        lastExecutionSummary = nil
    }

    public func dismissGuardNotice() {
        selectionGuardNotice = nil
    }

    // MARK: - Scan & Config Persistence

    public func scan() async {
        guard !isScanning && !isExecutingCleanup else { return }
        isScanning = true
        lastError = nil
        selectionGuardNotice = nil
        progress = ScanProgressEvent(
            stage: "init",
            message: "正在检测活跃进程、常驻服务与 Docker 环境...",
            completedSteps: 0,
            totalSteps: UInt32(max(config.enabledCategories.count + 1, 1)),
            discoveredCount: UInt32(allItems.count)
        )

        do {
            let nextReport = try await engine.scanDeepCleanup(config: config) { [weak self] event in
                Task { @MainActor in
                    self?.progress = event
                }
            }
            self.report = nextReport
            self.selectedIDs = Self.defaultSelection(for: nextReport.items)
            if let currentID = selectedItemID,
               !nextReport.items.contains(where: { $0.id == currentID })
            {
                self.selectedItemID = nil
            }
        } catch {
            self.lastError = error.localizedDescription
        }

        isScanning = false
    }

    public func saveConfig(_ next: CleanupConfig) {
        do {
            let saved = try engine.saveCleanupConfig(next)
            self.config = saved
            self.lastError = nil
        } catch {
            self.lastError = "保存设置失败：\(error.localizedDescription)"
        }
    }

    public func resetDefaultConfig() {
        saveConfig(CleanupConfig())
    }

    public func ignoreItem(_ item: CleanupItem) {
        let key = item.isFilesystemPath ? item.targetPath : item.resourceID
        do {
            let updated = try engine.addCleanupIgnoredPath(key)
            self.config = updated
            removeItemsFromLocalReport(ids: [item.id])
            if selectedItemID == item.id {
                selectedItemID = nil
            }
        } catch {
            self.lastError = "加入忽略名单失败：\(error.localizedDescription)"
        }
    }

    // MARK: - Cleanup Execution

    public func executeSelectedCleanup() async -> CleanupExecutionSummary {
        let targets = selectedItems
        guard !targets.isEmpty, !isExecutingCleanup else {
            return CleanupExecutionSummary(succeededCount: 0, failedCount: 0, freedBytes: 0, outcomes: [])
        }

        isExecutingCleanup = true
        executionStatusText = "正在准备清理 \(targets.count) 项..."
        var outcomes: [CleanupActionOutcome] = []
        var succeededIDs: Set<String> = []
        var freedBytes: UInt64 = 0

        for (idx, item) in targets.enumerated() {
            executionStatusText = "正在清理 (\(idx + 1)/\(targets.count))：\(item.title)"

            if item.action == .moveToTrash {
                do {
                    _ = try MacOSHostServices.moveToTrash(path: item.targetPath, validatedBy: engine)
                    succeededIDs.insert(item.id)
                    freedBytes += item.sizeBytes
                    outcomes.append(
                        CleanupActionOutcome(
                            itemID: item.id,
                            succeeded: true,
                            reclaimedBytes: item.sizeBytes,
                            message: "已安全移入废纸篓：\(item.title)"
                        )
                    )
                } catch {
                    outcomes.append(
                        CleanupActionOutcome(
                            itemID: item.id,
                            succeeded: false,
                            reclaimedBytes: 0,
                            message: "移入废纸篓失败（\(item.title)）：\(error.localizedDescription)"
                        )
                    )
                }
            } else if item.action.isIrreversibleCLI {
                let req = CleanupActionRequest(
                    itemID: item.id,
                    action: item.action,
                    resourceID: item.resourceID,
                    targetPath: item.targetPath
                )
                let outcome = await engine.executeCleanupAction(req)
                if outcome.succeeded {
                    succeededIDs.insert(item.id)
                    freedBytes += item.sizeBytes
                    outcomes.append(
                        CleanupActionOutcome(
                            itemID: item.id,
                            succeeded: true,
                            reclaimedBytes: item.sizeBytes,
                            message: outcome.message
                        )
                    )
                } else {
                    outcomes.append(outcome)
                }
            }
        }

        if !succeededIDs.isEmpty {
            removeItemsFromLocalReport(ids: succeededIDs)
        }

        let summary = CleanupExecutionSummary(
            succeededCount: succeededIDs.count,
            failedCount: outcomes.count - succeededIDs.count,
            freedBytes: freedBytes,
            outcomes: outcomes
        )
        self.lastExecutionSummary = summary
        self.executionStatusText = nil
        self.isExecutingCleanup = false
        return summary
    }

    // MARK: - Helpers

    private func removeItemsFromLocalReport(ids: Set<String>) {
        selectedIDs.subtract(ids)
        if let currentID = selectedItemID, ids.contains(currentID) {
            selectedItemID = nil
        }
        guard let current = report else { return }

        var remaining = current.items.filter { !ids.contains($0.id) }

        // If a duplicate/installer group now has only 1 file left, drop the singleton primary entry
        // because there is no longer a duplicate or multi-version redundancy.
        var groupCounts: [String: Int] = [:]
        for item in remaining where (item.category == .duplicateFiles || item.category == .oldInstallers) {
            if let gid = item.groupID {
                groupCounts[gid, default: 0] += 1
            }
        }
        remaining.removeAll { item in
            guard (item.category == .duplicateFiles || item.category == .oldInstallers),
                  let gid = item.groupID
            else {
                return false
            }
            return (groupCounts[gid] ?? 0) <= 1 && item.isGroupPrimary
        }

        var totalReclaimable: UInt64 = 0
        var safeReclaimable: UInt64 = 0
        var summaries: [CategorySummary] = []

        for cat in CleanupCategory.allCases {
            let oldNote = current.categorySummaries.first(where: { $0.category == cat })?.statusNote
            var count: UInt32 = 0
            var bytes: UInt64 = 0
            var protectedCount: UInt32 = 0

            for item in remaining where item.category == cat {
                count += 1
                if !item.isSelectable {
                    protectedCount += 1
                    continue
                }
                if item.isGroupPrimary { continue }
                bytes += item.sizeBytes
                if item.recommendedSelected {
                    safeReclaimable += item.sizeBytes
                }
            }
            totalReclaimable += bytes
            summaries.append(
                CategorySummary(
                    category: cat,
                    itemCount: count,
                    reclaimableBytes: bytes,
                    protectedCount: protectedCount,
                    statusNote: oldNote
                )
            )
        }

        self.report = CleanupScanReport(
            items: remaining,
            categorySummaries: summaries,
            totalReclaimableBytes: totalReclaimable,
            safeReclaimableBytes: safeReclaimable,
            scannedProjectRoots: current.scannedProjectRoots,
            scannedDirectories: current.scannedDirectories,
            dockerRuntime: current.dockerRuntime,
            dockerAvailable: current.dockerAvailable,
            warnings: current.warnings,
            durationMs: current.durationMs
        )
    }

    private static func defaultSelection(for items: [CleanupItem]) -> Set<String> {
        Set(
            items
                .filter { $0.recommendedSelected && $0.isSelectable && !$0.isGroupPrimary }
                .map(\.id)
        )
    }

    private func riskRank(_ risk: CleanupRiskLevel) -> Int {
        switch risk {
        case .safe: 0
        case .reviewRequired: 1
        case .protected: 2
        }
    }
}
