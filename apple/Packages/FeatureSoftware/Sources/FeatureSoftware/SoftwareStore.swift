import Darwin
import Foundation
import Observation
import OhMyMacCore
import Synchronization

/// Top-level workspace modes inside the Application Management hub (Stitch Screens 11–15).
public enum AppManagementMode: String, CaseIterable, Identifiable, Sendable {
  case allApps
  case updates
  case spaceCleanup

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .allApps: L10n.tr("software.mode.allApps")
    case .updates: L10n.tr("software.mode.updates")
    case .spaceCleanup: L10n.tr("software.mode.spaceCleanup")
    }
  }
}

/// Smart insight quick-filter overlay on All Apps.
public enum QuickInsightFilter: Equatable, Sendable {
  case none
  case updatable
  case largeOrUnused
}

/// Preset selected when entering the deep associated files & reset cleaner.
public enum CleanerInitialPreset: String, Sendable {
  case cachesOnly
  case resetApp
  case fullUninstall
}

/// Filter tabs for the All Apps inventory. Preserves `.apps` for legacy test compatibility
/// while exposing all 5 distinct macOS sources in `managerFilters`.
public enum SoftwareFilter: String, CaseIterable, Identifiable, Sendable {
  case all
  case apps
  case appStore
  case independent
  case brewCask
  case brewFormula
  case system

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .all: L10n.tr("software.filter.all")
    case .apps: L10n.tr("software.filter.apps")
    case .appStore: L10n.tr("software.filter.appStore")
    case .independent: L10n.tr("software.filter.independent")
    case .brewCask: L10n.tr("software.filter.brewCask")
    case .brewFormula: L10n.tr("software.filter.brewFormula")
    case .system: L10n.tr("software.filter.system")
    }
  }

  /// The 6 primary source capsules displayed in the Application Management toolbar.
  public static let managerFilters: [SoftwareFilter] = [
    .all, .appStore, .independent, .brewCask, .brewFormula, .system,
  ]

  public var systemImage: String {
    switch self {
    case .all: "square.grid.2x2"
    case .apps: "app.dashed"
    case .appStore: "bag"
    case .independent: "arrow.down.app"
    case .brewCask: "shippingbox"
    case .brewFormula: "terminal"
    case .system: "apple.logo"
    }
  }
}

public enum UpdateChannelFilter: String, CaseIterable, Identifiable, Sendable {
  case allOutdated
  case brewCask
  case brewFormula
  case appStore
  case independent
  case upToDate
  case pinnedOrIgnored
  case unsupported

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .allOutdated: L10n.tr("software.channelFilter.allOutdated")
    case .brewCask: L10n.tr("software.filter.brewCask")
    case .brewFormula: L10n.tr("software.filter.brewFormula")
    case .appStore: L10n.tr("software.filter.appStore")
    case .independent: L10n.tr("software.filter.independent")
    case .upToDate: L10n.tr("software.channelFilter.upToDate")
    case .pinnedOrIgnored: L10n.tr("software.channelFilter.pinnedOrIgnored")
    case .unsupported: L10n.tr("software.channelFilter.unsupported")
    }
  }
}

public enum SoftwareSortOrder: String, CaseIterable, Identifiable, Sendable {
  case nameAscending
  case sourceThenName
  case sizeDescending
  case updateFirst

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .nameAscending: L10n.tr("software.sort.name")
    case .sourceThenName: L10n.tr("software.sort.source")
    case .sizeDescending: L10n.tr("software.sort.size")
    case .updateFirst: L10n.tr("software.sort.update")
    }
  }
}

/// Per-item progress state during a Homebrew / Sparkle / mas single or batch upgrade queue.
public enum BrewUpgradeItemState: Equatable, Sendable {
  case queued(position: Int, total: Int)
  case running(stage: String, progress: Double)
  case succeeded
  case failed(message: String)
  case cancelled
}

/// Active administrator-authorization prompt displayed when Homebrew, `.pkg`, or `launchctl` invokes `sudo -A`.
public struct PendingSudoPrompt: Identifiable, Sendable {
  public let id = UUID()
  public let operationID: String
  public let item: SoftwareItem
  public let prompt: String
  public let attempt: UInt32
  public let isRetry: Bool
  public let commandPreview: String?
  public let allowsTerminalFallback: Bool
  public let allowsSessionRemember: Bool

  public init(
    operationID: String,
    item: SoftwareItem,
    prompt: String,
    attempt: UInt32,
    isRetry: Bool = false,
    commandPreview: String? = nil,
    allowsTerminalFallback: Bool = true,
    allowsSessionRemember: Bool = true
  ) {
    self.operationID = operationID
    self.item = item
    self.prompt = prompt
    self.attempt = attempt
    self.isRetry = isRetry
    self.commandPreview = commandPreview
    self.allowsTerminalFallback = allowsTerminalFallback
    self.allowsSessionRemember = allowsSessionRemember
  }
}

/// Confirmation request for safe Trash removal (with Running-App Guard and Reset/Uninstall risk metadata).
public struct TrashConfirmationRequest: Identifiable, Sendable {
  public let id = UUID()
  public let title: String
  public let subtitle: String
  public let isDestructiveUninstall: Bool
  public let isDestructiveReset: Bool
  public let artifacts: [AssociatedArtifact]
  public let relatedApps: [SoftwareItem]
  public let runningApps: [SoftwareItem]

  public init(
    title: String,
    subtitle: String,
    isDestructiveUninstall: Bool,
    isDestructiveReset: Bool = false,
    artifacts: [AssociatedArtifact],
    relatedApps: [SoftwareItem],
    runningApps: [SoftwareItem]
  ) {
    self.title = title
    self.subtitle = subtitle
    self.isDestructiveUninstall = isDestructiveUninstall
    self.isDestructiveReset = isDestructiveReset
    self.artifacts = artifacts
    self.relatedApps = relatedApps
    self.runningApps = runningApps
  }

  public var isDestructiveAction: Bool {
    isDestructiveUninstall || isDestructiveReset
  }
}

@MainActor
@Observable
public final class SoftwareStore {
  public private(set) var items: [SoftwareItem] = []
  public private(set) var isScanning = false
  public private(set) var progress: ScanProgressEvent?
  public private(set) var lastError: String?
  public private(set) var refreshCount = 0

  // Navigation & Filtering
  public var mode: AppManagementMode = .allApps
  public var searchText = ""
  public var selectedFilter: SoftwareFilter = .all
  public var quickInsight: QuickInsightFilter = .none
  public var sortOrder: SoftwareSortOrder = .nameAscending
  public var showFormulaDependencies = false
  public var inspectingFilesForAppID: SoftwareItem.ID?
  public var pendingInitialCleanerPreset: CleanerInitialPreset = .cachesOnly

  // Batch multi-select mode on All Apps
  public var isBatchSelectionMode = false
  public var batchSelectedAppIDs: Set<SoftwareItem.ID> = []

  // Keyboard & Selection tracking
  public private(set) var focusedItemID: SoftwareItem.ID?
  public var selectedItemID: SoftwareItem.ID? {
    didSet {
      if let selectedItemID { focusedItemID = selectedItemID }
    }
  }

  // Running Applications Snapshot
  public private(set) var runningBundleIDs: Set<String> = []
  public private(set) var runningPaths: Set<String> = []

  // Deep Associated Files & Storage Breakdown Cache
  public private(set) var breakdowns: [SoftwareItem.ID: AppStorageBreakdown] = [:]
  public private(set) var loadingBreakdownIDs: Set<SoftwareItem.ID> = []

  // Top 2: Per-App Governance (Background LaunchItems + Read-Only TCC Privacy Permissions)
  public private(set) var launchItemsByAppID: [SoftwareItem.ID: [LaunchItemRecord]] = [:]
  public private(set) var loadingLaunchItemsIDs: Set<SoftwareItem.ID> = []
  public private(set) var tccResultsByAppID: [SoftwareItem.ID: TccInspectionResult] = [:]
  public private(set) var loadingTccIDs: Set<SoftwareItem.ID> = []
  public private(set) var isExecutingGovernanceAction = false

  // Top 1: Update Center State + Pin / Ignore / Auto-Clean
  public private(set) var updateStatuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [:]
  public private(set) var isCheckingUpdates = false
  public private(set) var lastUpdateCheckDate: Date?
  public var greedyBrewCheck = true
  public var updateChannelFilter: UpdateChannelFilter = .allOutdated
  public var selectedUpdateAppIDs: Set<SoftwareItem.ID> = []
  public var focusedUpdateAppID: SoftwareItem.ID?
  public var autoCleanBrewCacheAfterUpgrade: Bool {
    didSet {
      updateRulesStore.autoCleanBrewCacheAfterUpgrade = autoCleanBrewCacheAfterUpgrade
    }
  }
  private var needsFollowUpUpdateCheck = false

  // Live Upgrade / Restore Stream
  public private(set) var activeOperationID: String?
  public private(set) var operationLogs: [OperationLogEvent] = []
  public private(set) var operationProgress: Double = 0
  public private(set) var isUpgrading = false
  public private(set) var upgradeTokensInProgress: Set<String> = []
  public private(set) var upgradeItemStates: [SoftwareItem.ID: BrewUpgradeItemState] = [:]
  public private(set) var activeUpgradeItemID: SoftwareItem.ID?
  public private(set) var activeUpgradeStatusText: String?
  public private(set) var upgradeTotalCount: Int = 0
  public private(set) var upgradeCompletedCount: Int = 0
  public var pendingSudoPrompt: PendingSudoPrompt?
  public var pendingHighRiskAction: PendingHighRiskAction?
  private var isUpgradeCancellationRequested = false
  @ObservationIgnored private var activeUpgradeTask: Task<Void, Never>?
  @ObservationIgnored private var sudoSessionPasswordBytes: [UInt8]?
  @ObservationIgnored private var pendingSudoContinuation: ((String?) -> Void)?
  @ObservationIgnored private var sudoAuthErrorSeenCount: Int = 0
  @ObservationIgnored private var cancelledSudoOperationIDs: Set<String> = []
  @ObservationIgnored public var sudoPasswordValidator:
    @Sendable (String) async -> MacOSHostServices.AdminPasswordValidationResult = MacOSHostServices
      .validateAdminPassword

  // Top 3: Manifest Export & Diff Restore State
  public var isManifestSheetPresented = false
  public var manifestInitialTab: ManifestSheet.Tab = .export
  public private(set) var importedManifestPlan: ManifestRestorePlan?

  // Global Space & Leftovers State
  public private(set) var spaceReport: GlobalSpaceReport?
  public private(set) var isScanningSpace = false
  public var includeSystemAppCaches = true
  public var selectedSpaceArtifactIDs: Set<String> = []
  private var needsFollowUpSpaceScan = false

  // Safe Trash Confirmation & Execution Receipt
  public var pendingTrashRequest: TrashConfirmationRequest?
  public private(set) var isMovingToTrash = false
  public private(set) var lastTrashReceipt: TrashExecutionReport?

  public let engine: any OhMyMacEngineProtocol
  public let updateRulesStore: UpdateRulesStore
  private let updateChecker: UpdateCheckService
  private let sparkleUpdater: SparkleUpdaterService
  public let autoRefreshOnAppear: Bool

  /// True whenever any upgrade, trash, or governance mutation is running (blocks unsafe relaunch).
  public var hasActiveOperations: Bool {
    isUpgrading || isMovingToTrash || isExecutingGovernanceAction
  }

  public var isHomebrewInstalled: Bool {
    engine.isHomebrewInstalled()
  }

  public var isMasInstalled: Bool {
    engine.isMasInstalled()
  }

  public init(
    engine: any OhMyMacEngineProtocol,
    autoRefreshOnAppear: Bool = true,
    updateChecker: UpdateCheckService? = nil,
    sparkleUpdater: SparkleUpdaterService? = nil,
    updateRulesStore: UpdateRulesStore? = nil,
    initialItems: [SoftwareItem]? = nil,
    initialIsScanning: Bool = false,
    initialProgress: ScanProgressEvent? = nil,
    initialError: String? = nil,
    initialSearch: String = "",
    initialFilter: SoftwareFilter = .all,
    initialSelection: SoftwareItem.ID? = nil,
    initialSort: SoftwareSortOrder = .nameAscending,
    initialMode: AppManagementMode = .allApps,
    initialUpdateStatuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [:],
    initialSpaceReport: GlobalSpaceReport? = nil,
    initialBreakdowns: [SoftwareItem.ID: AppStorageBreakdown] = [:],
    initialInspectingFilesForAppID: SoftwareItem.ID? = nil,
    initialOperationLogs: [OperationLogEvent] = [],
    initialIsUpgrading: Bool = false,
    initialOperationProgress: Double = 0,
    initialUpgradeItemStates: [SoftwareItem.ID: BrewUpgradeItemState] = [:],
    initialActiveUpgradeItemID: SoftwareItem.ID? = nil,
    initialActiveUpgradeStatusText: String? = nil,
    initialUpgradeTotalCount: Int = 0,
    initialUpgradeCompletedCount: Int = 0
  ) {
    self.engine = engine
    let rules = updateRulesStore ?? UpdateRulesStore()
    self.updateRulesStore = rules
    self.autoCleanBrewCacheAfterUpgrade = rules.autoCleanBrewCacheAfterUpgrade
    self.updateChecker = updateChecker ?? UpdateCheckService()
    self.sparkleUpdater = sparkleUpdater ?? SparkleUpdaterService()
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
    self.mode = initialMode
    self.updateStatuses = initialUpdateStatuses
    self.spaceReport = initialSpaceReport
    self.breakdowns = initialBreakdowns
    self.inspectingFilesForAppID = initialInspectingFilesForAppID
    self.operationLogs = initialOperationLogs
    self.isUpgrading = initialIsUpgrading
    self.operationProgress = initialOperationProgress
    self.upgradeItemStates = initialUpgradeItemStates
    self.activeUpgradeItemID = initialActiveUpgradeItemID
    self.activeUpgradeStatusText = initialActiveUpgradeStatusText
    self.upgradeTotalCount = initialUpgradeTotalCount
    self.upgradeCompletedCount = initialUpgradeCompletedCount
    if let report = initialSpaceReport {
      self.selectedSpaceArtifactIDs = Self.defaultSafeSpaceSelection(
        from: report, includeSystem: true)
    }
  }

  // MARK: - Visible & Filtered Inventory

  /// Items visible after applying the Formula transitive-dependency visibility preference.
  public var visibleUniverse: [SoftwareItem] {
    if showFormulaDependencies {
      return items
    }
    return items.filter { !$0.isTransitiveFormulaDependency }
  }

  public var transitiveDependencyCount: Int {
    items.filter(\.isTransitiveFormulaDependency).count
  }

  public var filteredItems: [SoftwareItem] {
    let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    let pool = visibleUniverse

    let filtered = pool.filter { item in
      let matchesFilter: Bool =
        switch selectedFilter {
        case .all:
          true
        case .apps:
          item.source == .appBundle || item.source == .appStore || item.source == .system
        case .appStore:
          item.source == .appStore
        case .independent:
          item.source == .appBundle
        case .brewCask:
          item.source == .homebrewCask
        case .brewFormula:
          item.source == .homebrewFormula
        case .system:
          item.source == .system
        }
      guard matchesFilter else { return false }

      switch quickInsight {
      case .none:
        break
      case .updatable:
        guard updateStatus(for: item).isUpdateAvailable else { return false }
      case .largeOrUnused:
        guard item.isLargeOrUnused else { return false }
      }

      if query.isEmpty { return true }
      return item.name.localizedCaseInsensitiveContains(query)
        || item.installPath.localizedCaseInsensitiveContains(query)
        || (item.bundleID?.localizedCaseInsensitiveContains(query) ?? false)
        || (item.brewToken?.localizedCaseInsensitiveContains(query) ?? false)
        || (item.version?.localizedCaseInsensitiveContains(query) ?? false)
    }

    switch sortOrder {
    case .nameAscending:
      return filtered.sorted {
        $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
      }
    case .sourceThenName:
      return filtered.sorted {
        if $0.source.rawValue != $1.source.rawValue {
          return $0.source.rawValue < $1.source.rawValue
        }
        return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
      }
    case .sizeDescending:
      return filtered.sorted {
        switch (totalBytes(for: $0), totalBytes(for: $1)) {
        case (let lhs?, let rhs?) where lhs != rhs: return lhs > rhs
        case (_?, nil): return true
        case (nil, _?): return false
        default: break
        }
        return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
      }
    case .updateFirst:
      return filtered.sorted {
        let lu = updateStatus(for: $0).isUpdateAvailable
        let ru = updateStatus(for: $1).isUpdateAvailable
        if lu != ru { return lu }
        return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
      }
    }
  }

  public var selectedItem: SoftwareItem? {
    guard let selectedItemID else { return nil }
    return items.first(where: { $0.id == selectedItemID })
  }

  public var inspectingFilesItem: SoftwareItem? {
    guard let id = inspectingFilesForAppID else { return nil }
    return items.first(where: { $0.id == id })
  }

  public func totalBytes(for item: SoftwareItem) -> UInt64? {
    if let breakdown = breakdowns[item.id] {
      return breakdown.totalBytes
    }
    if let cache = cacheBytesForApp(item.id), let base = item.diskBytes {
      return base &+ cache
    }
    return item.diskBytes
  }

  public func cacheBytesForApp(_ appID: SoftwareItem.ID) -> UInt64? {
    if let breakdown = breakdowns[appID] {
      return breakdown.cacheBytes
    }
    return spaceReport?.appCacheSummaries.first(where: { $0.appID == appID })?.cacheBytes
  }

  public func updateStatus(for item: SoftwareItem) -> SoftwareUpdateStatus {
    if let status = updateStatuses[item.id] {
      return status
    }
    if item.source == .system {
      return .systemManaged
    }
    return isCheckingUpdates ? .checking : .unchecked
  }

  public func isRunning(_ item: SoftwareItem) -> Bool {
    if let bid = item.bundleID?.lowercased(), runningBundleIDs.contains(bid) {
      return true
    }
    return runningPaths.contains(URL(fileURLWithPath: item.installPath).standardizedFileURL.path)
  }

  // MARK: - Counts & Metrics

  public func count(for filter: SoftwareFilter) -> Int {
    let pool = visibleUniverse
    switch filter {
    case .all: return pool.count
    case .apps: return appCount
    case .appStore: return appStoreCount
    case .independent: return independentCount
    case .brewCask: return caskCount
    case .brewFormula: return formulaCount
    case .system: return systemCount
    }
  }

  public var appCount: Int {
    items.filter { $0.source == .appBundle || $0.source == .appStore || $0.source == .system }.count
  }

  public var appStoreCount: Int {
    items.filter { $0.source == .appStore }.count
  }

  public var independentCount: Int {
    items.filter { $0.source == .appBundle }.count
  }

  public var formulaCount: Int {
    visibleUniverse.filter { $0.source == .homebrewFormula }.count
  }

  public var caskCount: Int {
    items.filter { $0.source == .homebrewCask }.count
  }

  public var systemCount: Int {
    items.filter { $0.source == .system }.count
  }

  public var outdatedItems: [SoftwareItem] {
    visibleUniverse.filter { updateStatus(for: $0).isUpdateAvailable }
  }

  public var outdatedCount: Int {
    outdatedItems.count
  }

  public var adoptableUpToDateItems: [(item: SoftwareItem, token: String)] {
    visibleUniverse.compactMap { item in
      guard item.source == .appBundle,
        let token = updateStatus(for: item).adoptableCaskToken
      else { return nil }
      return (item, token)
    }
  }

  public var largeOrUnusedCount: Int {
    visibleUniverse.filter(\.isLargeOrUnused).count
  }

  public var totalInventoryBytes: UInt64 {
    visibleUniverse.reduce(0) { $0 &+ ($1.diskBytes ?? 0) }
  }

  public var totalCleanableCacheBytes: UInt64 {
    guard let report = spaceReport else { return 0 }
    return report.totalCacheBytes &+ report.totalQuickCleanBytes
  }

  public var totalOrphanBytes: UInt64 {
    spaceReport?.totalOrphanBytes ?? 0
  }

  public func updaterItems(for filter: UpdateChannelFilter) -> [SoftwareItem] {
    let pool = visibleUniverse
    switch filter {
    case .allOutdated:
      return pool.filter { updateStatus(for: $0).isUpdateAvailable }
    case .brewCask:
      return pool.filter { $0.source == .homebrewCask && updateStatus(for: $0).isUpdateAvailable }
    case .brewFormula:
      return pool.filter {
        $0.source == .homebrewFormula && updateStatus(for: $0).isUpdateAvailable
      }
    case .appStore:
      return pool.filter { $0.source == .appStore && updateStatus(for: $0).isUpdateAvailable }
    case .independent:
      return pool.filter { $0.source == .appBundle && updateStatus(for: $0).isUpdateAvailable }
    case .upToDate:
      return pool.filter {
        if case .upToDate = updateStatus(for: $0) { return true }
        return false
      }
    case .pinnedOrIgnored:
      return pool.filter { updateStatus(for: $0).isMutedOrPinned }
    case .unsupported:
      return pool.filter {
        if case .unsupported = updateStatus(for: $0) { return true }
        return false
      }
    }
  }

  // MARK: - Selection & Keyboard Helpers

  public func reconcileSelection() {
    let visibleIDs = Set(filteredItems.map(\.id))
    if let id = selectedItemID, !visibleIDs.contains(id) {
      selectedItemID = nil
    }
    // Audit fix: never leave hidden/filtered-out apps silently selected for batch uninstall.
    batchSelectedAppIDs = batchSelectedAppIDs.intersection(visibleIDs)
  }

  @discardableResult
  public func moveSelection(by delta: Int) -> SoftwareItem.ID? {
    let visible = filteredItems
    guard !visible.isEmpty else { return nil }
    let index =
      visible.firstIndex { $0.id == (selectedItemID ?? focusedItemID) }
      ?? (delta > 0 ? -1 : visible.count)
    let next = min(max(index + delta, 0), visible.count - 1)
    selectedItemID = visible[next].id
    return selectedItemID
  }

  public func clearFilters() {
    searchText = ""
    selectedFilter = .all
    quickInsight = .none
    reconcileSelection()
  }

  public func dismissError() {
    lastError = nil
  }

  public func openDeepFileCleaner(
    for item: SoftwareItem, preset: CleanerInitialPreset = .cachesOnly
  ) {
    selectedItemID = item.id
    pendingInitialCleanerPreset = preset
    inspectingFilesForAppID = item.id
    mode = .allApps
    Task { await loadBreakdown(for: item) }
  }

  public func closeDeepFileCleaner() {
    inspectingFilesForAppID = nil
    pendingInitialCleanerPreset = .cachesOnly
  }

  // MARK: - Async Scanning & Enrichment

  public func refreshRunningApplications() {
    let snapshot = MacOSHostServices.runningApplicationSnapshot()
    runningBundleIDs = snapshot.bundleIDs
    runningPaths = snapshot.paths
  }

  /// Stale-while-revalidate full refresh + background space & update enrichment.
  public func refresh(triggerBackgroundEnrichment: Bool = true) async {
    guard !isScanning else { return }
    isScanning = true
    lastError = nil
    refreshRunningApplications()
    progress = ScanProgressEvent(
      stage: "starting",
      message: L10n.tr("software.progress.scanning"),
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

      if let selected = selectedItem {
        Task { await loadBreakdown(for: selected, force: true) }
        Task { await loadGovernance(for: selected, force: true) }
      }

      if triggerBackgroundEnrichment {
        Task { await loadGlobalSpace(force: true) }
        Task { await checkUpdates() }
      }
    } catch {
      self.lastError = error.localizedDescription
    }

    isScanning = false
  }

  public func loadBreakdown(for item: SoftwareItem, force: Bool = false) async {
    if !force, breakdowns[item.id] != nil { return }
    guard !loadingBreakdownIDs.contains(item.id) else { return }
    loadingBreakdownIDs.insert(item.id)
    defer { loadingBreakdownIDs.remove(item.id) }

    do {
      let breakdown = try await engine.inspectAppStorage(appID: item.id)
      breakdowns[item.id] = breakdown
    } catch {
      // Keep UI calm; item may have been removed mid-flight
    }
  }

  /// Loads background LaunchAgents/Daemons/LoginItems and read-only TCC permissions for `item`.
  public func loadGovernance(for item: SoftwareItem, force: Bool = false) async {
    if force || launchItemsByAppID[item.id] == nil {
      if !loadingLaunchItemsIDs.contains(item.id) {
        loadingLaunchItemsIDs.insert(item.id)
        defer { loadingLaunchItemsIDs.remove(item.id) }
        if let records = try? await engine.inspectAppLaunchItems(appID: item.id) {
          launchItemsByAppID[item.id] = records
        }
      }
    }

    if let bid = item.bundleID, !bid.isEmpty, force || tccResultsByAppID[item.id] == nil {
      if !loadingTccIDs.contains(item.id) {
        loadingTccIDs.insert(item.id)
        defer { loadingTccIDs.remove(item.id) }
        let tcc = await TccPermissionInspector.inspect(bundleID: bid)
        tccResultsByAppID[item.id] = tcc
      }
    }
  }

  public func loadGlobalSpace(force: Bool = false) async {
    if !force, spaceReport != nil { return }
    if isScanningSpace {
      if force { needsFollowUpSpaceScan = true }
      return
    }
    isScanningSpace = true
    defer { isScanningSpace = false }

    repeat {
      needsFollowUpSpaceScan = false
      do {
        let report = try await engine.scanGlobalSpace()
        self.spaceReport = report
        self.selectedSpaceArtifactIDs = Self.defaultSafeSpaceSelection(
          from: report,
          includeSystem: includeSystemAppCaches
        )
      } catch {
        // Non-fatal background enrichment
      }
    } while needsFollowUpSpaceScan
  }

  public func checkUpdates() async {
    guard !items.isEmpty else { return }
    if isCheckingUpdates {
      needsFollowUpUpdateCheck = true
      return
    }
    isCheckingUpdates = true
    defer { isCheckingUpdates = false }

    repeat {
      needsFollowUpUpdateCheck = false
      let statuses = await updateChecker.checkUpdates(
        for: items,
        engine: engine,
        greedyBrew: greedyBrewCheck,
        rulesStore: updateRulesStore
      )
      self.updateStatuses = statuses
      self.lastUpdateCheckDate = Date()

      // Prune stale `.failed` badges once an app has become `.upToDate` or `.pinned`/`.ignored`.
      for (id, state) in upgradeItemStates {
        if case .failed = state, let st = statuses[id], !st.isUpdateAvailable {
          upgradeItemStates.removeValue(forKey: id)
        }
      }

      // Safety audit fix: only auto-preselect standard Brew/MAS upgrades; do NOT silently preselect
      // `--force` Cask adoption or Route B Sparkle replacement without explicit user selection.
      let defaultSafeUpgradable = outdatedItems.filter { item in
        switch updateStatus(for: item).executionPlan {
        case .brewUpgrade, .masUpgrade: return true
        case .brewCaskAdopt, .sparkleDirect, .openExternal: return false
        }
      }
      self.selectedUpdateAppIDs = Set(defaultSafeUpgradable.map(\.id))
      if focusedUpdateAppID == nil {
        self.focusedUpdateAppID = outdatedItems.first?.id
      }
    } while needsFollowUpUpdateCheck
  }

  // MARK: - Top 1: Pin / Unpin & Ignore Rules

  public func toggleBrewPin(for item: SoftwareItem) async {
    guard let token = item.brewToken, !token.isEmpty else { return }
    let isCask = item.source == .homebrewCask
    let targetPin = !item.isPinned
    do {
      let ok = try await engine.runBrewPin(token: token, isCask: isCask, pin: targetPin)
      if ok {
        await refresh(triggerBackgroundEnrichment: false)
        await checkUpdates()
      } else {
        let actionWord =
          targetPin ? L10n.tr("updates.menu.pin") : L10n.tr("updates.action.unpin")
        lastError = L10n.tr("store.error.pinFailed", actionWord, item.name, token)
      }
    } catch {
      lastError = error.localizedDescription
    }
  }

  public func ignoreCurrentUpdateVersion(for item: SoftwareItem) async {
    guard let latest = updateStatus(for: item).latestVersion, !latest.isEmpty else { return }
    updateRulesStore.setRule(
      UserUpdateRule(
        targetKey: item.stableRuleKey, appName: item.name, kind: .ignoreVersion(latest))
    )
    selectedUpdateAppIDs.remove(item.id)
    await checkUpdates()
  }

  public func ignoreAllUpdates(for item: SoftwareItem) async {
    updateRulesStore.setRule(
      UserUpdateRule(targetKey: item.stableRuleKey, appName: item.name, kind: .ignoreAll)
    )
    selectedUpdateAppIDs.remove(item.id)
    await checkUpdates()
  }

  public func restoreIgnoredRule(for item: SoftwareItem) async {
    updateRulesStore.removeRule(for: item.stableRuleKey)
    await checkUpdates()
  }

  // MARK: - High-Risk Secondary Confirmation Gateways (Mandatory User Confirmation)

  /// Opens secondary confirmation sheet for single or batch app upgrades (Brew, Route A, Route B, MAS).
  public func requestUpgradeConfirmation(for targets: [SoftwareItem]) {
    guard !isUpgrading, !isMovingToTrash else {
      lastError = L10n.tr("store.error.busy")
      return
    }
    refreshRunningApplications()
    let runnable = targets.filter {
      let st = updateStatus(for: $0)
      return st.isUpdateAvailable && st.supportsInAppUpgrade
    }
    guard !runnable.isEmpty else { return }

    var hasForceAdopt = false
    var hasSparkle = false
    var hasAdmin = false
    var hasRunning = false

    let summaries: [PendingHighRiskAction.TargetSummary] = runnable.map { item in
      let status = updateStatus(for: item)
      let plan = status.executionPlan
      let running = isRunning(item)
      if running { hasRunning = true }
      let requiresAdmin = item.requiresAdminUpgrade || status.requiresAdminExecution
      if requiresAdmin { hasAdmin = true }

      let latest = status.latestVersion ?? "—"
      let current = item.version ?? "—"
      let badge: String
      let detail: String
      let cmd: String?

      switch plan {
      case .brewUpgrade(let token, let isCask):
        badge = isCask ? "Brew Cask" : "Formula"
        detail = L10n.tr("store.confirm.upgrade.detailBrew", current, latest)
        cmd = isCask ? "brew upgrade --cask \(token)" : "brew upgrade \(token)"
      case .brewCaskAdopt(let token, _, let force):
        if force { hasForceAdopt = true }
        badge =
          force
          ? L10n.tr("store.confirm.upgrade.badgeAdoptForce")
          : L10n.tr("store.confirm.upgrade.badgeAdoptClean")
        detail = L10n.tr("store.confirm.upgrade.detailAdopt", current, latest, token)
        let parent = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
        cmd = MacOSHostServices.formatBrewCommandPreview(
          token: token,
          isCask: true,
          isAdoptCask: true,
          forceOverwrite: force,
          appdir: parent == "/Applications" ? nil : parent
        )
      case .masUpgrade(let appID):
        badge = "App Store"
        detail = L10n.tr("store.confirm.upgrade.detailMas", current, latest)
        cmd = "mas upgrade \(appID)"
      case .sparkleDirect(let url, _, _, _, _):
        hasSparkle = true
        badge = L10n.tr("store.confirm.upgrade.badgeSparkle")
        detail = L10n.tr("store.confirm.upgrade.detailSparkle", current, latest)
        cmd = url.absoluteString
      case .openExternal:
        badge = L10n.tr("store.confirm.upgrade.badgeExternal")
        detail = L10n.tr("store.confirm.upgrade.detailExternal")
        cmd = nil
      }

      return PendingHighRiskAction.TargetSummary(
        id: item.id,
        name: item.name,
        badge: badge,
        detail: detail,
        commandPreview: cmd,
        requiresAdmin: requiresAdmin,
        isRunning: running
      )
    }

    var warnings: [String] = []
    if hasForceAdopt {
      warnings.append(L10n.tr("store.confirm.upgrade.warnAdopt"))
    }
    if hasSparkle {
      warnings.append(L10n.tr("store.confirm.upgrade.warnSparkle"))
    }
    if hasRunning {
      warnings.append(L10n.tr("store.confirm.upgrade.warnRunning"))
    }
    if hasAdmin {
      warnings.append(L10n.tr("store.confirm.upgrade.warnAdmin"))
    }
    if warnings.isEmpty {
      warnings.append(L10n.tr("store.confirm.upgrade.warnDefault"))
    }

    let isElevatedDestructive = hasForceAdopt || hasSparkle
    pendingHighRiskAction = PendingHighRiskAction(
      title: runnable.count == 1
        ? L10n.tr("store.confirm.upgrade.singleTitle", runnable[0].name)
        : L10n.tr("store.confirm.upgrade.batchTitle", runnable.count),
      subtitle: L10n.tr("store.confirm.upgrade.subtitle"),
      riskLevel: isElevatedDestructive ? .destructive : .elevated,
      confirmButtonTitle: runnable.count == 1
        ? L10n.tr("store.confirm.upgrade.singleButton")
        : L10n.tr("store.confirm.upgrade.batchButton", runnable.count),
      warnings: warnings,
      targets: summaries,
      copyableCommand: summaries.count == 1 ? summaries[0].commandPreview : nil,
      kind: .upgradeItems(runnable)
    )
  }

  /// Top 1: Confirmed non-destructive `--adopt` for an independent app that is already up to date.
  public func requestAdoptUpToDateCask(for item: SoftwareItem, token: String) {
    guard !isUpgrading, !isMovingToTrash else {
      lastError = L10n.tr("store.error.busy")
      return
    }
    let parent = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
    let appdir = parent == "/Applications" ? nil : parent
    let preview = MacOSHostServices.formatBrewCommandPreview(
      token: token,
      isCask: true,
      isAdoptCask: true,
      forceOverwrite: false,
      appdir: appdir
    )
    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.adopt.title", item.name),
      subtitle: L10n.tr("store.confirm.adopt.subtitle"),
      riskLevel: .elevated,
      confirmButtonTitle: L10n.tr("store.confirm.adopt.button"),
      warnings: [
        L10n.tr("store.confirm.adopt.warn1"),
        L10n.tr("store.confirm.adopt.warn2"),
      ],
      targets: [
        .init(
          id: item.id,
          name: item.name,
          badge: L10n.tr("store.confirm.adopt.badge"),
          detail: L10n.tr("store.confirm.adopt.detail", token, item.version ?? "—"),
          commandPreview: preview,
          requiresAdmin: item.requiresAdminUpgrade,
          isRunning: isRunning(item)
        )
      ],
      copyableCommand: preview,
      kind: .adoptUpToDateCask(item: item, token: token)
    )
  }

  /// Audit P0 fix: Confirmed Terminal `.command` launch with exact preview & copy option.
  public func requestOpenUpgradeInTerminal(for item: SoftwareItem) {
    let token: String
    let isCask: Bool
    let isAdopt: Bool
    let forceOverwrite: Bool
    let appdir: String?

    if case .brewCaskAdopt(let t, _, let force) = updateStatus(for: item).executionPlan {
      token = t
      isCask = true
      isAdopt = true
      forceOverwrite = force
      let parent = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
      appdir = parent == "/Applications" ? nil : parent
    } else if let t = item.brewToken, !t.isEmpty {
      token = t
      isCask = item.source == .homebrewCask
      isAdopt = false
      forceOverwrite = false
      appdir = nil
    } else {
      return
    }

    let preview = MacOSHostServices.formatBrewCommandPreview(
      token: token,
      isCask: isCask,
      isAdoptCask: isAdopt,
      forceOverwrite: forceOverwrite,
      appdir: appdir
    )

    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.terminal.title"),
      subtitle: L10n.tr("store.confirm.terminal.subtitle"),
      riskLevel: .elevated,
      confirmButtonTitle: L10n.tr("store.confirm.terminal.button"),
      warnings: [
        L10n.tr("store.confirm.terminal.warn1"),
        L10n.tr("store.confirm.terminal.warn2"),
      ],
      targets: [
        .init(
          id: item.id,
          name: item.name,
          badge: isAdopt
            ? L10n.tr("store.confirm.terminal.badgeAdopt")
            : (isCask
              ? L10n.tr("store.confirm.terminal.badgeCask")
              : L10n.tr("store.confirm.terminal.badgeFormula")),
          detail: item.installPath,
          commandPreview: preview,
          requiresAdmin: item.requiresAdminUpgrade,
          isRunning: isRunning(item)
        )
      ],
      copyableCommand: preview,
      kind: .openTerminalUpgrade(
        item: item,
        token: token,
        isCask: isCask,
        isAdoptCask: isAdopt,
        forceOverwrite: forceOverwrite,
        appdir: appdir,
        commandPreview: preview
      )
    )
  }

  /// Top 2: Confirmed enable/disable of a macOS LaunchAgent / LaunchDaemon via `launchctl`.
  public func requestToggleLaunchItem(app: SoftwareItem, record: LaunchItemRecord, enabled: Bool) {
    guard !isExecutingGovernanceAction else { return }
    let uid = getuid()
    let domain = record.scope == .globalDaemon ? "system" : "gui/\(uid)"
    let actionWord =
      enabled ? L10n.tr("inspector.launch.enable") : L10n.tr("inspector.launch.disable")
    let cmdPreview =
      enabled
      ? "\(record.requiresAdmin ? "sudo " : "")launchctl enable \(domain)/\(record.label) && launchctl bootstrap \(domain) \(record.plistPath)"
      : "\(record.requiresAdmin ? "sudo " : "")launchctl bootout \(domain) \(record.plistPath) && launchctl disable \(domain)/\(record.label)"

    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.launch.title", actionWord),
      subtitle: "\(app.name) · \(record.scope.displayName)",
      riskLevel: record.scope == .globalDaemon || !enabled ? .destructive : .elevated,
      confirmButtonTitle: L10n.tr("store.confirm.launch.button", actionWord),
      warnings: [
        enabled
          ? L10n.tr("store.confirm.launch.warnEnable")
          : L10n.tr("store.confirm.launch.warnDisable"),
        record.requiresAdmin
          ? L10n.tr("store.confirm.launch.warnAdmin")
          : L10n.tr("store.confirm.launch.warnUser"),
      ],
      targets: [
        .init(
          id: record.id,
          name: record.label,
          badge: record.scope.displayName,
          detail: record.shortPlistPath,
          commandPreview: record.program,
          requiresAdmin: record.requiresAdmin,
          isRunning: record.isLoaded
        )
      ],
      copyableCommand: cmdPreview,
      kind: .toggleLaunchItem(app: app, record: record, targetEnabled: enabled)
    )
  }

  /// Top 2: Confirmed TCC privacy permission reset via `/usr/bin/tccutil reset`.
  public func requestResetTccPermission(app: SoftwareItem, permission: TccPermissionRecord) {
    guard let bid = app.bundleID, !bid.isEmpty,
      let tccName = permission.tccutilServiceName
    else { return }
    let cmdPreview = "/usr/bin/tccutil reset \(tccName) \(bid)"
    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.tcc.title", permission.displayName),
      subtitle: "\(app.name) (\(bid))",
      riskLevel: .destructive,
      confirmButtonTitle: L10n.tr("store.confirm.tcc.button"),
      warnings: [
        L10n.tr("store.confirm.tcc.warn1"),
        L10n.tr("store.confirm.tcc.warn2"),
      ],
      targets: [
        .init(
          id: permission.id,
          name: permission.displayName,
          badge: permission.scope.displayName,
          detail: "Bundle ID: \(bid)",
          commandPreview: cmdPreview,
          requiresAdmin: false,
          isRunning: isRunning(app)
        )
      ],
      copyableCommand: cmdPreview,
      kind: .resetTccPermission(app: app, permission: permission)
    )
  }

  /// Top 3: Confirmed installation of `mas` CLI via Homebrew.
  public func requestInstallMasCLI() {
    guard isHomebrewInstalled, !isUpgrading, !isMovingToTrash else { return }
    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.mas.title"),
      subtitle: L10n.tr("store.confirm.mas.subtitle"),
      riskLevel: .elevated,
      confirmButtonTitle: L10n.tr("store.confirm.mas.button"),
      warnings: [
        L10n.tr("store.confirm.mas.warn1"),
        L10n.tr("store.confirm.mas.warn2"),
      ],
      targets: [
        .init(
          id: "brew:formula:mas",
          name: "mas",
          badge: "Homebrew Formula",
          detail: "Mac App Store CLI",
          commandPreview: "brew install mas"
        )
      ],
      copyableCommand: "brew install mas",
      kind: .installMasCLI
    )
  }

  /// Top 3: Confirmed batch restore from an imported `OhMyMacManifest`.
  public func requestManifestRestore(items restoreItems: [ManifestRestoreItem]) {
    guard !restoreItems.isEmpty, !isUpgrading, !isMovingToTrash else { return }
    let targets: [PendingHighRiskAction.TargetSummary] = restoreItems.map { item in
      let badge: String
      switch item.action {
      case .installFormula: badge = "Brew Formula"
      case .installCask: badge = "Brew Cask"
      case .installMas: badge = "App Store"
      case .manualLink: badge = L10n.tr("store.confirm.restore.badgeManual")
      }
      return .init(
        id: item.id,
        name: item.name,
        badge: badge,
        detail: item.detail,
        commandPreview: item.detail
      )
    }

    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.restore.title", restoreItems.count),
      subtitle: L10n.tr("store.confirm.restore.subtitle"),
      riskLevel: .destructive,
      confirmButtonTitle: L10n.tr("store.confirm.restore.button", restoreItems.count),
      warnings: [
        L10n.tr("store.confirm.restore.warn1"),
        L10n.tr("store.confirm.restore.warn2"),
      ],
      targets: targets,
      kind: .manifestRestore(restoreItems)
    )
  }

  /// Audit fix: Mid-install cancel confirmation when installation phase is underway.
  public func requestCancelActiveUpgrade() {
    guard isUpgrading else { return }
    let activeItem = activeUpgradeItemID.flatMap { id in items.first(where: { $0.id == id }) }
    let stage: String
    if let id = activeUpgradeItemID, case .running(let s, _) = upgradeItemStates[id] {
      stage = s
    } else {
      stage = L10n.tr("store.stage.running")
    }
    let riskyStages: Set<String> = [
      L10n.tr("store.stage.installing"),
      L10n.tr("store.stage.extracting"),
      L10n.tr("store.stage.closing"),
      L10n.tr("store.stage.finishing"),
    ]
    let riskyStage = riskyStages.contains(stage)
    if !riskyStage {
      cancelActiveUpgrade()
      return
    }
    let mayNeedManualFinish = activeItem?.requiresAdminUpgrade ?? false
    pendingHighRiskAction = PendingHighRiskAction(
      title: L10n.tr("store.confirm.cancel.title"),
      subtitle: L10n.tr("store.confirm.cancel.subtitle", activeItem?.name ?? "—", stage),
      riskLevel: .destructive,
      confirmButtonTitle: L10n.tr("store.confirm.cancel.button"),
      warnings: [
        L10n.tr("store.confirm.cancel.warn1"),
        mayNeedManualFinish
          ? L10n.tr("store.confirm.cancel.warnAdmin")
          : L10n.tr("store.confirm.cancel.warnNormal"),
      ],
      targets: activeItem.map {
        [
          .init(
            id: $0.id, name: $0.name, badge: stage, detail: $0.installPath,
            requiresAdmin: $0.requiresAdminUpgrade)
        ]
      } ?? [],
      kind: .cancelActiveUpgrade(
        itemName: activeItem?.name ?? "—", stage: stage, mayNeedManualFinish: mayNeedManualFinish
      )
    )
  }

  /// Executes the action currently displayed in `pendingHighRiskAction` after explicit user confirmation.
  public func confirmPendingHighRiskAction() {
    guard let action = pendingHighRiskAction else { return }
    pendingHighRiskAction = nil

    switch action.kind {
    case .upgradeItems(let targets):
      mode = .updates
      activeUpgradeTask = Task { @MainActor in
        await upgradeItems(targets)
      }

    case .adoptUpToDateCask(let item, let token):
      mode = .updates
      focusedUpdateAppID = item.id
      activeUpgradeTask = Task { @MainActor in
        await executeAdoptUpToDateCask(item: item, token: token)
      }

    case .openTerminalUpgrade(
      _, let token, let isCask, let isAdoptCask, let forceOverwrite, let appdir, _):
      let ok = MacOSHostServices.openBrewUpgradeInTerminal(
        token: token,
        isCask: isCask,
        isAdoptCask: isAdoptCask,
        forceOverwrite: forceOverwrite,
        appdir: appdir
      )
      if !ok {
        lastError = L10n.tr("store.error.terminalFailed")
      }

    case .toggleLaunchItem(let app, let record, let targetEnabled):
      Task { @MainActor in
        await executeToggleLaunchItem(app: app, record: record, enabled: targetEnabled)
      }

    case .resetTccPermission(let app, let permission):
      Task { @MainActor in
        await executeResetTccPermission(app: app, permission: permission)
      }

    case .installMasCLI:
      mode = .updates
      activeUpgradeTask = Task { @MainActor in
        await executeInstallMasCLI()
      }

    case .manifestRestore(let restoreItems):
      mode = .updates
      activeUpgradeTask = Task { @MainActor in
        await executeManifestRestore(items: restoreItems)
      }

    case .cancelActiveUpgrade:
      cancelActiveUpgrade()
    }
  }

  public func cancelPendingHighRiskAction() {
    pendingHighRiskAction = nil
  }

  // MARK: - Top 3: Manifest Helpers

  public func openManifestSheet(tab: ManifestSheet.Tab = .export) {
    manifestInitialTab = tab
    isManifestSheetPresented = true
  }

  public func buildCurrentManifest() -> OhMyMacManifest {
    ManifestService.exportManifest(
      from: items,
      updateStatuses: updateStatuses,
      updateRules: Array(updateRulesStore.allRules().values)
    )
  }

  public func loadManifestForRestore(from data: Data) throws {
    let manifest = try ManifestService.decodeJSON(data)
    self.importedManifestPlan = ManifestService.planRestore(
      manifest: manifest,
      installedItems: items,
      hasHomebrew: isHomebrewInstalled,
      hasMas: isMasInstalled
    )
  }

  // MARK: - Unified In-App Upgrades (Brew + Route A + Route B + MAS + Auto-Clean)

  public var isHomebrewCacheProtected: Bool {
    isUpgrading
  }

  /// Backwards-compatible alias forwarding to `upgradeItems(_:)`.
  public func upgradeBrewItems(_ targets: [SoftwareItem]) async {
    await upgradeItems(targets)
  }

  /// Runs a sequential, failure-isolated update queue supporting:
  /// - Existing Homebrew Cask / Formula (`brew upgrade`)
  /// - Route A: Independent app -> Homebrew Cask adoption (`brew install --cask --force|--adopt`)
  /// - Mac App Store (`mas upgrade <appID>`)
  /// - Route B: Independent app -> Sparkle Appcast verified direct replacement (`.zip`/`.dmg`/`.tar.*`/`.pkg`)
  public func upgradeItems(_ targets: [SoftwareItem]) async {
    guard !isUpgrading, !isMovingToTrash else { return }

    struct UpgradeJob {
      let item: SoftwareItem
      let plan: UpdateExecutionPlan
      let latestVersion: String
      let brewToken: String?
    }

    var seenIDs = Set<SoftwareItem.ID>()
    let queue: [UpgradeJob] = targets.compactMap { item in
      guard seenIDs.insert(item.id).inserted else { return nil }
      let status = updateStatus(for: item)
      if case .updateAvailable(let latest, _, _, _, _, let plan) = status, plan.supportsInAppUpgrade
      {
        let token: String? =
          switch plan {
          case .brewUpgrade(let t, _): t
          case .brewCaskAdopt(let t, _, _): t
          case .masUpgrade, .sparkleDirect, .openExternal: nil
          }
        return UpgradeJob(item: item, plan: plan, latestVersion: latest, brewToken: token)
      }
      if let token = item.brewToken, !token.isEmpty {
        switch item.source {
        case .homebrewCask:
          return UpgradeJob(
            item: item, plan: .brewUpgrade(token: token, isCask: true), latestVersion: "",
            brewToken: token)
        case .homebrewFormula:
          return UpgradeJob(
            item: item, plan: .brewUpgrade(token: token, isCask: false), latestVersion: "",
            brewToken: token)
        default:
          break
        }
      }
      return nil
    }
    guard !queue.isEmpty else { return }

    isUpgrading = true
    isUpgradeCancellationRequested = false
    operationLogs = []
    upgradeTotalCount = queue.count
    upgradeCompletedCount = 0
    operationProgress = 0.02
    activeUpgradeItemID = nil
    activeUpgradeStatusText = L10n.tr("store.status.preparingQueue", queue.count)
    upgradeTokensInProgress = Set(queue.compactMap(\.brewToken))
    upgradeItemStates = Dictionary(
      uniqueKeysWithValues: queue.enumerated().map { idx, entry in
        (entry.item.id, .queued(position: idx + 1, total: queue.count))
      }
    )

    var succeededBrewTokens: [String] = []

    defer {
      clearSudoSessionCache()
      cancelSudoPrompt(openInTerminal: false)
      isUpgrading = false
      activeOperationID = nil
      activeUpgradeItemID = nil
      activeUpgradeStatusText = nil
      upgradeTokensInProgress = []
      isUpgradeCancellationRequested = false
      activeUpgradeTask = nil
    }

    for (index, entry) in queue.enumerated() {
      if isUpgradeCancellationRequested || Task.isCancelled {
        for remaining in queue[index...] {
          upgradeItemStates[remaining.item.id] = .cancelled
        }
        break
      }

      let prefix: String =
        switch entry.plan {
        case .brewUpgrade(_, let isCask): isCask ? "brew-cask" : "brew-formula"
        case .brewCaskAdopt: "brew-adopt"
        case .masUpgrade: "mas-upgrade"
        case .sparkleDirect: "sparkle"
        case .openExternal: "external"
        }
      let opID = "\(prefix)-\(UUID().uuidString.prefix(8))"
      activeOperationID = opID
      activeUpgradeItemID = entry.item.id
      if focusedUpdateAppID == nil {
        focusedUpdateAppID = entry.item.id
      }
      upgradeItemStates[entry.item.id] = .running(
        stage: L10n.tr("store.stage.preparing"), progress: 0.05)
      activeUpgradeStatusText = L10n.tr(
        "store.status.preparingItem", index + 1, queue.count, entry.item.name)

      let commandPreview: String?
      let allowsTerminalFallback: Bool
      let allowsSessionRemember: Bool
      switch entry.plan {
      case .brewUpgrade(let token, let isCask):
        commandPreview = isCask ? "brew upgrade --cask \(token)" : "brew upgrade \(token)"
        allowsTerminalFallback = true
        allowsSessionRemember = true
      case .brewCaskAdopt(let token, _, let forceOverwrite):
        commandPreview = "brew install --cask \(forceOverwrite ? "--force" : "--adopt") \(token)"
        allowsTerminalFallback = true
        allowsSessionRemember = !forceOverwrite
      case .masUpgrade(let appID):
        commandPreview = "mas upgrade \(appID)"
        allowsTerminalFallback = false
        allowsSessionRemember = false
      case .sparkleDirect:
        commandPreview = "sudo -A /usr/sbin/installer -pkg <Sparkle>.pkg -target /"
        allowsTerminalFallback = false
        allowsSessionRemember = false
      case .openExternal:
        commandPreview = nil
        allowsTerminalFallback = false
        allowsSessionRemember = false
      }

      if queue.count > 1 {
        let routeBanner: String =
          switch entry.plan {
          case .brewUpgrade(let token, _):
            L10n.tr("store.log.upgrading", entry.item.name, token)
          case .brewCaskAdopt(let token, _, let force):
            L10n.tr(
              force ? "store.log.adoptOverwrite" : "store.log.adoptSeamless",
              entry.item.name, token)
          case .masUpgrade(let appID):
            L10n.tr("store.log.masUpgrade", entry.item.name, Int64(appID))
          case .sparkleDirect:
            L10n.tr("store.log.sparkleUpdate", entry.item.name)
          case .openExternal:
            L10n.tr("store.log.skipping", entry.item.name)
          }
        appendTerminalLog(
          OperationLogEvent(
            operationID: opID,
            stream: "status",
            line: "── [\(index + 1)/\(queue.count)] \(routeBanner) ──"
          )
        )
      }

      let logHandler: @Sendable (OperationLogEvent) -> Void = { [weak self] event in
        Task { @MainActor in
          self?.handleOperationLog(
            event,
            itemID: entry.item.id,
            itemIndex: index,
            totalCount: queue.count
          )
        }
      }
      let sudoHandler: @Sendable (SudoPromptRequest) -> String? = { [weak self] request in
        self?.requestSudoPasswordBlocking(
          request,
          for: entry.item,
          commandPreview: commandPreview,
          allowsTerminalFallback: allowsTerminalFallback,
          allowsSessionRemember: allowsSessionRemember
        )
      }

      let succeeded: Bool
      switch entry.plan {
      case .brewUpgrade(let token, let isCask):
        do {
          succeeded = try await engine.runBrewUpgrade(
            operationID: opID,
            tokens: [token],
            isCask: isCask,
            onLog: logHandler,
            onSudoPrompt: sudoHandler
          )
        } catch {
          appendTerminalLog(
            OperationLogEvent(
              operationID: opID, stream: "stderr",
              line: L10n.tr("store.log.execFailed", error.localizedDescription),
              isFinished: true, succeeded: false))
          succeeded = false
        }

      case .brewCaskAdopt(let token, _, let forceOverwrite):
        var canProceed = true
        if forceOverwrite,
          MacOSHostServices.isApplicationRunning(
            bundleID: entry.item.bundleID, installPath: entry.item.installPath)
        {
          appendTerminalLog(
            OperationLogEvent(
              operationID: opID, stream: "status",
              line: L10n.tr("store.log.closingApp", entry.item.name),
              progress: 0.06))
          let closed = await MacOSHostServices.terminateApplication(
            bundleID: entry.item.bundleID, installPath: entry.item.installPath)
          if !closed {
            appendTerminalLog(
              OperationLogEvent(
                operationID: opID, stream: "stderr",
                line: L10n.tr("store.log.appStillRunning", entry.item.name), isFinished: true,
                succeeded: false))
            canProceed = false
          }
        }
        if canProceed {
          let parentDir = URL(fileURLWithPath: entry.item.installPath).deletingLastPathComponent()
            .path
          let customAppdir = parentDir == "/Applications" ? nil : parentDir
          do {
            succeeded = try await engine.runBrewAdoptCask(
              operationID: opID,
              token: token,
              appdir: customAppdir,
              forceOverwrite: forceOverwrite,
              onLog: logHandler,
              onSudoPrompt: sudoHandler
            )
          } catch {
            appendTerminalLog(
              OperationLogEvent(
                operationID: opID, stream: "stderr",
                line: L10n.tr("store.log.execFailed", error.localizedDescription),
                isFinished: true, succeeded: false))
            succeeded = false
          }
        } else {
          succeeded = false
        }

      case .masUpgrade(let appID):
        do {
          succeeded = try await engine.runMasUpgrade(
            operationID: opID,
            appIDs: [appID],
            onLog: logHandler
          )
        } catch {
          appendTerminalLog(
            OperationLogEvent(
              operationID: opID, stream: "stderr",
              line: L10n.tr("store.log.masFailed", error.localizedDescription),
              isFinished: true, succeeded: false))
          succeeded = false
        }

      case .sparkleDirect(let downloadURL, let edSignature, let expectedLength, let minOS, _):
        succeeded = await sparkleUpdater.updateApp(
          operationID: opID,
          item: entry.item,
          latestVersion: entry.latestVersion,
          downloadURL: downloadURL,
          edSignature: edSignature,
          expectedLength: expectedLength,
          minimumSystemVersion: minOS,
          engine: engine,
          onLog: logHandler,
          onSudoPrompt: sudoHandler
        )

      case .openExternal:
        succeeded = false
      }

      if let token = entry.brewToken {
        upgradeTokensInProgress.remove(token)
      }

      if isUpgradeCancellationRequested || Task.isCancelled {
        upgradeItemStates[entry.item.id] = .cancelled
        for remaining in queue[(index + 1)...] {
          upgradeItemStates[remaining.item.id] = .cancelled
        }
        break
      }

      if succeeded {
        upgradeItemStates[entry.item.id] = .succeeded
        upgradeCompletedCount += 1
        selectedUpdateAppIDs.remove(entry.item.id)
        if let token = entry.brewToken {
          succeededBrewTokens.append(token)
        }
      } else {
        let errLine =
          operationLogs
          .last(where: {
            $0.operationID == opID && $0.stream == "stderr"
              && !$0.line.trimmingCharacters(in: .whitespaces).isEmpty
          })?
          .line
        upgradeItemStates[entry.item.id] = .failed(
          message: errLine ?? L10n.tr("store.status.upgradeFailed"))
      }

      operationProgress = Double(index + 1) / Double(max(queue.count, 1))
    }

    // Top 1: Optional automatic cleanup of downloaded Homebrew archives for upgraded tokens
    if autoCleanBrewCacheAfterUpgrade, !succeededBrewTokens.isEmpty, !isUpgradeCancellationRequested
    {
      let cleanupOpID = "brew-cleanup-\(UUID().uuidString.prefix(8))"
      activeOperationID = cleanupOpID
      activeUpgradeStatusText = L10n.tr("store.status.cleaningBrewCache")
      _ = try? await engine.runBrewCleanupTokens(
        operationID: cleanupOpID,
        tokens: succeededBrewTokens
      ) { [weak self] evt in
        Task { @MainActor in self?.appendTerminalLog(evt) }
      }
    }

    activeOperationID = nil
    activeUpgradeItemID = nil
    activeUpgradeStatusText = L10n.tr("store.status.refreshingVersions")

    await refresh(triggerBackgroundEnrichment: false)
    await checkUpdates()
    await loadGlobalSpace(force: true)

    for (id, state) in upgradeItemStates {
      if case .succeeded = state {
        upgradeItemStates.removeValue(forKey: id)
      } else if case .cancelled = state {
        upgradeItemStates.removeValue(forKey: id)
      }
    }
  }

  private func executeAdoptUpToDateCask(item: SoftwareItem, token: String) async {
    guard !isUpgrading, !isMovingToTrash else { return }
    isUpgrading = true
    isUpgradeCancellationRequested = false
    operationLogs = []
    upgradeTotalCount = 1
    upgradeCompletedCount = 0
    operationProgress = 0.08
    activeUpgradeItemID = item.id
    activeUpgradeStatusText = L10n.tr("store.status.adoptingItem", item.name, token)
    let opID = "brew-adopt-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID
    upgradeItemStates[item.id] = .running(
      stage: L10n.tr("store.stage.adopting"), progress: 0.1)

    defer {
      clearSudoSessionCache()
      cancelSudoPrompt(openInTerminal: false)
      isUpgrading = false
      activeOperationID = nil
      activeUpgradeItemID = nil
      activeUpgradeStatusText = nil
      activeUpgradeTask = nil
    }

    let parent = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
    let appdir = parent == "/Applications" ? nil : parent
    let cmdPreview = MacOSHostServices.formatBrewCommandPreview(
      token: token, isCask: true, isAdoptCask: true, forceOverwrite: false, appdir: appdir
    )

    let ok: Bool
    do {
      ok = try await engine.runBrewAdoptCask(
        operationID: opID,
        token: token,
        appdir: appdir,
        forceOverwrite: false,
        onLog: { [weak self] evt in
          Task { @MainActor in
            self?.handleOperationLog(evt, itemID: item.id, itemIndex: 0, totalCount: 1)
          }
        },
        onSudoPrompt: { [weak self] req in
          self?.requestSudoPasswordBlocking(
            req, for: item, commandPreview: cmdPreview, allowsTerminalFallback: true,
            allowsSessionRemember: false)
        }
      )
    } catch {
      appendTerminalLog(
        OperationLogEvent(
          operationID: opID, stream: "stderr",
          line: L10n.tr("store.log.adoptFailed", error.localizedDescription),
          isFinished: true, succeeded: false))
      ok = false
    }

    if ok {
      upgradeCompletedCount = 1
      upgradeItemStates.removeValue(forKey: item.id)
      await refresh(triggerBackgroundEnrichment: false)
      await checkUpdates()
    } else {
      upgradeItemStates[item.id] = .failed(message: L10n.tr("store.status.adoptFailed"))
    }
  }

  private func executeInstallMasCLI() async {
    guard !isUpgrading, !isMovingToTrash else { return }
    isUpgrading = true
    isUpgradeCancellationRequested = false
    operationLogs = []
    upgradeTotalCount = 1
    upgradeCompletedCount = 0
    operationProgress = 0.05
    let opID = "brew-install-mas-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID
    activeUpgradeStatusText = L10n.tr("store.status.installingMas")

    defer {
      isUpgrading = false
      activeOperationID = nil
      activeUpgradeStatusText = nil
      activeUpgradeTask = nil
    }

    let ok =
      (try? await engine.runBrewInstall(
        operationID: opID,
        token: "mas",
        isCask: false,
        appdir: nil,
        onLog: { [weak self] evt in
          Task { @MainActor in self?.appendTerminalLog(evt) }
        },
        onSudoPrompt: nil
      )) ?? false

    if ok {
      upgradeCompletedCount = 1
      operationProgress = 1.0
      await refresh(triggerBackgroundEnrichment: false)
      await checkUpdates()
    } else {
      lastError = L10n.tr("store.error.masInstallFailed")
    }
  }

  private func executeManifestRestore(items restoreItems: [ManifestRestoreItem]) async {
    guard !isUpgrading, !isMovingToTrash, !restoreItems.isEmpty else { return }
    isUpgrading = true
    isUpgradeCancellationRequested = false
    operationLogs = []
    upgradeTotalCount = restoreItems.count
    upgradeCompletedCount = 0
    operationProgress = 0.02
    activeUpgradeStatusText = L10n.tr("store.status.restoringBatch", restoreItems.count)

    defer {
      clearSudoSessionCache()
      cancelSudoPrompt(openInTerminal: false)
      isUpgrading = false
      activeOperationID = nil
      activeUpgradeStatusText = nil
      activeUpgradeTask = nil
    }

    for (idx, item) in restoreItems.enumerated() {
      if isUpgradeCancellationRequested || Task.isCancelled { break }
      let opID = "restore-\(UUID().uuidString.prefix(8))"
      activeOperationID = opID
      activeUpgradeStatusText = L10n.tr(
        "store.status.restoringItem", idx + 1, restoreItems.count, item.name)
      appendTerminalLog(
        OperationLogEvent(
          operationID: opID, stream: "status",
          line: L10n.tr("store.log.restoreBanner", idx + 1, restoreItems.count, item.name)))

      let placeholder = SoftwareItem(
        id: item.id, name: item.name, source: .homebrewCask,
        installPath: "/Applications/\(item.name).app")
      let logCb: @Sendable (OperationLogEvent) -> Void = { [weak self] evt in
        Task { @MainActor in self?.appendTerminalLog(evt) }
      }
      let sudoCb: @Sendable (SudoPromptRequest) -> String? = { [weak self] req in
        self?.requestSudoPasswordBlocking(
          req, for: placeholder, commandPreview: item.detail, allowsTerminalFallback: false,
          allowsSessionRemember: true)
      }

      let ok: Bool
      do {
        switch item.action {
        case .installFormula(let token):
          ok = try await engine.runBrewInstall(
            operationID: opID, token: token, isCask: false, appdir: nil, onLog: logCb,
            onSudoPrompt: sudoCb)
        case .installCask(let token, let appdir):
          ok = try await engine.runBrewInstall(
            operationID: opID, token: token, isCask: true, appdir: appdir, onLog: logCb,
            onSudoPrompt: sudoCb)
        case .installMas(let appID):
          ok = try await engine.runMasInstall(operationID: opID, appID: appID, onLog: logCb)
        case .manualLink:
          ok = false
        }
      } catch {
        appendTerminalLog(
          OperationLogEvent(
            operationID: opID, stream: "stderr",
            line: L10n.tr("store.log.restoreFailed", error.localizedDescription),
            isFinished: true, succeeded: false))
        ok = false
      }

      if ok { upgradeCompletedCount += 1 }
      operationProgress = Double(idx + 1) / Double(max(restoreItems.count, 1))
    }

    await refresh(triggerBackgroundEnrichment: false)
    await checkUpdates()
    if let manifest = importedManifestPlan?.manifest {
      importedManifestPlan = ManifestService.planRestore(
        manifest: manifest,
        installedItems: items,
        hasHomebrew: isHomebrewInstalled,
        hasMas: isMasInstalled
      )
    }
  }

  // MARK: - Top 2: Confirmed Governance Execution

  private func executeToggleLaunchItem(app: SoftwareItem, record: LaunchItemRecord, enabled: Bool)
    async
  {
    guard !isExecutingGovernanceAction else { return }
    isExecutingGovernanceAction = true
    let opID = "launchctl-\(UUID().uuidString.prefix(8))"
    activeOperationID = opID

    defer {
      clearSudoSessionCache()
      cancelSudoPrompt(openInTerminal: false)
      activeOperationID = nil
      isExecutingGovernanceAction = false
    }

    do {
      let ok = try await engine.setLaunchItemEnabled(
        operationID: opID,
        label: record.label,
        plistPath: record.plistPath,
        scope: record.scope,
        enabled: enabled,
        onLog: { [weak self] evt in
          Task { @MainActor in self?.appendTerminalLog(evt) }
        },
        onSudoPrompt: { [weak self] req in
          self?.requestSudoPasswordBlocking(
            req,
            for: app,
            commandPreview:
              "sudo launchctl \(enabled ? "enable/bootstrap" : "bootout/disable") \(record.label)",
            allowsTerminalFallback: false,
            allowsSessionRemember: false
          )
        }
      )
      if !ok {
        let actionWord =
          enabled ? L10n.tr("inspector.launch.enable") : L10n.tr("inspector.launch.disable")
        lastError = L10n.tr("store.error.launchToggleFailed", actionWord, record.label)
      }
    } catch {
      lastError = error.localizedDescription
    }
    await loadGovernance(for: app, force: true)
  }

  private func executeResetTccPermission(app: SoftwareItem, permission: TccPermissionRecord) async {
    guard !isExecutingGovernanceAction,
      let bid = app.bundleID, !bid.isEmpty,
      let tccName = permission.tccutilServiceName
    else { return }
    isExecutingGovernanceAction = true
    defer { isExecutingGovernanceAction = false }

    do {
      let ok = try await engine.resetAppTccPermission(service: tccName, bundleID: bid)
      if !ok {
        lastError = L10n.tr("store.error.tccResetFailed", app.name, permission.displayName)
      }
    } catch {
      lastError = error.localizedDescription
    }
    await loadGovernance(for: app, force: true)
  }

  public func cancelActiveUpgrade() {
    isUpgradeCancellationRequested = true
    activeUpgradeStatusText = L10n.tr("store.status.cancelling")
    clearSudoSessionCache()
    cancelSudoPrompt(openInTerminal: false)
    activeUpgradeTask?.cancel()
    guard let opID = activeOperationID else { return }
    sparkleUpdater.cancel(operationID: opID)
    _ = engine.cancelOperation(operationID: opID)
  }

  // MARK: - Sudo Askpass Session Bridge (Memory-Only, In-Place Zeroized)

  nonisolated private func requestSudoPasswordBlocking(
    _ request: SudoPromptRequest,
    for item: SoftwareItem,
    commandPreview: String? = nil,
    allowsTerminalFallback: Bool = true,
    allowsSessionRemember: Bool = true
  ) -> String? {
    let semaphore = DispatchSemaphore(value: 0)
    let box = Mutex<String?>(nil)

    Task { @MainActor [weak self] in
      guard let self else {
        semaphore.signal()
        return
      }
      // Audit fix: verify operationID still matches activeOperationID to prevent zombie prompt race
      guard !self.isUpgradeCancellationRequested,
        self.activeOperationID == request.operationID,
        !self.cancelledSudoOperationIDs.contains(request.operationID)
      else {
        semaphore.signal()
        return
      }

      let currentAuthErrors = self.countSudoAuthErrors(in: request.operationID)
      let isRetry = currentAuthErrors > self.sudoAuthErrorSeenCount
      self.sudoAuthErrorSeenCount = currentAuthErrors
      if isRetry {
        self.clearSudoSessionCache()
      }

      // Allow session password reuse across multi-step sudo calls within the same cask
      // (e.g. uninstall + pkg installer), but cap consecutive reuses per operation to prevent infinite loops
      // if a sudo failure did not emit standard English stderr text.
      if !isRetry, allowsSessionRemember, request.attempt <= 3,
        let cached = self.cachedSudoPasswordString()
      {
        box.withLock { $0 = cached }
        semaphore.signal()
        return
      }

      if case .running(_, let p) = self.upgradeItemStates[item.id] {
        self.upgradeItemStates[item.id] = .running(
          stage: L10n.tr("store.stage.awaitingAuth"), progress: p)
      }
      self.activeUpgradeStatusText = L10n.tr("store.status.waitingAdmin", item.name)

      self.pendingSudoContinuation = { password in
        box.withLock { $0 = password }
        semaphore.signal()
      }
      self.pendingSudoPrompt = PendingSudoPrompt(
        operationID: request.operationID,
        item: item,
        prompt: request.prompt,
        attempt: request.attempt,
        isRetry: isRetry,
        commandPreview: commandPreview,
        allowsTerminalFallback: allowsTerminalFallback,
        allowsSessionRemember: allowsSessionRemember
      )
    }

    semaphore.wait()
    return box.withLock { $0 }
  }

  public func submitSudoPassword(
    _ password: String,
    rememberForQueue: Bool
  ) async -> MacOSHostServices.AdminPasswordValidationResult {
    guard let initialPrompt = pendingSudoPrompt else {
      return .failed(L10n.tr("store.sudo.expired"))
    }
    let result = await sudoPasswordValidator(password)
    guard result == .valid else {
      return result
    }
    // Audit fix: re-verify operation is still live & uncancelled after async validation
    guard isUpgrading || isExecutingGovernanceAction,
      !isUpgradeCancellationRequested,
      let currentPrompt = pendingSudoPrompt,
      currentPrompt.id == initialPrompt.id,
      activeOperationID == currentPrompt.operationID
    else {
      clearSudoSessionCache()
      return .failed(L10n.tr("store.sudo.cancelled"))
    }

    if rememberForQueue && currentPrompt.allowsSessionRemember {
      clearSudoSessionCache()
      sudoSessionPasswordBytes = Array(password.utf8)
    }
    let continuation = pendingSudoContinuation
    let item = currentPrompt.item
    pendingSudoContinuation = nil
    pendingSudoPrompt = nil
    if case .running(_, let p) = upgradeItemStates[item.id] {
      upgradeItemStates[item.id] = .running(
        stage: L10n.tr("store.stage.installing"), progress: max(p, 0.72))
      activeUpgradeStatusText = L10n.tr("store.status.adminApproved", item.name)
    }
    continuation?(password)
    return .valid
  }

  public func cancelSudoPrompt(openInTerminal: Bool = false) {
    let prompt = pendingSudoPrompt
    let continuation = pendingSudoContinuation
    pendingSudoContinuation = nil
    pendingSudoPrompt = nil
    if let prompt {
      cancelledSudoOperationIDs.insert(prompt.operationID)
    }
    continuation?(nil)
    if openInTerminal, let prompt, prompt.allowsTerminalFallback {
      requestOpenUpgradeInTerminal(for: prompt.item)
    }
  }

  /// Direct low-level terminal launch helper (retained for tests; UI always routes via `requestOpenUpgradeInTerminal`).
  @discardableResult
  public func openUpgradeInTerminal(for item: SoftwareItem) -> Bool {
    if case .brewCaskAdopt(let token, _, let force) = updateStatus(for: item).executionPlan {
      let parentDir = URL(fileURLWithPath: item.installPath).deletingLastPathComponent().path
      return MacOSHostServices.openBrewUpgradeInTerminal(
        token: token,
        isCask: true,
        isAdoptCask: true,
        forceOverwrite: force,
        appdir: parentDir == "/Applications" ? nil : parentDir
      )
    }
    guard let token = item.brewToken, !token.isEmpty else { return false }
    return MacOSHostServices.openBrewUpgradeInTerminal(
      token: token,
      isCask: item.source == .homebrewCask
    )
  }

  private func cachedSudoPasswordString() -> String? {
    guard let bytes = sudoSessionPasswordBytes, !bytes.isEmpty else { return nil }
    return String(decoding: bytes, as: UTF8.self)
  }

  private func clearSudoSessionCache() {
    // Audit fix: zeroize in place without CoW copying!
    if sudoSessionPasswordBytes != nil {
      for idx in sudoSessionPasswordBytes!.indices {
        sudoSessionPasswordBytes![idx] = 0
      }
      sudoSessionPasswordBytes = nil
    }
    sudoAuthErrorSeenCount = 0
    cancelledSudoOperationIDs.removeAll()
  }

  private func countSudoAuthErrors(in operationID: String) -> Int {
    operationLogs.filter { entry in
      guard entry.operationID == operationID && entry.stream == "stderr" else { return false }
      let lower = entry.line.lowercased()
      return lower.contains("sorry, try again") || lower.contains("incorrect password")
    }.count
  }

  private func appendTerminalLog(_ event: OperationLogEvent) {
    guard event.stream != "progress" else { return }
    operationLogs.append(event)
    if operationLogs.count > 500 {
      operationLogs.removeFirst(operationLogs.count - 500)
    }
  }

  private func handleOperationLog(
    _ event: OperationLogEvent,
    itemID: SoftwareItem.ID,
    itemIndex: Int,
    totalCount: Int
  ) {
    appendTerminalLog(event)

    guard activeOperationID == event.operationID,
      activeUpgradeItemID == itemID,
      !event.isFinished
    else {
      return
    }

    if event.stream == "progress" {
      activeUpgradeStatusText = event.line
    }

    let currentStage: String
    let currentItemProgress: Double
    if case .running(let s, let p) = upgradeItemStates[itemID] {
      currentStage = s
      currentItemProgress = p
    } else {
      currentStage = L10n.tr("store.stage.upgrading")
      currentItemProgress = 0.05
    }

    let nextStage = Self.inferUpgradeStage(from: event, current: currentStage)
    let nextItemProgress: Double
    if let p = event.progress {
      nextItemProgress = max(currentItemProgress, p)
    } else {
      nextItemProgress = currentItemProgress
    }

    upgradeItemStates[itemID] = .running(stage: nextStage, progress: nextItemProgress)
    let overall = (Double(itemIndex) + nextItemProgress) / Double(max(totalCount, 1))
    operationProgress = max(operationProgress, min(overall, 0.99))
  }

  private static func inferUpgradeStage(from event: OperationLogEvent, current: String) -> String {
    let lower = event.line.lowercased()
    if event.stream == "progress" {
      if event.line.contains("解压") || lower.contains("extract") {
        return L10n.tr("store.stage.installing")
      }
      if event.line.contains("下载") || lower.contains("download") {
        return L10n.tr("store.stage.downloading")
      }
      return current == L10n.tr("store.stage.preparing")
        ? L10n.tr("store.stage.preparing") : current
    }
    if lower.contains("优雅关闭") || lower.contains("正在关闭") || lower.contains("closing running") {
      return L10n.tr("store.stage.closing")
    }
    if lower.contains("extracting") { return L10n.tr("store.stage.extracting") }
    if lower.contains("pouring") || lower.contains("installing") || lower.contains("moving app")
      || lower.contains("linking")
    {
      return L10n.tr("store.stage.installing")
    }
    if lower.contains("verifying") || lower.contains("checksum") || lower.contains("attestation")
      || lower.contains("ed25519") || lower.contains("签名") || lower.contains("signature")
    {
      return L10n.tr("store.stage.verifying")
    }
    if lower.contains("fetching") || lower.contains("downloading")
      || event.line.trimmingCharacters(in: .whitespaces).hasPrefix("✔")
    {
      return L10n.tr("store.stage.downloading")
    }
    if event.line.trimmingCharacters(in: .whitespaces).hasPrefix("🍺") || lower.contains("caveats")
      || lower.contains("successfully upgraded") || lower.contains("successfully installed")
    {
      return L10n.tr("store.stage.finishing")
    }
    return current
  }

  // MARK: - Safe Trash Request, Running-App Guard & Execution

  public func requestTrash(
    artifacts: [AssociatedArtifact],
    title: String,
    subtitle: String,
    isDestructiveUninstall: Bool,
    isDestructiveReset: Bool = false,
    relatedApps: [SoftwareItem]
  ) {
    guard !isUpgrading else {
      lastError = L10n.tr("store.error.upgradeRunningBeforeTrash")
      return
    }
    guard !artifacts.isEmpty else { return }
    refreshRunningApplications()

    Task { @MainActor in
      let externalBrew = await MacOSHostServices.isHomebrewProcessRunningAsync()
      let brewActive = isUpgrading || externalBrew
      let filteredArtifacts =
        brewActive
        ? artifacts.filter { $0.category != .homebrewCache }
        : artifacts
      let skippedBrewCache = filteredArtifacts.count < artifacts.count

      if filteredArtifacts.isEmpty, skippedBrewCache {
        lastError = L10n.tr("store.error.brewCacheSkipped")
        return
      }

      let effectiveSubtitle =
        skippedBrewCache
        ? L10n.tr("store.status.skippedBrewCacheNote", subtitle)
        : subtitle
      let running = relatedApps.filter { isRunning($0) }
      pendingTrashRequest = TrashConfirmationRequest(
        title: title,
        subtitle: effectiveSubtitle,
        isDestructiveUninstall: isDestructiveUninstall,
        isDestructiveReset: isDestructiveReset,
        artifacts: filteredArtifacts,
        relatedApps: relatedApps,
        runningApps: running
      )
    }
  }

  public func requestBatchUninstallSelectedApps() async {
    let visibleIDs = Set(filteredItems.map(\.id))
    let selectedApps = items.filter {
      batchSelectedAppIDs.contains($0.id) && visibleIDs.contains($0.id) && !$0.isProtected
    }
    guard !selectedApps.isEmpty else { return }

    var allArtifacts: [AssociatedArtifact] = []
    for app in selectedApps {
      await loadBreakdown(for: app)
      if let breakdown = breakdowns[app.id] {
        let exacts = breakdown.artifacts.filter {
          $0.confidence == .exact && $0.isSelectableForRemoval
        }
        allArtifacts.append(contentsOf: exacts)
      }
    }
    guard !allArtifacts.isEmpty else {
      lastError = L10n.tr("store.error.noRemovableFiles")
      return
    }
    requestTrash(
      artifacts: allArtifacts,
      title: L10n.tr("store.status.batchUninstallTitle", selectedApps.count),
      subtitle: L10n.tr("store.status.batchUninstallSubtitle"),
      isDestructiveUninstall: true,
      relatedApps: selectedApps
    )
  }

  public func executeTrash(
    artifacts: [AssociatedArtifact],
    quitRunningApps: [SoftwareItem],
    isDestructiveReset: Bool = false
  ) async {
    guard !isMovingToTrash, !isUpgrading, !artifacts.isEmpty else { return }
    isMovingToTrash = true
    defer { isMovingToTrash = false }

    // Audit P0 fix: verify terminateApplication return value — skip artifacts of any app that refused to quit!
    var refusedApps: [SoftwareItem] = []
    var quitFailures: [TrashFailure] = []
    for app in quitRunningApps {
      let closed = await MacOSHostServices.terminateApplication(
        bundleID: app.bundleID,
        installPath: app.installPath
      )
      if !closed {
        refusedApps.append(app)
        quitFailures.append(
          TrashFailure(
            path: app.installPath,
            reason: L10n.tr("store.status.refusedQuit", app.name)
          )
        )
      }
    }

    var blockedArtifactIDs = Set<String>()
    for app in refusedApps {
      if let breakdown = breakdowns[app.id] {
        for art in breakdown.artifacts { blockedArtifactIDs.insert(art.id) }
      }
      if let summary = spaceReport?.appCacheSummaries.first(where: { $0.appID == app.id }) {
        for art in summary.artifacts { blockedArtifactIDs.insert(art.id) }
      }
      for art in artifacts {
        if art.path == app.installPath
          || (app.bundleID.map { art.path.localizedCaseInsensitiveContains($0) } ?? false)
        {
          blockedArtifactIDs.insert(art.id)
        }
      }
    }

    let afterQuitArtifacts = artifacts.filter { !blockedArtifactIDs.contains($0.id) }

    let externalBrew = await MacOSHostServices.isHomebrewProcessRunningAsync()
    let brewActive = isUpgrading || externalBrew
    let allowedArtifacts =
      brewActive
      ? afterQuitArtifacts.filter { $0.category != .homebrewCache }
      : afterQuitArtifacts
    let blockedBrewFailures: [TrashFailure] =
      brewActive
      ? afterQuitArtifacts
        .filter { $0.category == .homebrewCache }
        .map {
          TrashFailure(
            path: $0.path,
            reason: L10n.tr("store.status.brewBusyCacheSkipped")
          )
        }
      : []

    let rawReport = await MacOSHostServices.moveArtifactsToTrash(
      allowedArtifacts, validatedBy: engine)

    // Top 2: If this was an App Reset (or preferences were removed), flush `cfprefsd` defaults cache!
    let removedPrefs = allowedArtifacts.contains { $0.category == .preferences }
    if isDestructiveReset || removedPrefs {
      let related = pendingTrashRequest?.relatedApps ?? quitRunningApps
      let refusedIDs = Set(refusedApps.map(\.id))
      for app in related where !refusedIDs.contains(app.id) {
        if let bid = app.bundleID, !bid.isEmpty {
          _ = try? await engine.clearAppDefaultsCache(bundleID: bid)
        }
      }
    }

    let report = TrashExecutionReport(
      movedCount: rawReport.movedCount,
      freedBytes: rawReport.freedBytes,
      movedPaths: rawReport.movedPaths,
      failures: rawReport.failures + quitFailures + blockedBrewFailures
    )
    self.pendingTrashRequest = nil
    self.lastTrashReceipt = report
    self.batchSelectedAppIDs.removeAll()
    self.isBatchSelectionMode = false

    let removedBinaries = allowedArtifacts.contains { $0.category == .appBinary }
    if removedBinaries {
      breakdowns.removeAll()
      inspectingFilesForAppID = nil
      await refresh(triggerBackgroundEnrichment: true)
    } else {
      if let focused = inspectingFilesItem ?? selectedItem {
        await loadBreakdown(for: focused, force: true)
      }
      await loadGlobalSpace(force: true)
    }
  }

  public func dismissTrashReceipt() {
    lastTrashReceipt = nil
  }

  // MARK: - Space Selection Helpers

  /// Audit P0 fix: NEVER auto-select UserData / Container / Preferences orphan leftovers.
  /// Only artifacts explicitly flagged `safeToClean == true` are preselected by default.
  public static func defaultSafeSpaceSelection(
    from report: GlobalSpaceReport,
    includeSystem: Bool
  ) -> Set<String> {
    var ids = Set<String>()
    for summary in report.appCacheSummaries {
      if !includeSystem && summary.isProtected { continue }
      for art in summary.artifacts where art.safeToClean && art.isSelectableForRemoval {
        ids.insert(art.id)
      }
    }
    for quick in report.quickCleanItems where quick.safeToClean && quick.isSelectableForRemoval {
      ids.insert(quick.id)
    }
    for group in report.orphanGroups where group.confidence == .exact {
      for art in group.artifacts where art.safeToClean && art.isSelectableForRemoval {
        ids.insert(art.id)
      }
    }
    return ids
  }

  public func selectAllSafeSpaceItems() {
    guard let report = spaceReport else { return }
    selectedSpaceArtifactIDs = Self.defaultSafeSpaceSelection(
      from: report,
      includeSystem: includeSystemAppCaches
    )
  }

  public func allSelectableSpaceArtifacts() -> [AssociatedArtifact] {
    guard let report = spaceReport else { return [] }
    var map: [String: AssociatedArtifact] = [:]
    for summary in report.appCacheSummaries {
      if !includeSystemAppCaches && summary.isProtected { continue }
      for art in summary.artifacts { map[art.id] = art }
    }
    for q in report.quickCleanItems { map[q.id] = q }
    for g in report.orphanGroups {
      for art in g.artifacts { map[art.id] = art }
    }
    return Array(map.values)
  }

  public func selectedSpaceArtifacts() -> [AssociatedArtifact] {
    allSelectableSpaceArtifacts().filter { art in
      if isHomebrewCacheProtected && art.category == .homebrewCache {
        return false
      }
      return selectedSpaceArtifactIDs.contains(art.id)
    }
  }
}
