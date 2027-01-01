// 软件管理核心状态容器，维护软件清单、更新队列、空间报告与交互门控状态。

import Foundation
import Observation
import OhMyMacCore
import Synchronization

/// 保存后台代码签名采集任务与对应操作标识的并发安全槽位。
struct SecurityEnrichmentSlot: Sendable {
  var task: Task<Void, Never>?
  var opID: String?
}

/// 软件管理模块的可观察业务状态容器。
@MainActor
@Observable
public final class SoftwareStore {
  public internal(set) var items: [SoftwareItem] = []
  public internal(set) var isScanning = false
  public internal(set) var progress: ScanProgressEvent?
  public internal(set) var lastError: String?
  public internal(set) var refreshCount = 0

  public var mode: AppManagementMode = .allApps
  public var searchText = ""
  public var selectedFilter: SoftwareFilter = .all
  public var quickInsight: QuickInsightFilter = .none
  public var unusedDaysThreshold: UnusedDaysThreshold = .days90
  public var sortOrder: SoftwareSortOrder = .nameAscending
  public var showFormulaDependencies = false
  public internal(set) var isEnrichingSecurityMetadata = false
  @ObservationIgnored let securityEnrichmentState = Mutex<SecurityEnrichmentSlot>(
    SecurityEnrichmentSlot()
  )
  public var inspectingFilesForAppID: SoftwareItem.ID?
  public var pendingInitialCleanerPreset: CleanerInitialPreset = .cachesOnly

  public var isBatchSelectionMode = false
  public var batchSelectedAppIDs: Set<SoftwareItem.ID> = []

  public internal(set) var focusedItemID: SoftwareItem.ID?
  public var selectedItemID: SoftwareItem.ID? {
    didSet {
      if let selectedItemID { focusedItemID = selectedItemID }
    }
  }

  public internal(set) var runningBundleIDs: Set<String> = []
  public internal(set) var runningPaths: Set<String> = []

  public internal(set) var breakdowns: [SoftwareItem.ID: AppStorageBreakdown] = [:]
  public internal(set) var loadingBreakdownIDs: Set<SoftwareItem.ID> = []

  public internal(set) var launchItemsByAppID: [SoftwareItem.ID: [LaunchItemRecord]] = [:]
  public internal(set) var loadingLaunchItemsIDs: Set<SoftwareItem.ID> = []
  public internal(set) var tccResultsByAppID: [SoftwareItem.ID: TccInspectionResult] = [:]
  public internal(set) var loadingTccIDs: Set<SoftwareItem.ID> = []
  public internal(set) var isExecutingGovernanceAction = false

  public internal(set) var updateStatuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [:]
  public internal(set) var isCheckingUpdates = false
  public internal(set) var lastUpdateCheckDate: Date?
  public var greedyBrewCheck = true
  public var updateChannelFilter: UpdateChannelFilter = .allOutdated
  public var selectedUpdateAppIDs: Set<SoftwareItem.ID> = []
  public var focusedUpdateAppID: SoftwareItem.ID?
  public var autoCleanBrewCacheAfterUpgrade: Bool {
    didSet {
      updateRulesStore.autoCleanBrewCacheAfterUpgrade = autoCleanBrewCacheAfterUpgrade
    }
  }
  var needsFollowUpUpdateCheck = false

  public internal(set) var activeOperationID: String?
  public internal(set) var operationLogs: [OperationLogEvent] = []
  public internal(set) var operationProgress: Double = 0
  public internal(set) var isUpgrading = false
  public internal(set) var upgradeTokensInProgress: Set<String> = []
  public internal(set) var upgradeItemStates: [SoftwareItem.ID: BrewUpgradeItemState] = [:]
  public internal(set) var activeUpgradeItemID: SoftwareItem.ID?
  public internal(set) var activeUpgradeStatusText: String?
  public internal(set) var upgradeTotalCount: Int = 0
  public internal(set) var upgradeCompletedCount: Int = 0
  public var pendingSudoPrompt: PendingSudoPrompt?
  public var pendingHighRiskAction: PendingHighRiskAction?
  var isUpgradeCancellationRequested = false
  @ObservationIgnored var activeUpgradeTask: Task<Void, Never>?
  @ObservationIgnored var sudoSessionPasswordBytes: [UInt8]?
  @ObservationIgnored var pendingSudoContinuation: ((String?) -> Void)?
  @ObservationIgnored var sudoAuthErrorSeenCount: Int = 0
  @ObservationIgnored var cancelledSudoOperationIDs: Set<String> = []
  @ObservationIgnored public var sudoPasswordValidator:
    @Sendable (String) async -> MacOSHostServices.AdminPasswordValidationResult = MacOSHostServices
      .validateAdminPassword
  @ObservationIgnored var terminalUpgradeOpener:
    @MainActor (String, Bool, Bool, Bool, String?) -> Bool = MacOSHostServices
      .openBrewUpgradeInTerminal
  @ObservationIgnored var isApplicationRunningCheck: @MainActor (String?, String) -> Bool =
    MacOSHostServices.isApplicationRunning
  @ObservationIgnored var applicationTerminator: @MainActor (String?, String) async -> Bool =
    MacOSHostServices.terminateApplication
  @ObservationIgnored var homebrewProcessRunningCheck: @Sendable () async -> Bool =
    MacOSHostServices.isHomebrewProcessRunningAsync
  @ObservationIgnored var artifactsTrashMover:
    @Sendable ([AssociatedArtifact], any OhMyMacEngineProtocol) async -> TrashExecutionReport =
      MacOSHostServices.moveArtifactsToTrash

  public var isManifestSheetPresented = false
  public var manifestInitialTab: ManifestSheet.Tab = .export
  public internal(set) var importedManifestPlan: ManifestRestorePlan?

  public internal(set) var spaceReport: GlobalSpaceReport? {
    didSet {
      rebuildCacheBytesIndex()
    }
  }
  @ObservationIgnored var cacheBytesByAppID: [SoftwareItem.ID: UInt64] = [:]

  /// 根据全局空间缓存报告预建 O(1) 应用缓存字节索引避免排序比较器线性检索。
  func rebuildCacheBytesIndex() {
    guard let summaries = spaceReport?.appCacheSummaries else {
      cacheBytesByAppID = [:]
      return
    }
    var index: [SoftwareItem.ID: UInt64] = [:]
    index.reserveCapacity(summaries.count)
    for summary in summaries {
      index[summary.appID] = summary.cacheBytes
    }
    cacheBytesByAppID = index
  }
  public internal(set) var isScanningSpace = false
  public var includeSystemAppCaches = true
  public var selectedSpaceArtifactIDs: Set<String> = []
  var needsFollowUpSpaceScan = false

  public var pendingTrashRequest: TrashConfirmationRequest?
  public internal(set) var isMovingToTrash = false
  public internal(set) var lastTrashReceipt: TrashExecutionReport?

  public internal(set) var extensionInventory: ExtensionInventory?
  public internal(set) var isScanningExtensions = false
  public internal(set) var togglingExtensionIDs: Set<String> = []
  public internal(set) var isRemovingExtension = false
  public var selectedExtensionFilter: ExtensionFilterGroup = .all
  public var hideAppleBuiltInExtensions = false
  public var pendingExtensionRemoval: ExtensionRemovalRequest?
  public internal(set) var extensionStatusMessage: String?
  @ObservationIgnored var extensionInventoryGeneration: UInt64 = 0
  @ObservationIgnored public var extensionTrashMover:
    @Sendable (String, any OhMyMacEngineProtocol) throws -> URL = MacOSHostServices.moveToTrash

  public let engine: any OhMyMacEngineProtocol
  let mutationBus: WorkspaceMutationBus
  public let updateRulesStore: UpdateRulesStore
  let updateChecker: UpdateCheckService
  let sparkleUpdater: SparkleUpdaterService
  public let autoRefreshOnAppear: Bool

  public var hasActiveOperations: Bool {
    isUpgrading
      || isMovingToTrash
      || isExecutingGovernanceAction
      || isRemovingExtension
      || !togglingExtensionIDs.isEmpty
      || isScanning
      || isCheckingUpdates
      || isScanningSpace
      || isScanningExtensions
  }

  public var isHomebrewInstalled: Bool {
    engine.isHomebrewInstalled()
  }

  public var isMasInstalled: Bool {
    engine.isMasInstalled()
  }

  public var isHomebrewCacheProtected: Bool {
    isUpgrading
  }

  /// 创建软件管理核心状态容器实例。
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
    initialUpgradeCompletedCount: Int = 0,
    initialExtensionInventory: ExtensionInventory? = nil,
    mutationBus: WorkspaceMutationBus = .shared
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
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
    self.extensionInventory = initialExtensionInventory
    if let report = initialSpaceReport {
      self.selectedSpaceArtifactIDs = Self.defaultSafeSpaceSelection(
        from: report, includeSystem: true)
    }
    subscribeToWorkspaceMutations()
  }

  /// 释放状态容器时取消尚未完成的后台代码签名采集任务。
  deinit {
    let current = securityEnrichmentState.withLock { state -> SecurityEnrichmentSlot in
      let snapshot = state
      state = SecurityEnrichmentSlot()
      return snapshot
    }
    current.task?.cancel()
    if let opID = current.opID {
      _ = engine.cancelOperation(operationID: opID)
    }
  }
}
