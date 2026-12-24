// 提供 Rust FFI 数据结构与 Swift 领域模型之间的双向映射转换
import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 将 FFI 软件条目映射为领域软件模型
  static func mapItem(_ raw: FfiSoftwareItem) -> SoftwareItem {
    SoftwareItem(
      id: raw.id,
      name: raw.name,
      bundleID: raw.bundleId,
      version: raw.version,
      bundleVersion: raw.bundleVersion,
      source: mapSource(raw.source),
      installPath: raw.installPath,
      resolvedPath: raw.resolvedPath,
      architecture: mapArchitecture(raw.architecture),
      diskBytes: raw.diskBytes,
      isProtected: raw.isProtected,
      brewToken: raw.brewToken,
      brewTap: raw.brewTap,
      installedOnRequest: raw.installedOnRequest,
      isPinned: raw.isPinned,
      masAppID: raw.masAppId,
      sparkleFeedURL: raw.sparkleFeedUrl,
      sparklePublicEDKey: raw.sparklePublicEdKey,
      caskZapPaths: raw.caskZapPaths,
      lastUsedEpoch: raw.lastUsedEpoch,
      appGroupIDs: raw.appGroupIds,
      requiresAdminUpgrade: raw.requiresAdminUpgrade,
      codeSignStatus: mapCodeSignStatus(raw.codeSignStatus),
      signingTeamID: raw.signingTeamId,
      notarizationStatus: mapNotarizationStatus(raw.notarizationStatus),
      isLegacy32Bit: raw.isLegacy32bit
    )
  }

  /// 将 FFI 深度清理配置映射为领域清理配置模型
  static func mapCleanupConfig(_ raw: FfiCleanupConfig) -> CleanupConfig {
    CleanupConfig(
      staleProjectDays: raw.staleProjectDays,
      projectRoots: raw.projectRoots,
      autoDetectProjectRoots: raw.autoDetectProjectRoots,
      scanDirectories: raw.scanDirectories,
      duplicateMinBytes: raw.duplicateMinBytes,
      largeFileMinBytes: raw.largeFileMinBytes,
      largeFileInactiveDays: raw.largeFileInactiveDays,
      dockerUnusedDays: raw.dockerUnusedDays,
      xcodeDerivedDataDays: raw.xcodeDerivedDataDays,
      enabledCategories: raw.enabledCategories.map(mapCleanupCategory),
      ignoredPaths: raw.ignoredPaths,
      enableBinarySlimming: raw.enableBinarySlimming,
      preservedLanguages: raw.preservedLanguages
    )
  }

  /// 将领域清理配置模型转换为 FFI 清理配置结构
  static func toFfiCleanupConfig(_ value: CleanupConfig) -> FfiCleanupConfig {
    FfiCleanupConfig(
      staleProjectDays: value.staleProjectDays,
      projectRoots: value.projectRoots,
      autoDetectProjectRoots: value.autoDetectProjectRoots,
      scanDirectories: value.scanDirectories,
      duplicateMinBytes: value.duplicateMinBytes,
      largeFileMinBytes: value.largeFileMinBytes,
      largeFileInactiveDays: value.largeFileInactiveDays,
      dockerUnusedDays: value.dockerUnusedDays,
      xcodeDerivedDataDays: value.xcodeDerivedDataDays,
      enabledCategories: value.enabledCategories.map(toFfiCleanupCategory),
      ignoredPaths: value.ignoredPaths,
      enableBinarySlimming: value.enableBinarySlimming,
      preservedLanguages: value.preservedLanguages
    )
  }

  /// 将 FFI 深度清理报告映射为领域清理报告模型
  static func mapCleanupReport(_ raw: FfiCleanupScanReport) -> CleanupScanReport {
    CleanupScanReport(
      items: raw.items.map(mapCleanupItem),
      categorySummaries: raw.categorySummaries.map {
        CategorySummary(
          category: mapCleanupCategory($0.category),
          itemCount: $0.itemCount,
          reclaimableBytes: $0.reclaimableBytes,
          protectedCount: $0.protectedCount,
          statusNote: $0.statusNote
        )
      },
      totalReclaimableBytes: raw.totalReclaimableBytes,
      safeReclaimableBytes: raw.safeReclaimableBytes,
      scannedProjectRoots: raw.scannedProjectRoots,
      scannedDirectories: raw.scannedDirectories,
      dockerRuntime: raw.dockerRuntime,
      dockerAvailable: raw.dockerAvailable,
      warnings: raw.warnings,
      durationMs: raw.durationMs
    )
  }

  /// 将领域清理动作请求转换为 FFI 请求结构
  static func toFfiActionRequest(_ value: CleanupActionRequest) -> FfiCleanupActionRequest {
    FfiCleanupActionRequest(
      itemId: value.itemID,
      action: toFfiActionKind(value.action),
      resourceId: value.resourceID,
      targetPath: value.targetPath
    )
  }

  /// 将 FFI 单应用存储分析结果映射为领域模型
  static func mapBreakdown(_ raw: FfiAppStorageBreakdown) -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: raw.appId,
      binaryBytes: raw.binaryBytes,
      cacheBytes: raw.cacheBytes,
      userDataBytes: raw.userDataBytes,
      otherBytes: raw.otherBytes,
      artifacts: raw.artifacts.map(mapArtifact),
      restrictedDirCount: raw.restrictedDirCount
    )
  }

  /// 将 FFI 全局空间报告映射为领域模型
  static func mapGlobalSpace(_ raw: FfiGlobalSpaceReport) -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: raw.totalCacheBytes,
      totalOrphanBytes: raw.totalOrphanBytes,
      totalQuickCleanBytes: raw.totalQuickCleanBytes,
      appCacheSummaries: raw.appCacheSummaries.map {
        AppCacheSummary(
          appID: $0.appId,
          appName: $0.appName,
          source: mapSource($0.source),
          installPath: $0.installPath,
          isProtected: $0.isProtected,
          cacheBytes: $0.cacheBytes,
          artifactCount: $0.artifactCount,
          categoriesSummary: $0.categoriesSummary,
          artifacts: $0.artifacts.map(mapArtifact)
        )
      },
      orphanGroups: raw.orphanGroups.map {
        OrphanLeftoverGroup(
          id: $0.id,
          inferredName: $0.inferredName,
          bundleID: $0.bundleId,
          confidence: mapConfidence($0.confidence),
          totalBytes: $0.totalBytes,
          artifacts: $0.artifacts.map(mapArtifact)
        )
      },
      quickCleanItems: raw.quickCleanItems.map(mapArtifact),
      restrictedDirCount: raw.restrictedDirCount
    )
  }

  /// 将领域启动项作用域枚举转换为 FFI 作用域枚举
  static func toFfiLaunchScope(_ scope: LaunchItemScope) -> FfiLaunchItemScope {
    switch scope {
    case .userAgent: .userAgent
    case .globalAgent: .globalAgent
    case .globalDaemon: .globalDaemon
    case .loginItem: .loginItem
    }
  }

  /// 将 FFI 启动项记录映射为领域启动项模型
  static func mapLaunchItem(_ raw: FfiLaunchItemRecord) -> LaunchItemRecord {
    LaunchItemRecord(
      id: raw.id,
      label: raw.label,
      plistPath: raw.plistPath,
      scope: mapLaunchScope(raw.scope),
      program: raw.program,
      runAtLoad: raw.runAtLoad,
      keepAlive: raw.keepAlive,
      isDisabled: raw.isDisabled,
      isLoaded: raw.isLoaded,
      requiresAdmin: raw.requiresAdmin
    )
  }

  /// 将 FFI Homebrew 过期包条目映射为领域模型
  static func mapBrewOutdated(_ raw: FfiBrewOutdatedEntry) -> BrewOutdatedEntry {
    BrewOutdatedEntry(
      token: raw.token,
      isCask: raw.isCask,
      installedVersions: raw.installedVersions,
      currentVersion: raw.currentVersion,
      pinned: raw.pinned,
      installedOnRequest: raw.installedOnRequest
    )
  }

  /// 将底层 FFI 错误映射为标准化引擎错误
  static func mapError(_ raw: FfiError) -> OhMyMacEngineError {
    switch raw {
    case .ProtectedPath(let message):
      return .protectedPath(message)
    case .InvalidArgument(let message):
      return .invalidArgument(message)
    case .OperationFailed(let message):
      return .operationFailed(message)
    }
  }

  /// 将 FFI 软件来源枚举映射为领域来源枚举
  private static func mapSource(_ raw: FfiInstallSource) -> InstallSource {
    switch raw {
    case .appBundle: .appBundle
    case .appStore: .appStore
    case .homebrewCask: .homebrewCask
    case .homebrewFormula: .homebrewFormula
    case .system: .system
    case .unknown: .unknown
    }
  }

  /// 将 FFI 处理器架构枚举映射为领域架构枚举
  private static func mapArchitecture(_ raw: FfiBinaryArchitecture) -> BinaryArchitecture {
    switch raw {
    case .appleSilicon: .appleSilicon
    case .intel: .intel
    case .universal: .universal
    case .archIndependent: .archIndependent
    case .unknown: .unknown
    }
  }

  /// 将 FFI 代码签名校验状态枚举映射为领域签名状态枚举
  private static func mapCodeSignStatus(_ raw: FfiCodeSignStatus) -> CodeSignStatus {
    switch raw {
    case .signedValid: .signedValid
    case .adHoc: .adHoc
    case .unsigned: .unsigned
    case .brokenSignature: .brokenSignature
    case .unknown: .unknown
    }
  }

  /// 将 FFI 公证与系统内置状态枚举映射为领域公证状态枚举
  private static func mapNotarizationStatus(_ raw: FfiNotarizationStatus) -> NotarizationStatus {
    switch raw {
    case .notarized: .notarized
    case .notNotarized: .notNotarized
    case .systemBuiltIn: .systemBuiltIn
    case .unknown: .unknown
    }
  }

  /// 将 FFI 深度清理分类枚举映射为领域分类枚举
  private static func mapCleanupCategory(_ raw: FfiCleanupCategory) -> CleanupCategory {
    switch raw {
    case .staleProjectArtifacts: .staleProjectArtifacts
    case .duplicateFiles: .duplicateFiles
    case .oldInstallers: .oldInstallers
    case .dockerSlimming: .dockerSlimming
    case .devToolCaches: .devToolCaches
    case .xcodeAppleDev: .xcodeAppleDev
    case .aiModelsAndCaches: .aiModelsAndCaches
    case .orphanedAppLeftovers: .orphanedAppLeftovers
    case .largeOldFiles: .largeOldFiles
    case .systemAndAppCaches: .systemAndAppCaches
    }
  }

  /// 将领域深度清理分类枚举转换为 FFI 分类枚举
  private static func toFfiCleanupCategory(_ value: CleanupCategory) -> FfiCleanupCategory {
    switch value {
    case .staleProjectArtifacts: .staleProjectArtifacts
    case .duplicateFiles: .duplicateFiles
    case .oldInstallers: .oldInstallers
    case .dockerSlimming: .dockerSlimming
    case .devToolCaches: .devToolCaches
    case .xcodeAppleDev: .xcodeAppleDev
    case .aiModelsAndCaches: .aiModelsAndCaches
    case .orphanedAppLeftovers: .orphanedAppLeftovers
    case .largeOldFiles: .largeOldFiles
    case .systemAndAppCaches: .systemAndAppCaches
    }
  }

  /// 将 FFI 清理动作枚举映射为领域动作枚举
  private static func mapActionKind(_ raw: FfiCleanupActionKind) -> CleanupActionKind {
    switch raw {
    case .moveToTrash: .moveToTrash
    case .dockerImageRemove: .dockerImageRemove
    case .dockerVolumeRemove: .dockerVolumeRemove
    case .dockerContainerRemove: .dockerContainerRemove
    case .dockerBuildCachePrune: .dockerBuildCachePrune
    case .ollamaModelRemove: .ollamaModelRemove
    case .xcodeUnavailableSimulatorsPrune: .xcodeUnavailableSimulatorsPrune
    case .emptyTrashVolume: .emptyTrashVolume
    case .timeMachineThinSnapshots: .timeMachineThinSnapshots
    case .removeAppLanguages: .removeAppLanguages
    case .thinUniversalBinary: .thinUniversalBinary
    case .advisoryOnly: .advisoryOnly
    }
  }

  /// 将领域清理动作枚举转换为 FFI 动作枚举
  private static func toFfiActionKind(_ value: CleanupActionKind) -> FfiCleanupActionKind {
    switch value {
    case .moveToTrash: .moveToTrash
    case .dockerImageRemove: .dockerImageRemove
    case .dockerVolumeRemove: .dockerVolumeRemove
    case .dockerContainerRemove: .dockerContainerRemove
    case .dockerBuildCachePrune: .dockerBuildCachePrune
    case .ollamaModelRemove: .ollamaModelRemove
    case .xcodeUnavailableSimulatorsPrune: .xcodeUnavailableSimulatorsPrune
    case .emptyTrashVolume: .emptyTrashVolume
    case .timeMachineThinSnapshots: .timeMachineThinSnapshots
    case .removeAppLanguages: .removeAppLanguages
    case .thinUniversalBinary: .thinUniversalBinary
    case .advisoryOnly: .advisoryOnly
    }
  }

  /// 将 FFI 风险级别枚举映射为领域风险级别枚举
  private static func mapRiskLevel(_ raw: FfiCleanupRiskLevel) -> CleanupRiskLevel {
    switch raw {
    case .safe: .safe
    case .reviewRequired: .reviewRequired
    case .protected: .protected
    }
  }

  /// 将 FFI 清理候选项映射为领域清理候选项模型
  private static func mapCleanupItem(_ raw: FfiCleanupItem) -> CleanupItem {
    CleanupItem(
      id: raw.id,
      category: mapCleanupCategory(raw.category),
      subcategory: raw.subcategory,
      title: raw.title,
      targetPath: raw.targetPath,
      resourceID: raw.resourceId,
      sizeBytes: raw.sizeBytes,
      lastModifiedEpochSecs: raw.lastModifiedEpochSecs,
      inactiveDays: raw.inactiveDays,
      risk: mapRiskLevel(raw.risk),
      action: mapActionKind(raw.action),
      recommendedSelected: raw.recommendedSelected,
      reason: raw.reason,
      rebuildHint: raw.rebuildHint,
      groupID: raw.groupId,
      groupTitle: raw.groupTitle,
      isGroupPrimary: raw.isGroupPrimary,
      projectRoot: raw.projectRoot,
      protectionReason: raw.protectionReason,
      metadataNotes: raw.metadataNotes
    )
  }

  /// 将 FFI 置信度枚举映射为领域置信度枚举
  private static func mapConfidence(_ raw: FfiConfidenceLevel) -> ConfidenceLevel {
    switch raw {
    case .exact: .exact
    case .heuristic: .heuristic
    }
  }

  /// 将 FFI 关联产物分类枚举映射为领域分类枚举
  private static func mapCategory(_ raw: FfiArtifactCategory) -> ArtifactCategory {
    switch raw {
    case .appBinary: .appBinary
    case .cache: .cache
    case .logs: .logs
    case .userData: .userData
    case .preferences: .preferences
    case .container: .container
    case .groupContainer: .groupContainer
    case .launchAgent: .launchAgent
    case .privilegedHelper: .privilegedHelper
    case .shipItUpdater: .shipItUpdater
    case .homebrewCache: .homebrewCache
    }
  }

  /// 将 FFI 关联文件条目映射为领域关联文件模型
  private static func mapArtifact(_ raw: FfiAssociatedArtifact) -> AssociatedArtifact {
    AssociatedArtifact(
      id: raw.id,
      path: raw.path,
      displayName: raw.displayName,
      sizeBytes: raw.sizeBytes,
      confidence: mapConfidence(raw.confidence),
      category: mapCategory(raw.category),
      reason: raw.reason,
      isProtected: raw.isProtected,
      requiresAdmin: raw.requiresAdmin,
      safeToClean: raw.safeToClean
    )
  }

  /// 将 FFI 启动项作用域枚举映射为领域作用域枚举
  private static func mapLaunchScope(_ raw: FfiLaunchItemScope) -> LaunchItemScope {
    switch raw {
    case .userAgent: .userAgent
    case .globalAgent: .globalAgent
    case .globalDaemon: .globalDaemon
    case .loginItem: .loginItem
    }
  }
}
