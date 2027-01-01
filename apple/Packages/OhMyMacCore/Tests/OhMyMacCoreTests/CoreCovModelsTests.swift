// 覆盖核心软件、杂乱整理、应用存储分析与深度清理领域模型的正例、负例与边界测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 验证核心软件实体、版本比较器、杂乱整理、存储分析及深度清理模型行为的测试套件。
@Suite("Coverage: Core Domain Models")
struct CoreCovModelsTests {
  /// 验证安装来源、架构、代码签名与公证状态枚举的展示属性与标识一致性。
  @Test("InstallSource, BinaryArchitecture, CodeSignStatus, and NotarizationStatus metadata")
  func softwareEnumMetadataAndDisplay() {
    for source in InstallSource.allCases {
      #expect(source.id == source.rawValue)
      #expect(!source.displayName.isEmpty)
      #expect(!source.systemImage.isEmpty)
    }
    for arch in BinaryArchitecture.allCases {
      #expect(!arch.displayName.isEmpty)
    }
    for sign in CodeSignStatus.allCases {
      #expect(!sign.displayName.isEmpty)
    }
    for notarization in NotarizationStatus.allCases {
      #expect(!notarization.displayName.isEmpty)
    }
  }

  /// 验证软件条目的稳定规则键、闲置判定、架构与签名风险派生及安全元数据拷贝逻辑。
  @Test("SoftwareItem computed properties cover positive, negative, and boundary inputs")
  func softwareItemDerivedPropertiesAndBoundaries() {
    let reference = Date()
    let staleEpoch = UInt64(reference.addingTimeInterval(-120 * 24 * 3_600).timeIntervalSince1970)
    let freshEpoch = UInt64(reference.addingTimeInterval(-2 * 24 * 3_600).timeIntervalSince1970)

    let formula = SoftwareItem(
      id: "f:jq",
      name: "jq",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/jq",
      diskBytes: 2_000_000_000,
      brewToken: "JQ",
      installedOnRequest: false,
      lastUsedEpoch: staleEpoch
    )
    #expect(formula.stableRuleKey == "brew:formula:jq")
    #expect(formula.isTransitiveFormulaDependency)
    #expect(!formula.isLargeOrUnused)
    #expect(!formula.isUnused(forAtLeastDays: 30, referenceDate: reference))
    #expect(!formula.isAppBundleCandidate)

    let cask = SoftwareItem(
      id: "c:raycast",
      name: "Raycast",
      bundleID: "com.raycast.macos",
      source: .homebrewCask,
      installPath: "/Applications/Raycast.app",
      architecture: .intel,
      diskBytes: 1_500_000_000,
      brewToken: "Raycast",
      lastUsedEpoch: freshEpoch,
      codeSignStatus: .unsigned,
      notarizationStatus: .notNotarized
    )
    #expect(cask.stableRuleKey == "brew:cask:raycast")
    #expect(!cask.isTransitiveFormulaDependency)
    #expect(cask.isLargeOrUnused)
    #expect(!cask.isUnused(forAtLeastDays: 30, referenceDate: reference))
    #expect(!cask.isUnused(forAtLeastDays: 0, referenceDate: reference))
    #expect(cask.hasObjectiveSignatureRisk)
    #expect(cask.isAppBundleCandidate)
    #if arch(arm64)
      #expect(cask.isLegacyArchitecture)
    #endif

    let bundleOnly = SoftwareItem(
      id: "a:old",
      name: "OldApp",
      bundleID: "Com.Example.Old",
      source: .appBundle,
      installPath: "/Applications/OldApp.app",
      diskBytes: 0,
      lastUsedEpoch: staleEpoch,
      codeSignStatus: .brokenSignature,
      isLegacy32Bit: true
    )
    #expect(bundleOnly.stableRuleKey == "bundle:com.example.old")
    #expect(bundleOnly.isLargeOrUnused)
    #expect(bundleOnly.isUnused(forAtLeastDays: 90, referenceDate: reference))
    #expect(bundleOnly.isLegacyArchitecture)
    #expect(bundleOnly.hasObjectiveSignatureRisk)

    let pathFallback = SoftwareItem(
      id: "a:bare",
      name: "Bare",
      source: .appBundle,
      installPath: "/Applications/Bare.app",
      diskBytes: 100,
      codeSignStatus: .signedValid,
      notarizationStatus: .notNotarized
    )
    #expect(pathFallback.stableRuleKey == "path:/applications/bare.app")
    #expect(!pathFallback.isLargeOrUnused)
    #expect(pathFallback.hasObjectiveSignatureRisk)

    let systemItem = SoftwareItem(
      id: "sys:safari",
      name: "Safari",
      source: .system,
      installPath: "/System/Applications/Safari.app",
      diskBytes: 3_000_000_000,
      lastUsedEpoch: staleEpoch,
      codeSignStatus: .signedValid,
      notarizationStatus: .notNotarized
    )
    #expect(!systemItem.isLargeOrUnused)
    #expect(!systemItem.hasObjectiveSignatureRisk)

    let enriched = pathFallback.withSecurityMetadata(
      codeSignStatus: .adHoc,
      signingTeamID: "TEAM123456",
      notarizationStatus: .notarized
    )
    #expect(enriched.codeSignStatus == .adHoc)
    #expect(enriched.signingTeamID == "TEAM123456")
    #expect(enriched.notarizationStatus == .notarized)
    #expect(!enriched.hasObjectiveSignatureRisk)
  }

  /// 验证进度比例钳位、核心错误描述与自然版本号比较器的全分支边界行为。
  @Test("ScanProgressEvent, OhMyMacEngineError, and VersionComparator edge cases")
  func progressErrorsAndVersionComparatorBoundaries() {
    let zeroProgress = ScanProgressEvent(
      stage: "init",
      message: "",
      completedSteps: 5,
      totalSteps: 0,
      discoveredCount: 0
    )
    #expect(zeroProgress.fractionCompleted == 0)

    let overProgress = ScanProgressEvent(
      stage: "done",
      message: "",
      completedSteps: 20,
      totalSteps: 10,
      discoveredCount: 3
    )
    #expect(overProgress.fractionCompleted == 1.0)

    let health = CoreHealthInfo(
      engineVersion: "1.0.0",
      rustTarget: "aarch64-apple-darwin",
      hostArch: "aarch64",
      registeredProviders: ["app_bundle"],
      uptimeMs: 42
    )
    #expect(health.uptimeMs == 42)

    let sudoReq = SudoPromptRequest(operationID: "op-1", prompt: "Password:", attempt: 1)
    #expect(sudoReq.attempt == 1)

    #expect(OhMyMacEngineError.protectedPath("/System").errorDescription == "/System")
    #expect(OhMyMacEngineError.invalidArgument("bad arg").errorDescription == "bad arg")
    #expect(OhMyMacEngineError.operationFailed("boom").errorDescription == "boom")

    #expect(VersionComparator.compare("v1.0.0", "V1.0") == .orderedSame)
    #expect(VersionComparator.compare("1.0", "1.0.0") == .orderedSame)
    #expect(VersionComparator.compare("1.0.1", "1.0") == .orderedDescending)
    #expect(VersionComparator.compare("1.0", "1.0.1") == .orderedAscending)
    #expect(VersionComparator.compare("1.0_2", "1.0_1") == .orderedDescending)
    #expect(VersionComparator.compare("1.0_1", "1.0") == .orderedDescending)
    #expect(VersionComparator.compare("1.0", "1.0_1") == .orderedAscending)
    #expect(VersionComparator.compare("1.0,200", "1.0,100") == .orderedDescending)
    #expect(VersionComparator.compare("1.0,100", "1.0") == .orderedSame)

    #expect(VersionComparator.compare("1.0-dev", "1.0-alpha") == .orderedAscending)
    #expect(VersionComparator.compare("1.0-alpha", "1.0-beta") == .orderedAscending)
    #expect(VersionComparator.compare("1.0-beta", "1.0-pre") == .orderedAscending)
    #expect(VersionComparator.compare("1.0-preview", "1.0-rc") == .orderedAscending)
    #expect(VersionComparator.compare("1.0-rc", "1.0") == .orderedAscending)
    #expect(VersionComparator.compare("1.0", "1.0-rc") == .orderedDescending)
    #expect(VersionComparator.compare("1.0-rc", "1.0-patch") == .orderedAscending)
    #expect(VersionComparator.compare("1.0-patch", "1.0-rc") == .orderedDescending)
    #expect(VersionComparator.compare("1.0a", "1.0b") == .orderedAscending)
    #expect(VersionComparator.compare("1.0a", "1.0") == .orderedDescending)
    #expect(VersionComparator.compare("1.0", "1.0a") == .orderedAscending)
    #expect(VersionComparator.compare("1.0.2", "1.0.alpha") == .orderedDescending)
    #expect(VersionComparator.compare("1.0.alpha", "1.0.2") == .orderedAscending)
    #expect(VersionComparator.compare("1.0.2", "1.0.patch") == .orderedAscending)
    #expect(VersionComparator.compare("1.0.patch", "1.0.2") == .orderedDescending)
    #expect(VersionComparator.compare("1.0-alpha", "1.0-alpha") == .orderedSame)
    #expect(VersionComparator.compare("1.0-zeta", "1.0-alpha2") == .orderedDescending)
    #expect(VersionComparator.isNewer("2.0.0", than: "1.9.9"))
    #expect(!VersionComparator.isNewer("1.0.0", than: "1.0.0"))
  }

  /// 验证杂乱文件整理枚举、扩展名与元数据归类逻辑以及请求报告构造。
  @Test("ClutterModels covers enums, extension classification, metadata notes, and payloads")
  func clutterModelsClassificationAndPayloads() {
    for policy in DuplicateRetentionPolicy.allCases {
      #expect(policy.id == policy.rawValue)
      #expect(!policy.displayName.isEmpty)
      #expect(!policy.systemImage.isEmpty)
    }
    for source in DownloadSourceKind.allCases {
      #expect(source.id == source.rawValue)
      #expect(!source.displayName.isEmpty)
      #expect(!source.systemImage.isEmpty)
    }
    for kind in DownloadItemKind.allCases {
      #expect(kind.id == kind.rawValue)
      #expect(!kind.displayName.isEmpty)
      #expect(!kind.systemImage.isEmpty)
    }
    for bucket in ClutterSizeBucket.allCases {
      #expect(bucket.id == bucket.rawValue)
      #expect(bucket.minBytes >= 100_000_000)
      #expect(!bucket.displayName.isEmpty)
    }
    for age in ClutterAgeBucket.allCases {
      #expect(age.id == age.rawValue)
      #expect(age.minDays >= 30)
      #expect(!age.displayName.isEmpty)
    }
    for fileKind in ClutterFileKind.allCases {
      #expect(fileKind.id == fileKind.rawValue)
      #expect(!fileKind.displayName.isEmpty)
      #expect(!fileKind.systemImage.isEmpty)
    }

    let cases: [(String, [String], ClutterFileKind)] = [
      ("/tmp/a.bin", ["类型标识：audio"], .audio),
      ("/tmp/b.mp4", ["类型标识：invalid_kind"], .video),
      ("/tmp/c.flac", [], .audio),
      ("/tmp/d.heic", [], .image),
      ("/tmp/e.tar.gz", [], .archive),
      ("/tmp/f.pdf", [], .document),
      ("/tmp/g.dmg", [], .diskImage),
      ("/tmp/h.unknownext", [], .other),
    ]
    for (path, notes, expected) in cases {
      let item = CleanupItem(
        id: path,
        category: .largeOldFiles,
        subcategory: "large",
        title: "file",
        targetPath: path,
        resourceID: path,
        sizeBytes: 0,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "test",
        metadataNotes: notes
      )
      #expect(ClutterFileKind.classify(item: item) == expected)
    }

    let vol = ClutterVolumeOption(
      path: "/Volumes/SSD",
      name: "SSD",
      isExternal: true,
      isRemovable: true,
      availableBytes: 500,
      totalBytes: 1_000
    )
    #expect(vol.id == "/Volumes/SSD")

    let dl = DownloadClutterItem(
      id: "dl-1",
      title: "App.dmg",
      path: "/Users/demo/Downloads/App.dmg",
      sizeBytes: 1_024,
      sourceKind: .safari,
      sourceLabel: "Safari",
      whereFromURL: "https://example.com/App.dmg",
      itemKind: .installer,
      downloadedEpochSecs: 100,
      inactiveDays: 10,
      isProtected: false
    )
    let req = ClutterScanRequest(scanRoots: ["/tmp"], operationID: "op-c")
    let report = ClutterScanReport(
      scannedRoots: req.scanRoots,
      availableVolumes: [vol],
      downloads: [dl],
      totalReclaimableBytes: 1_024
    )
    #expect(report.downloads.count == 1)
    #expect(report.availableVolumes.first?.id == "/Volumes/SSD")
  }

  /// 验证存储分析、关联产物资格派生、废纸篓执行报告与启动项/TCC 模型。
  @Test("StorageModels covers artifact eligibility, shortDisplayPath, totals, and TCC scopes")
  func storageModelsEligibilityAndTotals() {
    for conf in ConfidenceLevel.allCases {
      #expect(!conf.displayName.isEmpty)
    }
    for cat in ArtifactCategory.allCases {
      #expect(!cat.groupTitle.isEmpty)
      #expect(!cat.displayName.isEmpty)
      #expect(!cat.systemImage.isEmpty)
      let expectedSafe =
        cat == .cache || cat == .logs || cat == .shipItUpdater || cat == .homebrewCache
      #expect(cat.isSafeCache == expectedSafe)
    }

    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let homeArtifact = AssociatedArtifact(
      id: "a1",
      path: "\(home)/Library/Caches/demo",
      displayName: "demo",
      sizeBytes: 256,
      confidence: .exact,
      category: .cache,
      reason: "cache"
    )
    #expect(homeArtifact.isSelectableForRemoval)
    #expect(homeArtifact.isSelectableForLeftoverRemoval)
    #expect(homeArtifact.shortDisplayPath == "~/Library/Caches/demo")

    let binaryArtifact = AssociatedArtifact(
      id: "a2",
      path: "/Applications/Demo.app",
      displayName: "Demo.app",
      sizeBytes: 1_024,
      confidence: .exact,
      category: .appBinary,
      reason: "binary"
    )
    #expect(binaryArtifact.isSelectableForRemoval)
    #expect(!binaryArtifact.isSelectableForLeftoverRemoval)
    #expect(binaryArtifact.shortDisplayPath == "/Applications/Demo.app")

    let adminArtifact = AssociatedArtifact(
      id: "a3",
      path: "/Library/LaunchDaemons/x.plist",
      displayName: "x.plist",
      sizeBytes: nil,
      confidence: .heuristic,
      category: .privilegedHelper,
      reason: "root",
      isProtected: false,
      requiresAdmin: true
    )
    #expect(!adminArtifact.isSelectableForRemoval)
    #expect(!adminArtifact.isSelectableForLeftoverRemoval)

    let breakdown = AppStorageBreakdown(
      appID: "app:1",
      binaryBytes: 100,
      cacheBytes: 200,
      userDataBytes: 300,
      otherBytes: 400,
      artifacts: [homeArtifact, binaryArtifact]
    )
    #expect(breakdown.totalBytes == 1_000)

    let cacheSummary = AppCacheSummary(
      appID: "app:1",
      appName: "Demo",
      source: .appBundle,
      installPath: "/Applications/Demo.app",
      isProtected: false,
      cacheBytes: 200,
      artifactCount: 1,
      categoriesSummary: "Cache",
      artifacts: [homeArtifact]
    )
    #expect(cacheSummary.id == "app:1")

    let orphan = OrphanLeftoverGroup(
      id: "orph:1",
      inferredName: "OldApp",
      bundleID: "com.old.app",
      confidence: .heuristic,
      totalBytes: 500,
      artifacts: [homeArtifact]
    )
    let globalReport = GlobalSpaceReport(
      totalCacheBytes: 200,
      totalOrphanBytes: 500,
      totalQuickCleanBytes: 300,
      appCacheSummaries: [cacheSummary],
      orphanGroups: [orphan],
      quickCleanItems: [homeArtifact]
    )
    #expect(globalReport.totalReclaimableBytes == 1_000)
  }

  /// 验证废纸篓执行报告、后台启动项作用域与路径折叠以及单应用 TCC 权限模型。
  @Test("StorageModels covers TrashExecutionReport, LaunchItemRecord, and TccInspectionResult")
  func storageModelsTrashLaunchAndTcc() {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let failure = TrashFailure(path: "/tmp/x", reason: "denied")
    let trashReport = TrashExecutionReport(
      movedCount: 1,
      freedBytes: 256,
      movedPaths: ["/tmp/y"],
      failures: [failure],
      alreadyGoneCount: 1,
      alreadyGonePaths: ["/tmp/z"]
    )
    #expect(trashReport.failures.first?.path == "/tmp/x")

    for scope in LaunchItemScope.allCases {
      #expect(!scope.displayName.isEmpty)
      #expect(scope.requiresAdmin == (scope == .globalAgent || scope == .globalDaemon))
    }
    let userLaunch = LaunchItemRecord(
      id: "l1",
      label: "com.demo.agent",
      plistPath: "\(home)/Library/LaunchAgents/com.demo.agent.plist",
      scope: .userAgent
    )
    let sysLaunch = LaunchItemRecord(
      id: "l2",
      label: "com.demo.daemon",
      plistPath: "/Library/LaunchDaemons/com.demo.daemon.plist",
      scope: .globalDaemon,
      requiresAdmin: true
    )
    #expect(userLaunch.shortPlistPath.hasPrefix("~/"))
    #expect(sysLaunch.shortPlistPath == "/Library/LaunchDaemons/com.demo.daemon.plist")

    let toggleReq = LaunchItemToggleRequest(
      operationID: "op-l",
      label: "com.demo.agent",
      plistPath: userLaunch.plistPath,
      scope: .userAgent,
      enabled: false
    )
    #expect(!toggleReq.enabled)

    for scope in TccPermissionScope.allCases {
      #expect(!scope.displayName.isEmpty)
    }
    let tccRec = TccPermissionRecord(
      service: "kTCCServiceCamera",
      tccutilServiceName: "Camera",
      displayName: "Camera",
      symbolName: "camera",
      allowed: true,
      scope: .user,
      settingsURL: nil
    )
    #expect(tccRec.id == "user:kTCCServiceCamera")
    let unrestricted = TccInspectionResult(
      permissions: [tccRec], systemDBRestricted: false, userDBRestricted: false
    )
    let restricted = TccInspectionResult(
      permissions: [], systemDBRestricted: true, userDBRestricted: false
    )
    #expect(!unrestricted.isPartiallyRestricted)
    #expect(restricted.isPartiallyRestricted)
  }

  /// 验证深度清理分类、动作危险等级、风险标识与条目可选边界。
  @Test("CleanupModels covers all categories, action kinds, risk levels, and item flags")
  func cleanupModelsCategoriesActionsAndBoundaries() {
    for cat in CleanupCategory.allCases {
      #expect(cat.id == cat.rawValue)
      #expect(!cat.displayName.isEmpty)
      #expect(!cat.fullTitle.isEmpty)
      #expect(!cat.systemImage.isEmpty)
      let expectedDeclutter =
        cat == .duplicateFiles || cat == .largeOldFiles || cat == .oldInstallers
        || cat == .staleProjectArtifacts
      #expect(cat.isDeclutterCategory == expectedDeclutter)
    }

    let allActions: [CleanupActionKind] = [
      .moveToTrash, .dockerImageRemove, .dockerVolumeRemove, .dockerContainerRemove,
      .dockerBuildCachePrune, .ollamaModelRemove, .xcodeUnavailableSimulatorsPrune,
      .emptyTrashVolume, .timeMachineThinSnapshots, .removeAppLanguages,
      .thinUniversalBinary, .advisoryOnly,
    ]
    for action in allActions {
      #expect(!action.displayName.isEmpty)
      #expect(action.isExecutable == (action != .advisoryOnly))
      #expect(action.requiresIrreversibleConfirmation == action.isIrreversibleCLI)
      let expectedBinary = action == .removeAppLanguages || action == .thinUniversalBinary
      #expect(action.isBinarySlimmingAction == expectedBinary)
    }
    #expect(!CleanupActionKind.moveToTrash.isIrreversibleCLI)
    #expect(!CleanupActionKind.moveToTrash.isDestructiveSystemAction)
    #expect(CleanupActionKind.emptyTrashVolume.isDestructiveSystemAction)
    #expect(CleanupActionKind.dockerImageRemove.isIrreversibleCLI)
    #expect(!CleanupActionKind.dockerImageRemove.isDestructiveSystemAction)

    for risk in [CleanupRiskLevel.safe, .reviewRequired, .protected] {
      #expect(!risk.displayName.isEmpty)
    }

    let selectable = CleanupItem(
      id: "i1",
      category: .devToolCaches,
      subcategory: "npm",
      title: "npm",
      targetPath: "/Users/demo/.npm",
      resourceID: "res1",
      sizeBytes: 0,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "cache"
    )
    #expect(selectable.isSelectable)
    #expect(selectable.isFilesystemPath)

    let advisory = CleanupItem(
      id: "i2",
      category: .dockerSlimming,
      subcategory: "img",
      title: "img",
      targetPath: "docker://img1",
      resourceID: "img1",
      sizeBytes: 100,
      risk: .safe,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "info"
    )
    #expect(!advisory.isSelectable)
    #expect(!advisory.isFilesystemPath)

    let protected = CleanupItem(
      id: "i3",
      category: .duplicateFiles,
      subcategory: "dup",
      title: "primary",
      targetPath: "/Users/demo/a.txt",
      resourceID: "r3",
      sizeBytes: 10,
      risk: .protected,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "primary",
      isGroupPrimary: true
    )
    #expect(!protected.isSelectable)

    let summary = CategorySummary(
      category: .devToolCaches, itemCount: 1, reclaimableBytes: 0, protectedCount: 0
    )
    #expect(summary.id == .devToolCaches)
    let outcome = CleanupActionOutcome(
      itemID: "i1", succeeded: true, reclaimedBytes: 0, message: "ok"
    )
    #expect(outcome.id == "i1")
    #expect(!CleanupConfig.defaultScanDirectories.isEmpty)
  }
}
