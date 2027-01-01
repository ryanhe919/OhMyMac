// 覆盖浏览器管家、智能养护、空间透镜、扩展、粉碎机、进程维护、恶意软件与隐私等扩展领域模型。

import Foundation
import Testing

@testable import OhMyMacCore

/// 验证第二批领域模型的展示文案、校验规则、派生属性与边界条件。
@Suite("Coverage: Subdomain Models")
struct CoreCovModelsDomainTests {
  /// 验证浏览器管家模型枚举、总览替换方法及 Chromium 32 位扩展 ID 校验边界。
  @Test("BrowserCareModels validates extension IDs and replaces host installations")
  func browserCareModelsAndExtensionIDValidation() {
    for browser in ChromiumBrowserKind.allCases {
      #expect(browser.id == browser.rawValue)
      #expect(!browser.displayName.isEmpty)
      #expect(!browser.shortName.isEmpty)
      #expect(!browser.systemImage.isEmpty)
    }
    for action in BrowserCareActionKind.allCases {
      #expect(action.id == action.rawValue)
    }

    let domain = BrowserCareDomainSummary(domain: "example.com", tabCount: 3, duplicateCount: 1)
    #expect(domain.id == "example.com")
    let snap = BrowserCareBrowserSnapshot(browser: .chrome, connected: true, domains: [domain])
    #expect(snap.id == "chrome")
    #expect(snap.displayName == "Google Chrome")
    let host = BrowserCareHostInstallEntry(
      browser: .brave, manifestPath: "/tmp/host.json", installed: true
    )
    #expect(host.id == "brave")
    #expect(host.displayName == "Brave")

    let overview = BrowserCareOverview(browsers: [snap], totalTabs: 3)
    let replaced = overview.replacingHostInstallations([host])
    #expect(replaced.hostInstallations.count == 1)
    #expect(replaced.totalTabs == 3)

    let validID = String(repeating: "a", count: 32)
    let validRangeID = "abcdefghijklmnopabcdefghijklmnop"
    #expect(BrowserCareRegisterRequest.isValidChromiumExtensionID(validID))
    #expect(BrowserCareRegisterRequest.isValidChromiumExtensionID(validRangeID))
    #expect(!BrowserCareRegisterRequest.isValidChromiumExtensionID("short"))
    #expect(
      !BrowserCareRegisterRequest.isValidChromiumExtensionID(String(repeating: "q", count: 32)))
    #expect(
      !BrowserCareRegisterRequest.isValidChromiumExtensionID(String(repeating: "A", count: 32)))
  }

  /// 验证智能养护维度、评分评级分档边界、超满分钳制与卡片推荐模型。
  @Test("SmartCareModels covers dimensions, statuses, grades, clamping, and recommendations")
  func smartCareModelsAndScoreBoundaries() {
    for dim in SmartCareDimension.allCases {
      #expect(dim.id == dim.rawValue)
      #expect(!dim.displayName.isEmpty)
      #expect(!dim.systemImage.isEmpty)
      #expect(!dim.targetSection.isEmpty)
    }
    for status in SmartCareDimensionStatus.allCases {
      #expect(!status.displayName.isEmpty)
    }
    for grade in HealthGrade.allCases {
      #expect(!grade.displayName.isEmpty)
    }
    for prio in RecommendationPriority.allCases {
      #expect(!prio.displayName.isEmpty)
    }

    #expect(HealthGrade.fromScore(100) == .excellent)
    #expect(HealthGrade.fromScore(90) == .excellent)
    #expect(HealthGrade.fromScore(89) == .good)
    #expect(HealthGrade.fromScore(75) == .good)
    #expect(HealthGrade.fromScore(74) == .fair)
    #expect(HealthGrade.fromScore(55) == .fair)
    #expect(HealthGrade.fromScore(54) == .needsAttention)
    #expect(HealthGrade.fromScore(0) == .needsAttention)

    let clamped = MacHealthScore(score: 250)
    #expect(clamped.score == 100)
    #expect(clamped.grade == .excellent)

    let factor = HealthScoreFactor(key: "disk", title: "Disk", impact: -5, detail: "low")
    #expect(factor.id == "disk")
    let card = SmartCareCard(dimension: .clean, status: .actionable, headline: "1 GB", detail: "d")
    #expect(card.id == "clean")
    let rec = SmartCareRecommendation(
      id: "r1", priority: .high, title: "Clean", detail: "Now", targetSection: "deep_cleanup"
    )
    let report = SmartCareReport(cards: [card], healthScore: clamped, recommendations: [rec])
    #expect(report.cards.count == 1)
  }

  /// 验证空间透镜节点资格、聚合标题、下钻能力与队列构造逻辑。
  @Test("SpaceLensModels covers node kinds, drill-down, trash queue eligibility, and mock state")
  func spaceLensModelsAndNodeEligibility() {
    for kind in SpaceNodeKind.allCases {
      #expect(kind.id == kind.rawValue)
      #expect(!kind.displayName.isEmpty)
      #expect(!kind.systemImage.isEmpty)
    }

    let dirNode = SpaceLensNode(
      id: "/tmp/dir", name: "dir", path: "/tmp/dir", kind: .directory, sizeBytes: 100,
      hasChildren: true
    )
    #expect(dirNode.displayTitle == "dir")
    #expect(dirNode.canQueueForTrash)
    #expect(dirNode.canDrillDown)
    #expect(dirNode.apparentSizeBytes == 100)

    let otherNode = SpaceLensNode(
      id: "other", name: "other", path: "/tmp/__other__", kind: .otherAggregated, sizeBytes: 50,
      itemCount: 12
    )
    #expect(!otherNode.displayTitle.isEmpty)
    #expect(otherNode.displayTitle != "other")
    #expect(!otherNode.canQueueForTrash)
    #expect(!otherNode.canDrillDown)

    let protectedApp = SpaceLensNode(
      id: "/System/A.app", name: "A.app", path: "/System/A.app", kind: .appBundle, sizeBytes: 50,
      isProtected: true, hasChildren: true
    )
    #expect(!protectedApp.canQueueForTrash)
    #expect(protectedApp.canDrillDown)

    let queueFromNode = SpaceLensQueueItem(node: dirNode)
    #expect(queueFromNode.id == dirNode.path)
    let queueManual = SpaceLensQueueItem(name: "f", path: "/tmp/f", kind: .file, sizeBytes: 0)
    #expect(queueManual.id == "/tmp/f")

    let crumb = SpaceLensBreadcrumb(name: "tmp", path: "/tmp")
    #expect(crumb.id == "/tmp")
    let level = SpaceLensLevelView(
      sessionID: "s1", currentPath: "/tmp", breadcrumbs: [crumb], nodes: [dirNode]
    )
    #expect(level.nodes.count == 1)
    let mockState = MockSpaceLensState()
    #expect(mockState.nextSessionSeq == 1)
  }

  /// 验证扩展与插件分类、作用域、启用状态拷贝及清单统计重建逻辑。
  @Test("ExtensionModels covers categories, scopes, withEnabled, and inventory rebuild")
  func extensionModelsAndInventoryRebuild() {
    for cat in ExtensionCategory.allCases {
      #expect(cat.id == cat.rawValue)
      #expect(!cat.displayName.isEmpty)
      #expect(!cat.systemImage.isEmpty)
    }
    for scope in ExtensionScope.allCases {
      #expect(scope.id == scope.rawValue)
      #expect(!scope.displayName.isEmpty)
      #expect(!scope.systemImage.isEmpty)
    }

    let item = ExtensionItem(
      id: "ext-1", name: "DemoExt", identifier: "com.demo.ext", category: .audioPlugin,
      scope: .user, path: "/tmp/Demo.component", sizeBytes: 4_096, isEnabled: true,
      canToggle: true, canRemove: true, isProtected: false
    )
    let disabled = item.withEnabled(false)
    #expect(!disabled.isEnabled)
    let protected = ExtensionItem(
      id: "ext-2", name: "SysExt", category: .quickLookPlugin, scope: .appleBuiltIn,
      path: "/System/Sys.qlgenerator", sizeBytes: 1_024, isEnabled: true,
      canRemove: true, isProtected: true
    )
    let rebuilt = ExtensionInventory.rebuilt(items: [disabled, protected], warnings: ["warn"])
    #expect(rebuilt.totalSizeBytes == 5_120)
    #expect(rebuilt.enabledCount == 1)
    #expect(rebuilt.removableCount == 1)
    #expect(rebuilt.warnings == ["warn"])
  }

  /// 验证文件粉碎覆写模式、安全准入枚举、目标预检属性与模拟状态容器。
  @Test("ShredderModels covers modes, target kinds, safety predicates, and mock state")
  func shredderModelsAndMockState() {
    for mode in ShredOverwriteMode.allCases {
      #expect(mode.id == mode.rawValue)
      #expect(mode.passCount == (mode == .singlePassRandom ? 1 : 3))
      #expect(!mode.displayName.isEmpty)
      #expect(!mode.shortLabel.isEmpty)
    }
    for kind in ShredTargetKind.allCases {
      #expect(kind.id == kind.rawValue)
      #expect(!kind.displayName.isEmpty)
      #expect(!kind.systemImage.isEmpty)
    }

    let allowed = ShredTargetInspection(
      path: "/tmp/a.txt", name: "a.txt", kind: .file, sizeBytes: 10,
      occupyingProcesses: ["vim"], safety: .allowed
    )
    #expect(allowed.id == "/tmp/a.txt")
    #expect(allowed.isAllowed)
    #expect(allowed.blockReason == nil)
    #expect(allowed.hasOccupyingProcesses)

    let blocked = ShredTargetInspection(
      path: "/System/x", name: "x", kind: .symlink, sizeBytes: 0,
      safety: .blocked(reason: "SIP")
    )
    #expect(!blocked.isAllowed)
    #expect(blocked.blockReason == "SIP")
    #expect(!blocked.hasOccupyingProcesses)

    let outcome = ShredItemOutcome(path: "/tmp/a.txt", succeeded: true, bytesShredded: 10)
    #expect(outcome.id == "/tmp/a.txt")
    let state = MockShredderState()
    state.registerInspection(allowed)
    state.setForcedFailure(path: "/tmp/fail", reason: "busy")
    let snap = state.executionSnapshot()
    #expect(snap.count == 0)
    #expect(snap.mode == nil)
  }

  /// 验证启动项与进程模型、路径折叠、启停状态重置及运行态图形应用叠加逻辑。
  @Test("ProcessAndLaunchModels covers startup scopes, withEnabled reset, and process overlays")
  func processAndLaunchModelsAndOverlays() {
    for kind in BackgroundItemKind.allCases {
      #expect(kind.id == kind.rawValue)
      #expect(!kind.displayName.isEmpty)
      #expect(!kind.systemImage.isEmpty)
    }
    #expect(BackgroundItemKind.userLaunchAgent.launchItemScope == .userAgent)
    #expect(BackgroundItemKind.globalLaunchAgent.launchItemScope == .globalAgent)
    #expect(BackgroundItemKind.globalLaunchDaemon.launchItemScope == .globalDaemon)
    #expect(BackgroundItemKind.loginItem.launchItemScope == nil)

    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let runningItem = GlobalStartupItem(
      id: "st-1", label: "com.demo", displayName: "Demo", kind: .userLaunchAgent,
      plistPath: "\(home)/Library/LaunchAgents/com.demo.plist", isEnabled: true,
      isRunning: true, runningPID: 555, cpuPercentTenths: 120, memoryBytes: 8_192
    )
    #expect(runningItem.shortPlistPath?.hasPrefix("~/") == true)
    let keptRunning = runningItem.withEnabled(true)
    #expect(keptRunning.runningPID == 555)
    let stopped = runningItem.withEnabled(false)
    #expect(!stopped.isEnabled)
    #expect(!stopped.isRunning)
    #expect(stopped.runningPID == nil)
    #expect(stopped.memoryBytes == 0)

    let globalItem = GlobalStartupItem(
      id: "st-2", label: "com.sys", displayName: "Sys", kind: .globalLaunchDaemon,
      plistPath: "/Library/LaunchDaemons/com.sys.plist", isEnabled: true
    )
    #expect(globalItem.shortPlistPath == "/Library/LaunchDaemons/com.sys.plist")
    let nilPathItem = GlobalStartupItem(
      id: "st-3", label: "com.login", displayName: "Login", kind: .loginItem, isEnabled: true
    )
    #expect(nilPathItem.shortPlistPath == nil)
    let inv = GlobalStartupInventory(loginItems: [nilPathItem], backgroundItems: [runningItem])
    #expect(inv.allItems.count == 2)

    let baseProc = ProcessSample(
      pid: 777, ppid: 1, name: "demo-bin", userName: "me",
      cpuPercentTenths: 10, memoryBytes: 1_024, cpuTimeSecs: 5
    )
    #expect(baseProc.id == 777)
    #expect(baseProc.expectedIdentityName == "demo-bin")
    let overlay = RunningAppProcessOverlay(
      pid: 777, localizedName: "Demo App", bundleID: "com.demo.app",
      isRegularGuiApp: true, isUnresponsive: true
    )
    let merged = baseProc.withRunningAppOverlay(overlay)
    #expect(merged.name == "Demo App")
    #expect(merged.expectedIdentityName == "demo-bin")
    #expect(merged.bundleID == "com.demo.app")
    #expect(merged.isGuiApp && merged.isHung)

    let emptyOverlay = RunningAppProcessOverlay(
      pid: 777, localizedName: "", bundleID: nil, isRegularGuiApp: false, isUnresponsive: false
    )
    let unchanged = baseProc.withRunningAppOverlay(emptyOverlay)
    #expect(unchanged.name == "demo-bin")
    #expect(unchanged.sampledName == nil)
  }

  /// 验证系统维护、恶意软件查杀、隐私痕迹与相似图片领域模型属性与统计计算。
  @Test("Maintenance, Malware, Privacy, and SimilarImages models cover all enum and stats paths")
  func maintenanceMalwarePrivacyAndSimilarModels() {
    for task in MaintenanceTaskID.allCases {
      #expect(task.id == task.rawValue)
      #expect(!task.displayName.isEmpty)
      #expect(!task.systemImage.isEmpty)
    }
    for st in MaintenanceTaskStatus.allCases { #expect(!st.displayName.isEmpty) }
    for rk in MaintenanceRiskLevel.allCases { #expect(!rk.displayName.isEmpty) }
    let vol = MaintenanceVolumeOption(
      path: "/", name: "Macintosh HD", indexingStatus: "on", isStartupDisk: true
    )
    #expect(vol.id == "/")
    let tRes = MaintenanceTaskResult(
      taskID: .freeUpRam, status: .succeeded, summary: "ok", detail: "d"
    )
    #expect(tRes.id == .freeUpRam)
    let logEv = MaintenanceLogEvent(
      operationID: "op-m", taskID: .flushDnsCache, stream: "stdout", line: "done"
    )
    #expect(!logEv.id.isEmpty)

    for mode in MalwareScanMode.allCases {
      #expect(mode.id == mode.rawValue)
      #expect(!mode.displayName.isEmpty)
      #expect(!mode.subtitle.isEmpty)
      #expect(!mode.systemImage.isEmpty)
    }
    for sev in MalwareSeverity.allCases {
      #expect(sev.id == sev.rawValue)
      #expect(!sev.displayName.isEmpty)
    }
    for layer in MalwareDetectionLayer.allCases {
      #expect(layer.id == layer.rawValue)
      #expect(!layer.displayName.isEmpty)
    }
    for kind in MalwareWhitelistMatchKind.allCases {
      #expect(kind.id == kind.rawValue)
      #expect(!kind.displayName.isEmpty)
    }
    let threat = MalwareThreat(
      id: "t1", ruleID: "r1", ruleName: "EICAR", family: "Test", severity: .high,
      layer: .yaraRule, filePath: "/tmp/eicar.txt", sha256Hex: "abc", description: "test"
    )
    #expect(threat.fileName == "eicar.txt")
    let qOutcome = QuarantineActionOutcome(
      entryID: "q1", originalPath: "/tmp/eicar.txt", succeeded: true
    )
    #expect(qOutcome.id == "q1")
  }

  /// 验证隐私痕迹分类、白名单保留统计及相似图片灵敏度与分组评分派生属性。
  @Test("PrivacyModels and SimilarImagesModels cover stats, resolution, and similarity scoring")
  func privacyAndSimilarImagesModels() {
    for pCat in PrivacyCategory.allCases {
      #expect(pCat.id == pCat.rawValue)
      #expect(!pCat.displayName.isEmpty)
      #expect(!pCat.systemImage.isEmpty)
      #expect(pCat.isBrowserCategory == (pCat != .systemRecentItems && pCat != .wifiHistory))
    }
    for browser in BrowserKind.allCases {
      #expect(browser.id == browser.rawValue)
      #expect(!browser.displayName.isEmpty)
      #expect(!browser.systemImage.isEmpty)
    }
    let pOut1 = PrivacyCleanOutcome(
      findingID: "f1", succeeded: true, preservedWhitelistedCookies: 4
    )
    let pOut2 = PrivacyCleanOutcome(
      findingID: "f2", succeeded: true, preservedWhitelistedCookies: 6
    )
    #expect(pOut1.id == "f1")
    let pCleanReport = PrivacyCleanReport(outcomes: [pOut1, pOut2])
    #expect(pCleanReport.totalPreservedWhitelistedCookies == 10)

    for sens in SimilarImageSensitivity.allCases {
      #expect(sens.id == sens.rawValue)
      #expect(!sens.displayName.isEmpty)
      #expect(!sens.systemImage.isEmpty)
      #expect(sens.maxHammingDistance > 0)
      #expect(sens.visionMaxDistance > 0)
      #expect((sens == .broad) == (sens.timeWindowSecs == 0))
    }
    let primary = SimilarPhotoItem(
      id: "p1", path: "/tmp/1.jpg", fileName: "1.jpg", sizeBytes: 1_000, width: 1_920,
      height: 1_080, capturedEpochSecs: 500, modifiedEpochSecs: 400, isGroupPrimary: true
    )
    let dup = SimilarPhotoItem(
      id: "p2", path: "/tmp/2.jpg", fileName: "2.jpg", sizeBytes: 800, width: 0, height: 0,
      modifiedEpochSecs: 300, isGroupPrimary: false, distanceFromPrimary: 0.3
    )
    #expect(primary.pixelCount == 2_073_600)
    #expect(primary.resolutionText == "1920 × 1080")
    #expect(primary.risk == .protected)
    #expect(primary.effectiveTimestamp == 500)
    #expect(primary.similarityPercent == 100)
    #expect(dup.resolutionText == "—")
    #expect(dup.risk == .reviewRequired)
    #expect(dup.effectiveTimestamp == 300)
    #expect(dup.similarityPercent == 80)

    let group = SimilarPhotoGroup(
      id: "g1", photos: [primary, dup], primaryPhotoID: "p1", reclaimableBytes: 800,
      averageSimilarity: 0.92
    )
    #expect(group.primaryPhoto?.id == "p1")
    #expect(group.redundantPhotos.count == 1)
    #expect(group.similarityPercent == 92)
    let simReport = SimilarImagesReport(groups: [group], totalReclaimableBytes: 800)
    #expect(simReport.redundantPhotoCount == 1)
  }
}
