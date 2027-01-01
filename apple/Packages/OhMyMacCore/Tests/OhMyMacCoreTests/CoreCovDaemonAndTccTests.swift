// 覆盖守护通知中心派发器、双语摘要解析、守护模型、开机自启控制器、本地化、变更总线与清单恢复边界测试。

import Foundation
import ServiceManagement
import Synchronization
import Testing
import UserNotifications

@testable import OhMyMacCore

/// 拦截系统 UNUserNotificationCenter 调用并记录真实通知分类、权限请求与通知载荷的内存后端桩。
private final class InMemoryNotificationCenterBackend: DaemonNotificationCenterBackend,
  @unchecked Sendable
{
  private let lock = NSLock()
  private var categories: Set<UNNotificationCategory> = []
  private var authRequests: [UNAuthorizationOptions] = []
  private var addedRequests: [UNNotificationRequest] = []
  private weak var assignedDelegate: (any UNUserNotificationCenterDelegate)?

  /// 记录注册的交互式通知分类集合。
  func setNotificationCategories(_ categories: Set<UNNotificationCategory>) {
    lock.withLock { self.categories = categories }
  }

  /// 记录通知权限请求选项并返回模拟授权成功。
  func requestAuthorization(options: UNAuthorizationOptions) async throws -> Bool {
    lock.withLock { authRequests.append(options) }
    return true
  }

  /// 记录提交的本地通知请求对象。
  func add(_ request: UNNotificationRequest) async throws {
    lock.withLock { addedRequests.append(request) }
  }

  /// 记录绑定的通知中心代理引用。
  @MainActor
  func setDelegate(_ delegate: (any UNUserNotificationCenterDelegate)?) {
    lock.withLock { assignedDelegate = delegate }
  }

  /// 返回记录的分类标识集合、授权请求数、通知请求列表及是否已安装代理。
  func snapshot() -> (
    categoryIDs: Set<String>,
    authCount: Int,
    requests: [UNNotificationRequest],
    hasDelegate: Bool
  ) {
    lock.withLock {
      (
        Set(categories.map(\.identifier)), authRequests.count, addedRequests,
        assignedDelegate != nil
      )
    }
  }
}

/// 覆盖通知中心后端派发、双语告警解析、模型属性、开机自启、本地化、路径匹配与清单规划的测试套件。
@Suite("CoreCov: Daemon Notifications, Localization, MenuBar & Utilities")
struct CoreCovDaemonAndTccTests {
  /// 验证 SystemUserNotificationPoster 与 DaemonNotificationCenterDelegate 在模拟 .app 上下文下完整构造并派发通知。
  @Test(
    "SystemUserNotificationPoster and delegate build real categories, requests, and route payloads")
  @MainActor
  func systemNotificationPosterAndDelegateFullFlow() async {
    let backend = InMemoryNotificationCenterBackend()
    let poster = SystemUserNotificationPoster(
      isRunningUnderTests: false,
      isAppBundle: { true },
      centerBackend: backend
    )
    poster.registerCategories()
    await poster.requestAuthorizationIfNeeded()

    let alert = HealthAlertEvent(
      id: "alert-disk-1",
      kind: .lowDiskSpace,
      severity: .critical,
      title: "Low Disk",
      detail: "8.5 GB free (3%)",
      subjectKey: "disk:/",
      reclaimableBytes: 0,
      actionLabel: "Clean",
      targetSection: "deep_cleanup",
      createdAtEpochSecs: 1_770_000_000
    )
    await poster.postHealthAlert(alert)

    let offer = TrashAppLeftoverOffer(
      id: "offer-1",
      appName: "Sketch",
      bundleID: "com.bohemiancoding.sketch3",
      trashedAppPath: "/Users/demo/.Trash/Sketch.app",
      leftoverPaths: [
        AssociatedArtifact(
          id: "a1", path: "/tmp/cache", displayName: "Cache", sizeBytes: 2_048,
          confidence: .exact, category: .cache, reason: "exact"
        )
      ],
      totalLeftoverBytes: 2_048,
      detectedAtEpochSecs: 1_770_000_000
    )
    await poster.postTrashLeftoverOffer(offer)

    let snap = backend.snapshot()
    #expect(snap.categoryIDs.contains(SystemUserNotificationPoster.trashLeftoversCategoryID))
    #expect(snap.categoryIDs.contains(SystemUserNotificationPoster.hungAppCategoryID))
    #expect(snap.categoryIDs.contains(SystemUserNotificationPoster.lowDiskCategoryID))
    #expect(snap.categoryIDs.contains(SystemUserNotificationPoster.trashOverflowCategoryID))
    #expect(snap.categoryIDs.contains(SystemUserNotificationPoster.malwareThreatCategoryID))
    #expect(snap.categoryIDs.contains(SystemUserNotificationPoster.healthAlertCategoryID))
    #expect(snap.authCount == 1)
    #expect(snap.requests.count == 2)
    #expect(snap.requests[0].content.userInfo["alertID"] as? String == "alert-disk-1")
    #expect(snap.requests[1].content.userInfo["offerID"] as? String == "offer-1")

    let received = Mutex<(action: String, payload: [String: String])?>(nil)
    let installed = DaemonNotificationCenterDelegate.installIfAllowed(
      responseHandler: { action, payload in
        received.withLock { $0 = (action, payload) }
      },
      isRunningUnderTests: false,
      isAppBundle: { true },
      centerBackend: backend
    )
    #expect(installed != nil)
    #expect(backend.snapshot().hasDelegate)
    #expect(DaemonNotificationCenterDelegate.foregroundPresentationOptions().contains(.banner))

    await withCheckedContinuation { continuation in
      installed?.dispatchResponse(
        actionIdentifier: SystemUserNotificationPoster.openWorkspaceActionID,
        rawUserInfo: ["targetSection": "privacy", "ignoredNumber": 123, 456: "badKey"]
      ) {
        continuation.resume()
      }
    }
    let handled = received.withLock { $0 }
    #expect(handled?.action == SystemUserNotificationPoster.openWorkspaceActionID)
    #expect(handled?.payload == ["targetSection": "privacy"])

    let memPoster = InMemoryUserNotificationPoster()
    memPoster.registerCategories()
    await memPoster.requestAuthorizationIfNeeded()
    let flags = memPoster.recordedSetupFlags()
    #expect(flags.registered && flags.requestedAuth)

    let testModeDetector = DefaultHungApplicationDetector(isRunningUnderTests: true)
    #expect(testModeDetector.detectHungApplications().isEmpty)
  }

  /// 验证通知派发器在无 `.app` 或测试环境下静默隔离，以及无响应探测器按 PID 排序并过滤空名称进程。
  @Test("Notification guard skips non-app bundles and hung detector sorts valid candidates by PID")
  @MainActor
  func notificationGuardsAndMultiHungDetectorSorting() {
    let autoTestPoster = SystemUserNotificationPoster(isRunningUnderTests: nil)
    autoTestPoster.registerCategories()
    let nonAppPoster = SystemUserNotificationPoster(isRunningUnderTests: false)
    nonAppPoster.registerCategories()
    #expect(
      DaemonNotificationCenterDelegate.installIfAllowed(
        responseHandler: { _, _ in }, isRunningUnderTests: nil
      ) == nil
    )
    #expect(
      DaemonNotificationCenterDelegate.installIfAllowed(
        responseHandler: { _, _ in }, isRunningUnderTests: false
      ) == nil
    )

    let multiDetector = DefaultHungApplicationDetector(
      isRunningUnderTests: false,
      selfPID: 10,
      overlayProvider: {
        [
          30: RunningAppProcessOverlay(
            pid: 30, localizedName: "Beta", bundleID: "com.beta",
            isRegularGuiApp: true, isUnresponsive: true
          ),
          20: RunningAppProcessOverlay(
            pid: 20, localizedName: "Alpha", bundleID: "com.alpha",
            isRegularGuiApp: true, isUnresponsive: true
          ),
          25: RunningAppProcessOverlay(
            pid: 25, localizedName: nil, bundleID: "com.nilname",
            isRegularGuiApp: true, isUnresponsive: true
          ),
        ]
      }
    )
    #expect(multiDetector.detectHungApplications().map(\.pid) == [20, 30])
  }

  /// 验证 DaemonLocalization 全部分支（低磁盘、废纸篓、内存压力、无响应、恶意软件、残留、只读计划摘要与兜底）。
  @Test("DaemonLocalization formats all alert kinds and scheduled task summaries with fallbacks")
  func daemonLocalizationCoversAllParsedAndFallbackPaths() {
    let alerts: [HealthAlertEvent] = [
      HealthAlertEvent(
        id: "1", kind: .lowDiskSpace, severity: .warning, title: "", detail: "12.5 GB free (4%)",
        subjectKey: "disk:/", actionLabel: "", targetSection: "deep_cleanup", createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "2", kind: .lowDiskSpace, severity: .warning, title: "", detail: "unparseable",
        subjectKey: "disk:/", actionLabel: "", targetSection: "deep_cleanup", createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "3", kind: .trashOverflow, severity: .warning, title: "", detail: "",
        subjectKey: "trash", reclaimableBytes: 4_000_000, actionLabel: "",
        targetSection: "smart_care",
        createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "4", kind: .trashOverflow, severity: .warning, title: "", detail: "",
        subjectKey: "trash", reclaimableBytes: 0, actionLabel: "", targetSection: "smart_care",
        createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "5", kind: .sustainedMemoryPressure, severity: .critical, title: "",
        detail: "92% across 4 consecutive checks", subjectKey: "mem", actionLabel: "",
        targetSection: "performance", createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "6", kind: .sustainedMemoryPressure, severity: .warning, title: "",
        detail: "88% used", subjectKey: "mem", actionLabel: "", targetSection: "performance",
        createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "7", kind: .sustainedMemoryPressure, severity: .warning, title: "",
        detail: "high pressure", subjectKey: "mem", actionLabel: "", targetSection: "performance",
        createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "8", kind: .hungApplication, severity: .warning, title: "", detail: "",
        subjectKey: "hung:4242:Xcode", actionLabel: "", targetSection: "performance",
        createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "9", kind: .hungApplication, severity: .warning, title: "", detail: "",
        subjectKey: "bad_subject", actionLabel: "", targetSection: "performance",
        createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "10", kind: .realtimeMalwareThreat, severity: .critical, title: "",
        detail: "3 active threats detected", subjectKey: "malware", actionLabel: "",
        targetSection: "protection", createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "11", kind: .realtimeMalwareThreat, severity: .critical, title: "",
        detail: "threats found", subjectKey: "malware", actionLabel: "",
        targetSection: "protection", createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "12", kind: .trashAppLeftovers, severity: .info, title: "", detail: "",
        subjectKey: "trash_app:/Users/demo/.Trash/Notion.app", reclaimableBytes: 8_192,
        actionLabel: "", targetSection: "applications", createdAtEpochSecs: 1
      ),
      HealthAlertEvent(
        id: "13", kind: .trashAppLeftovers, severity: .info, title: "", detail: "",
        subjectKey: "other_key", reclaimableBytes: 0, actionLabel: "",
        targetSection: "applications", createdAtEpochSecs: 1
      ),
    ]

    for lang in [AppLanguage.english, AppLanguage.chineseSimplified] {
      LocalizationStore.shared.withTemporaryLanguage(lang) {
        for event in alerts {
          #expect(!event.localizedTitle.isEmpty)
          #expect(!event.localizedDetail.isEmpty)
        }
      }
    }
  }

  /// 验证 ScheduledTaskRule 只读计划任务执行摘要在全部格式及兜底分支下的双语本地化渲染。
  @Test("DaemonLocalization formats scheduled task run summaries and fallbacks")
  func daemonLocalizationFormatsScheduledTaskSummaries() {
    let rules: [ScheduledTaskRule] = [
      ScheduledTaskRule(id: "r0", kind: .smartCareSilentScan, lastRunSummary: nil),
      ScheduledTaskRule(id: "r1", kind: .smartCareSilentScan, lastRunSummary: ""),
      ScheduledTaskRule(
        id: "r2", kind: .smartCareSilentScan,
        lastRunSummary: "health score 88/100, 4 finding(s), 2097152 bytes reclaimable"
      ),
      ScheduledTaskRule(
        id: "r3", kind: .smartCareSilentScan,
        lastRunSummary: "health score 95/100, 1 finding(s), 1.5 GB reclaimable"
      ),
      ScheduledTaskRule(id: "r4", kind: .smartCareSilentScan, lastRunSummary: "fallback raw"),
      ScheduledTaskRule(
        id: "r5", kind: .malwareRuleDbCheck,
        lastRunSummary: "DB v2026.01 (42 rules, 128 hashes), 2 quarantined"
      ),
      ScheduledTaskRule(id: "r6", kind: .malwareRuleDbCheck, lastRunSummary: "unmatched raw"),
    ]
    #expect(rules[0].localizedLastRunSummary == nil)
    #expect(rules[1].localizedLastRunSummary == nil)
    for rule in rules.dropFirst(2) {
      let text = LocalizationStore.shared.withTemporaryLanguage(.english) {
        rule.localizedLastRunSummary
      }
      #expect(text?.isEmpty == false)
    }
  }

  /// 验证守护模型与菜单栏开机自启控制器的枚举映射及动作派发。
  @Test("DaemonModels and MenuBarPreferences launch-at-login controller cover all statuses")
  @MainActor
  func daemonModelsAndMenuBarLoginControllerEdges() throws {
    for kind in HealthAlertKind.allCases {
      #expect(kind.id == kind.rawValue)
      #expect(!kind.displayName.isEmpty && !kind.systemImage.isEmpty)
    }
    for sev in HealthAlertSeverity.allCases {
      #expect(!sev.displayName.isEmpty)
    }
    for kind in ScheduledTaskKind.allCases {
      #expect(kind.id == kind.rawValue)
      #expect(!kind.displayName.isEmpty && !kind.detailHint.isEmpty)
    }
    for freq in ScheduleFrequency.allCases {
      #expect(freq.id == freq.rawValue)
      #expect(!freq.displayName.isEmpty)
    }
    #expect(ScheduleFrequency.off.intervalSecs == nil)
    #expect(ScheduleFrequency.daily.intervalSecs == 86_400)
    #expect(ScheduleFrequency.weekly.intervalSecs == 604_800)
    #expect(ScheduleFrequency.monthly.intervalSecs == 2_592_000)

    let badHung = HealthAlertEvent(
      id: "bh", kind: .hungApplication, severity: .info, title: "", detail: "",
      subjectKey: "hung:0:", actionLabel: "", targetSection: "performance", createdAtEpochSecs: 0
    )
    #expect(badHung.parsedHungAppTarget == nil)
    #expect(badHung.navigationTarget == .performance)
    let runRes = ScheduledTaskRunResult(
      ruleID: "r", kind: .smartCareSilentScan, startedAtEpochSecs: 10, finishedAtEpochSecs: 12,
      status: "succeeded", summary: "ok"
    )
    #expect(runRes.id == "r:10")

    for status in LaunchAtLoginStatus.allCases {
      #expect(!status.displayName.isEmpty)
    }
    #expect(SMAppServiceLaunchAtLoginController.mapServiceStatus(.enabled) == .enabled)
    #expect(SMAppServiceLaunchAtLoginController.mapServiceStatus(.notRegistered) == .disabled)
    #expect(
      SMAppServiceLaunchAtLoginController.mapServiceStatus(.requiresApproval) == .requiresApproval
    )
    #expect(SMAppServiceLaunchAtLoginController.mapServiceStatus(.notFound) == .notFound)

    let defaultLoginCtrl = SMAppServiceLaunchAtLoginController()
    _ = defaultLoginCtrl.currentStatus()

    let loginCalls = Mutex<(reg: Int, unreg: Int, open: Int)>((0, 0, 0))
    let loginCtrl = SMAppServiceLaunchAtLoginController(
      statusProvider: { .enabled },
      registerAction: { loginCalls.withLock { $0.reg += 1 } },
      unregisterAction: { loginCalls.withLock { $0.unreg += 1 } },
      openURLAction: { _ in
        loginCalls.withLock { $0.open += 1 }
        return true
      }
    )
    #expect(loginCtrl.currentStatus() == .enabled)
    try loginCtrl.register()
    try loginCtrl.unregister()
    loginCtrl.openLoginItemsSettings()
    #expect(loginCalls.withLock { $0.reg == 1 && $0.unreg == 1 && $0.open == 1 })
  }

  /// 验证本地化资源包回退、变更总线路径匹配与注销及清单导出恢复边界分支。
  @Test("Localization, WorkspaceMutationBus, and ManifestService cover fallback and edge branches")
  @MainActor
  func localizationBusAndManifestEdges() {
    for lang in AppLanguage.allCases {
      #expect(lang.id == lang.rawValue)
      #expect(!lang.displayName.isEmpty)
    }
    #expect(!L10n.tr("settings.badge.available", "1.2.3").isEmpty)
    #expect(L10n.stringsTable(forLanguageCode: "xx-Nonexistent") == nil)
    #expect(L10n.stringsTable(forLanguageCode: "ZH_HANS") != nil)

    #expect(WorkspacePathMatcher.normalize("/private/var") == "/var")
    #expect(WorkspacePathMatcher.normalize("/private/tmp") == "/tmp")
    #expect(WorkspacePathMatcher.normalize("/") == "/")
    #expect(!WorkspacePathMatcher.matches("/tmp/a", against: []))
    #expect(!WorkspacePathMatcher.matches("rel/path", against: ["/tmp"]))
    #expect(
      WorkspacePathMatcher.matchesIgnored(
        path: "/tmp/a/b", itemID: "i1", resourceID: "r1", targets: ["i1"]
      )
    )
    #expect(
      WorkspacePathMatcher.matchesIgnored(
        path: "/tmp/a/b", itemID: "i1", resourceID: "r1", targets: ["/tmp/a"]
      )
    )
    #expect(
      !WorkspacePathMatcher.matchesIgnored(
        path: "/tmp/a", itemID: "i1", resourceID: "r1", targets: [])
    )
    #expect(
      WorkspacePathMatcher.matchesIgnored(
        path: "/tmp/a/b", itemID: "i1", resourceID: "r1", rawTargets: ["r1"],
        normalizedPathTargets: []
      )
    )
    #expect(
      WorkspacePathMatcher.matchesIgnored(
        path: "/tmp/a/b", itemID: "i1", resourceID: "r1", rawTargets: [],
        normalizedPathTargets: ["/tmp/a"]
      )
    )

    let bus = WorkspaceMutationBus()
    let owner = NSObject()
    var count = 0
    let token = bus.subscribe(owner: owner) { _ in count += 1 }
    bus.publish(.activityRecorded(source: .daemon))
    bus.unsubscribe(token)
    bus.publish(.activityRecorded(source: .daemon))
    #expect(count == 1)

    let customTapCask = SoftwareItem(
      id: "c-custom", name: "MyTool", bundleID: "com.demo.mytool", version: "1.0",
      source: .homebrewCask, installPath: "/Users/demo/Applications/MyTool.app",
      brewToken: "mytool", brewTap: "demo/custom-tap"
    )
    let masNoID = SoftwareItem(
      id: "m-noid", name: "MasApp", bundleID: "com.demo.mas", version: "1.0",
      source: .appStore, installPath: "/Applications/MasApp.app", masAppID: nil
    )
    let statuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [
      "m-noid": .updateAvailable(
        latestVersion: "2.0", channel: .appStore,
        releaseNotes: nil, releaseDate: nil, actionURL: nil,
        execution: .masUpgrade(appID: 123_456)
      )
    ]
    let manifest = ManifestService.exportManifest(
      from: [customTapCask, masNoID], updateStatuses: statuses
    )
    #expect(manifest.taps.contains("demo/custom-tap"))
    #expect(manifest.masApps.first?.appID == 123_456)
    let noToolsPlan = ManifestService.planRestore(
      manifest: manifest, installedItems: [], hasHomebrew: false, hasMas: false
    )
    #expect(noToolsPlan.manualOnly.count == 2)
  }
}
