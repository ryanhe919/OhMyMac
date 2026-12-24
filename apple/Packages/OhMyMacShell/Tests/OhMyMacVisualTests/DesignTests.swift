// 原生设计基准窗口渲染、软件列表交互边界与应用管理全套界面验证。

import AppKit
import FeatureSoftware
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

extension OhMyMacVisualTests {
  /// 渲染原生尺寸下的浅色与深色设计参考窗口截图。
  @Test("Stitch screens at native window size, light and dark")
  func designReferenceWindows() throws {
    _ = NSApplication.shared
    let out = Self.outputDirectory
    try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
    let window = CGSize(width: 1140, height: 720)
    let records = referenceApps
    let engine = MockOhMyMacEngine(items: records)
    let store = SoftwareStore(
      engine: engine, autoRefreshOnAppear: false,
      initialSelection: records.first?.id, initialSort: .sizeDescending
    )
    let status = FullDiskAccessStatus(
      isGranted: false, checkedProbePath: "",
      appBundleURL: URL(fileURLWithPath: "/Applications/OhMyMac.app"), isInApplicationsFolder: true
    )

    for dark in [false, true] {
      let suffix = dark ? "dark.png" : "light.png"
      try capture(
        RootSplitView(engine: engine, initialSection: .software, softwareStore: store),
        filename: "21_inventory_" + suffix, size: window, dark: dark, in: out)
      try capture(
        RootSplitView(engine: engine, initialSection: .diagnostics),
        filename: "23_diagnostics_" + suffix, size: window, dark: dark, in: out)
      try capture(
        FullDiskAccessGuideView(initialStatus: status, onRefreshStatus: { status }),
        filename: "24_guide_" + suffix, size: .init(width: 660, height: 558), dark: dark, in: out)
      try capture(
        MacSettingsView(initialFDAStatus: status),
        filename: "25_settings_" + suffix, size: .init(width: 500, height: 640), dark: dark, in: out
      )
    }
    try capture(
      coachCompositePreview(status: status, step: .addApp, dark: false),
      filename: "27_coach_light.png", size: .init(width: 1120, height: 600), dark: false, in: out)
    let session = FDACoachSession(
      fdaStatus: status, requiresManualDrillDown: true, initialStep: .addApp)
    try capture(
      FullDiskAccessCoachCardView(session: session), filename: "30_coach_panel.png",
      size: .init(width: 356, height: 392), dark: false, in: out)
    let longName = SoftwareItem(
      id: "insiders", name: "Visual Studio Code — Insiders",
      bundleID: "com.microsoft.VSCodeInsiders", version: "1.98.2", source: .appBundle,
      installPath: "/Applications/Visual Studio Code - Insiders.app",
      architecture: .universal, diskBytes: 784_000_000
    )
    let compact = SoftwareStore(
      engine: engine, autoRefreshOnAppear: false, initialItems: records + [longName],
      initialSelection: longName.id, initialSort: .sizeDescending
    )
    try capture(
      RootSplitView(engine: engine, initialSection: .software, softwareStore: compact),
      filename: "28_drawer_dark.png", size: .init(width: 920, height: 600), dark: true, in: out)
    let empty = SoftwareStore(engine: engine, autoRefreshOnAppear: false, initialItems: [])
    try capture(
      RootSplitView(engine: engine, initialSection: .software, softwareStore: empty),
      filename: "29_first_run_light.png", size: window, dark: false, in: out)
  }

  /// 验证软件清单的分类统计、排序、方向键导航、搜索过滤与选中回收逻辑。
  @Test("Counts, sorting, arrow navigation, filtering and hidden selection")
  func inventorySelection() {
    let items = MockOhMyMacEngine.sampleItems
    let engine = MockOhMyMacEngine(items: items)
    let store = SoftwareStore(engine: engine, initialSort: .sizeDescending)
    #expect(store.count(for: .all) == 6)
    #expect(store.count(for: .independent) == 1)
    #expect(store.count(for: .system) == 1)
    #expect(store.count(for: .appStore) == 1)
    #expect(store.count(for: .brewFormula) == 2)
    #expect(store.count(for: .brewCask) == 1)
    #expect(store.moveSelection(by: 1) == items[1].id)
    #expect(store.selectedItem?.name == "Xcode")
    #expect(store.moveSelection(by: -1) == items[1].id)
    #expect(store.moveSelection(by: 1) == items[2].id)
    store.selectedItemID = nil
    #expect(store.focusedItemID == items[2].id)
    #expect(store.moveSelection(by: -1) == items[1].id)
    #expect(store.moveSelection(by: 1) == items[2].id)
    store.selectedFilter = .appStore
    store.reconcileSelection()
    #expect(store.selectedItem == nil)
    for query in ["  XCODE ", "com.apple.dt.", "/Applications/Xcode", "27.3"] {
      store.searchText = query
      #expect(store.filteredItems == [items[1]])
    }
    store.searchText = "absent"
    #expect(store.moveSelection(by: 1) == nil)
    store.clearFilters()
    #expect(store.filteredItems.count == items.count)
  }

  /// 验证检查器停靠宽度阈值及未知体积条目的降序排列位置。
  @Test("At 1028 pt the inspector docks, and unknown sizes sort after known zeroes")
  func compactBoundary() {
    #expect(MacLayout(size: .init(width: 1027, height: 600)).floatingInspector)
    #expect(!MacLayout(size: .init(width: 1028, height: 600)).floatingInspector)
    let store = SoftwareStore(
      engine: MockOhMyMacEngine(items: [
        SoftwareItem(id: "1", name: "A", source: .unknown, installPath: "/A"),
        SoftwareItem(id: "2", name: "B", source: .unknown, installPath: "/B", diskBytes: 0),
      ]), initialSort: .sizeDescending)
    #expect(store.filteredItems.map(\.id) == ["2", "1"])
  }

  /// 渲染应用管理总览、关联文件清理、更新队列、空间清理及核心弹窗截图。
  @Test(
    "Application Management renders all 5 new Liquid Glass screens (light, dark, files cleaner, updater, space cleanup)"
  )
  func appManagementScreensRenderCleanly() async throws {
    _ = NSApplication.shared
    let out = Self.outputDirectory
    try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)

    let records = referenceApps
    let engine = MockOhMyMacEngine(items: records, simulatedDelayMs: 0)
    let spaceReport = try await engine.scanGlobalSpace()
    let dockerBreakdown = try await engine.inspectAppStorage(appID: "Docker")
    let xcodeBreakdown = try await engine.inspectAppStorage(appID: "Xcode")
    let statuses = try makeAppManagementUpdateStatuses()

    try captureAppManagementOverviewAndCleaner(
      engine: engine,
      records: records,
      statuses: statuses,
      spaceReport: spaceReport,
      breakdowns: ["Xcode": xcodeBreakdown, "Docker": dockerBreakdown],
      in: out
    )
    try captureAppManagementUpdaterAndSpace(
      engine: engine,
      records: records,
      statuses: statuses,
      spaceReport: spaceReport,
      in: out
    )
    try captureAppManagementModalSheets(
      engine: engine,
      records: records,
      statuses: statuses,
      in: out
    )
  }

  /// 验证依赖公式显隐切换与空间清理默认安全勾选策略。
  @Test("Formula transitive dependency toggle and safe space defaults behave accurately")
  func formulaDepsAndSafeSpaceDefaults() async throws {
    let explicitFormula = SoftwareItem(
      id: "f1", name: "ripgrep", source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/ripgrep", brewToken: "ripgrep", installedOnRequest: true
    )
    let depFormula = SoftwareItem(
      id: "f2", name: "libomp", source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/libomp", brewToken: "libomp", installedOnRequest: false
    )
    let engine = MockOhMyMacEngine(items: [explicitFormula, depFormula], simulatedDelayMs: 0)
    let store = SoftwareStore(engine: engine, autoRefreshOnAppear: false)

    #expect(store.visibleUniverse.count == 1)
    #expect(store.transitiveDependencyCount == 1)
    store.showFormulaDependencies = true
    #expect(store.visibleUniverse.count == 2)

    let heuristicOrphan = OrphanLeftoverGroup(
      id: "o-h", inferredName: "MaybeApp", bundleID: nil, confidence: .heuristic,
      totalBytes: 10_000_000,
      artifacts: [
        AssociatedArtifact(
          id: "art-h", path: "/tmp/maybe", displayName: "maybe", sizeBytes: 10_000_000,
          confidence: .heuristic, category: .userData, reason: "heuristic", safeToClean: false)
      ]
    )
    let exactUserDataOrphan = OrphanLeftoverGroup(
      id: "o-e", inferredName: "Slack", bundleID: "com.tinyspeck.slackmacgap", confidence: .exact,
      totalBytes: 50_000_000,
      artifacts: [
        AssociatedArtifact(
          id: "art-e-data", path: "/tmp/slack-data", displayName: "slack data",
          sizeBytes: 40_000_000, confidence: .exact, category: .userData, reason: "exact user data",
          safeToClean: false),
        AssociatedArtifact(
          id: "art-e-cache", path: "/tmp/slack-cache", displayName: "slack cache",
          sizeBytes: 10_000_000, confidence: .exact, category: .cache, reason: "exact cache",
          safeToClean: true),
      ]
    )
    let report = GlobalSpaceReport(
      totalCacheBytes: 0, totalOrphanBytes: 60_000_000, totalQuickCleanBytes: 0,
      appCacheSummaries: [], orphanGroups: [heuristicOrphan, exactUserDataOrphan],
      quickCleanItems: []
    )
    let defaults = SoftwareStore.defaultSafeSpaceSelection(from: report, includeSystem: true)
    #expect(defaults.contains("art-e-cache"))
    #expect(!defaults.contains("art-e-data"))
    #expect(!defaults.contains("art-h"))
  }

  /// 构造应用管理视觉场景所需的软件更新状态字典。
  private func makeAppManagementUpdateStatuses() throws -> [SoftwareItem.ID: SoftwareUpdateStatus] {
    let blenderDownloadURL = try #require(URL(string: "https://example.com/Blender-5.3.1.dmg"))
    return [
      "Xcode": .updateAvailable(
        latestVersion: "16.3", channel: .appStore,
        releaseNotes: "修复 macOS 26 模拟器构建稳定性并提升 Swift 6 增量编译速度。"),
      "Docker": .updateAvailable(
        latestVersion: "4.41.2", channel: .homebrewCask,
        releaseNotes:
          "• 优化 Apple Silicon 虚拟化内存回收\n• 修复 macOS 26 文件共享权限同步异常\n• 升级内置 Compose 与 Buildx",
        execution: .brewUpgrade(token: "docker", isCask: true)),
      "Visual Studio Code": .updateAvailable(
        latestVersion: "1.99.0", channel: .caskCatalog, releaseNotes: "新版编辑器性能与终端集成改进",
        execution: .brewCaskAdopt(token: "visual-studio-code", requiresAdmin: false)),
      "Blender": .updateAvailable(
        latestVersion: "5.3.1", channel: .sparkle, releaseNotes: "Cycles 渲染性能提升与 Metal 加速改进",
        execution: .sparkleDirect(
          downloadURL: blenderDownloadURL, edSignature: nil,
          expectedLength: nil, minimumSystemVersion: "13.0", releaseNotesURL: nil)),
      "ripgrep": .updateAvailable(
        latestVersion: "14.2.0", channel: .homebrewFormula,
        execution: .brewUpgrade(token: "ripgrep", isCask: false)),
      "Google Chrome": .upToDate(latestVersion: "134.0.6998.89", channel: .caskCatalog),
      "Notion": .upToDate(latestVersion: "4.1.0", channel: .sparkle),
      "Safari": .systemManaged,
      "ffmpeg": .upToDate(latestVersion: "7.1.1", channel: .homebrewFormula),
    ]
  }

  /// 渲染应用总览明暗主题及关联文件清理界面截图。
  private func captureAppManagementOverviewAndCleaner(
    engine: MockOhMyMacEngine,
    records: [SoftwareItem],
    statuses: [SoftwareItem.ID: SoftwareUpdateStatus],
    spaceReport: GlobalSpaceReport,
    breakdowns: [SoftwareItem.ID: AppStorageBreakdown],
    in out: URL
  ) throws {
    let window = CGSize(width: 1140, height: 720)
    let overviewStore = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialItems: records,
      initialSelection: "Xcode",
      initialSort: .sizeDescending,
      initialMode: .allApps,
      initialUpdateStatuses: statuses,
      initialSpaceReport: spaceReport,
      initialBreakdowns: breakdowns
    )
    try capture(
      RootSplitView(engine: engine, initialSection: .software, softwareStore: overviewStore),
      filename: "31_appmgr_overview_light.png", size: window, dark: false, in: out)
    try capture(
      RootSplitView(engine: engine, initialSection: .software, softwareStore: overviewStore),
      filename: "32_appmgr_overview_dark.png", size: window, dark: true, in: out)

    let dockerBreakdown = try #require(breakdowns["Docker"])
    let restrictedDockerBreakdown = AppStorageBreakdown(
      appID: dockerBreakdown.appID,
      binaryBytes: dockerBreakdown.binaryBytes,
      cacheBytes: dockerBreakdown.cacheBytes,
      userDataBytes: dockerBreakdown.userDataBytes,
      otherBytes: dockerBreakdown.otherBytes,
      artifacts: dockerBreakdown.artifacts,
      restrictedDirCount: 2
    )
    let cleanerStore = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialItems: records,
      initialSelection: "Docker",
      initialSort: .sizeDescending,
      initialMode: .allApps,
      initialUpdateStatuses: statuses,
      initialSpaceReport: spaceReport,
      initialBreakdowns: ["Docker": restrictedDockerBreakdown],
      initialInspectingFilesForAppID: "Docker"
    )
    try capture(
      RootSplitView(engine: engine, initialSection: .software, softwareStore: cleanerStore),
      filename: "33_appmgr_files_cleaner_light.png", size: window, dark: false, in: out)
  }

  /// 渲染实时更新队列与全局空间清理界面截图。
  private func captureAppManagementUpdaterAndSpace(
    engine: MockOhMyMacEngine,
    records: [SoftwareItem],
    statuses: [SoftwareItem.ID: SoftwareUpdateStatus],
    spaceReport: GlobalSpaceReport,
    in out: URL
  ) throws {
    let window = CGSize(width: 1140, height: 720)
    let logs = [
      OperationLogEvent(
        operationID: "op1", stream: "status", line: "── [1/2] 开始升级 Docker (docker) ──"),
      OperationLogEvent(
        operationID: "op1", stream: "status", line: "$ brew upgrade --cask docker", progress: 0.05),
      OperationLogEvent(
        operationID: "op1", stream: "stderr", line: "==> Fetching downloads for: docker",
        progress: 0.18),
      OperationLogEvent(
        operationID: "op1", stream: "stderr", line: "✔︎ Bottle Manifest docker (4.41.2)",
        progress: 0.26),
    ]
    let updaterStore = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialItems: records,
      initialSort: .sizeDescending,
      initialMode: .updates,
      initialUpdateStatuses: statuses,
      initialSpaceReport: spaceReport,
      initialOperationLogs: logs,
      initialIsUpgrading: true,
      initialOperationProgress: 0.24,
      initialUpgradeItemStates: [
        "Docker": .running(stage: "下载中", progress: 0.48),
        "ripgrep": .queued(position: 2, total: 2),
      ],
      initialActiveUpgradeItemID: "Docker",
      initialActiveUpgradeStatusText: "正在下载 docker（已下载 142.8 MB · 4.6 MB/s）",
      initialUpgradeTotalCount: 2,
      initialUpgradeCompletedCount: 0
    )
    updaterStore.focusedUpdateAppID = "Docker"
    updaterStore.selectedUpdateAppIDs = ["Docker", "ripgrep"]
    try capture(
      RootSplitView(engine: engine, initialSection: .software, softwareStore: updaterStore),
      filename: "34_appmgr_updater_stream_light.png", size: window, dark: false, in: out)
    try capture(
      RootSplitView(engine: engine, initialSection: .software, softwareStore: updaterStore),
      filename: "36_appmgr_updater_queue_dark.png", size: window, dark: true, in: out)

    let spaceStore = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialItems: records,
      initialSort: .sizeDescending,
      initialMode: .spaceCleanup,
      initialUpdateStatuses: statuses,
      initialSpaceReport: spaceReport
    )
    try capture(
      RootSplitView(engine: engine, initialSection: .software, softwareStore: spaceStore),
      filename: "35_appmgr_space_leftovers_light.png", size: window, dark: false, in: out)
  }

  /// 渲染管理员授权弹窗、高危操作二次确认弹窗与清单导出弹窗截图。
  private func captureAppManagementModalSheets(
    engine: MockOhMyMacEngine,
    records: [SoftwareItem],
    statuses: [SoftwareItem.ID: SoftwareUpdateStatus],
    in out: URL
  ) throws {
    let prosysItem = SoftwareItem(
      id: "brew:cask:prosys-opc-ua-browser",
      name: "prosys-opc-ua-browser",
      version: "2026.2.2,46",
      source: .homebrewCask,
      installPath: "/opt/homebrew/Caskroom/prosys-opc-ua-browser",
      brewToken: "prosys-opc-ua-browser",
      installedOnRequest: true,
      requiresAdminUpgrade: true
    )
    let sudoPrompt = PendingSudoPrompt(
      operationID: "brew-cask-demo",
      item: prosysItem,
      prompt: "Password:",
      attempt: 1,
      isRetry: false
    )
    let sudoSheet = SudoPasswordSheet(
      prompt: sudoPrompt,
      onSubmit: { _, _ in .valid },
      onCancel: {},
      onOpenInTerminal: {}
    )
    try capture(
      sudoSheet, filename: "37_sudo_password_sheet_light.png",
      size: CGSize(width: 510, height: 420), dark: false, in: out)
    try capture(
      sudoSheet, filename: "38_sudo_password_sheet_dark.png", size: CGSize(width: 510, height: 420),
      dark: true, in: out)

    let highRiskAction = PendingHighRiskAction(
      title: "确认批量更新 2 项软件",
      subtitle: "请核对更新渠道、目标版本与影响范围后再继续",
      riskLevel: .destructive,
      confirmButtonTitle: "确认批量更新 (2)",
      warnings: [
        "包含「路线 A 覆写纳管（--force）」项：将使用 Homebrew Cask 覆盖替换本地 .app 本体并纳入统一管理（用户数据保留）。",
        "包含「路线 B Sparkle 直装」项：下载验签后将直接替换 .app，旧版移入废纸篓。",
      ],
      targets: [
        .init(
          id: "vscode", name: "Visual Studio Code", badge: "路线 A · 覆写纳管",
          detail: "1.98.2 → 1.99.0（匹配 Cask visual-studio-code）",
          commandPreview: "/opt/homebrew/bin/brew install --cask --force visual-studio-code",
          requiresAdmin: false, isRunning: true),
        .init(
          id: "blender", name: "Blender", badge: "路线 B · Sparkle 直装",
          detail: "4.4.1 → 5.3.1（Ed25519 + 开发者签名校验）",
          commandPreview: "https://example.com/Blender-5.3.1.dmg", requiresAdmin: false,
          isRunning: false),
      ],
      copyableCommand: "/opt/homebrew/bin/brew install --cask --force visual-studio-code",
      kind: .upgradeItems([])
    )
    let highRiskSheet = HighRiskConfirmationSheet(
      action: highRiskAction, onConfirm: {}, onCancel: {})
    try capture(
      highRiskSheet, filename: "39_high_risk_confirm_sheet_light.png",
      size: CGSize(width: 580, height: 500), dark: false, in: out)
    try capture(
      highRiskSheet, filename: "40_high_risk_confirm_sheet_dark.png",
      size: CGSize(width: 580, height: 500), dark: true, in: out)

    let manifestStore = SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialItems: records,
      initialUpdateStatuses: statuses
    )
    let manifestSheet = ManifestSheet(store: manifestStore, initialTab: .export, onClose: {})
    try capture(
      manifestSheet, filename: "41_manifest_sheet_light.png", size: CGSize(width: 650, height: 560),
      dark: false, in: out)
  }

  private var referenceApps: [SoftwareItem] {
    let examples: [(String, String, InstallSource, Int)] = [
      ("Xcode", "16.2", .appStore, 12_800), ("Docker", "4.39.0", .homebrewCask, 2_820),
      ("Google Chrome", "134.0.6998.89", .appBundle, 1_150),
      ("Visual Studio Code", "1.98.2", .appBundle, 784),
      ("Blender", "4.4.1", .appBundle, 636), ("Postman", "11.36.1", .appBundle, 490),
      ("Notion", "4.1.0", .homebrewCask, 341), ("Safari", "18.3", .system, 180),
      ("iTerm", "3.5.5", .homebrewCask, 118), ("Music", "1.5.3", .system, 64),
      ("Notes", "4.11", .system, 34), ("Shortcuts", "7.0", .system, 28),
      ("Terminal", "2.14", .system, 11), ("Maps", "3.0", .system, 32),
      ("Freeform", "3.3", .system, 58), ("Preview", "11.0", .system, 46),
      ("git", "2.48.1", .homebrewFormula, 57), ("fd", "10.2.0", .homebrewFormula, 3),
      ("ripgrep", "14.1.1", .homebrewFormula, 6), ("zstd", "1.5.7", .homebrewFormula, 2),
      ("just", "1.39.0", .homebrewFormula, 5), ("ffmpeg", "7.1.1", .homebrewFormula, 81),
    ]
    return examples.map { name, version, source, mb in
      let path =
        source == .homebrewFormula ? "/opt/homebrew/Cellar/\(name)" : "/Applications/\(name).app"
      return SoftwareItem(
        id: name, name: name, bundleID: name == "Xcode" ? "com.apple.dt.Xcode" : nil,
        version: version, source: source, installPath: path,
        architecture: .universal, diskBytes: UInt64(mb) * 1_000_000, isProtected: source == .system,
        brewToken: (source == .homebrewCask || source == .homebrewFormula)
          ? name.lowercased() : nil,
        requiresAdminUpgrade: name == "Docker"
      )
    }
  }
}
