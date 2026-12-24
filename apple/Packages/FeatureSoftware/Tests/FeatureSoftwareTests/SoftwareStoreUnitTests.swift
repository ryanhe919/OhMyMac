// 软件管理状态容器核心单元测试，覆盖来源筛选、排序、快捷洞察、搜索、键盘导航与更新规则。

import FeatureSoftware
import Foundation
import OhMyMacCore
import Testing

/// 针对 SoftwareStore 核心业务逻辑的企业级单元测试套件。
@MainActor
@Suite("Unit: FeatureSoftware Store")
struct SoftwareStoreUnitTests {
  private static let staleAgeSeconds: TimeInterval = 120 * 24 * 3_600  // 超过闲置阈值的历史秒数
  private static let recentAgeSeconds: TimeInterval = 24 * 3_600  // 近期使用应用的时间偏移秒数
  private static let largeAppBytes: UInt64 = 1_500_000_000  // 触发大体积洞察的占用字节数

  /// 验证六个安装来源筛选器的计数、过滤结果以及传递依赖显隐切换准确性。
  @Test("Source filters and counts accurately handle all six sources and transitive dependencies")
  func sourceFiltersAndCountsAccuracy() {
    let items: [SoftwareItem] = [
      SoftwareItem(
        id: "mas-1", name: "Xcode", source: .appStore, installPath: "/Applications/Xcode.app"),
      SoftwareItem(
        id: "mas-2", name: "Pages", source: .appStore, installPath: "/Applications/Pages.app"),
      SoftwareItem(
        id: "ind-1", name: "Notion", source: .appBundle, installPath: "/Applications/Notion.app"),
      SoftwareItem(
        id: "ind-2", name: "Linear", source: .appBundle, installPath: "/Applications/Linear.app"),
      SoftwareItem(
        id: "cask-1", name: "Raycast", source: .homebrewCask,
        installPath: "/Applications/Raycast.app", brewToken: "raycast"),
      SoftwareItem(
        id: "cask-2", name: "iTerm", source: .homebrewCask,
        installPath: "/Applications/iTerm.app", brewToken: "iterm2"),
      SoftwareItem(
        id: "form-1", name: "ripgrep", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/ripgrep", brewToken: "ripgrep",
        installedOnRequest: true),
      SoftwareItem(
        id: "form-2", name: "fd", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/fd", brewToken: "fd", installedOnRequest: true),
      SoftwareItem(
        id: "form-dep", name: "pcre2", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/pcre2", brewToken: "pcre2", installedOnRequest: false),
      SoftwareItem(
        id: "sys-1", name: "Safari", source: .system,
        installPath: "/System/Applications/Safari.app", isProtected: true),
    ]

    let store = makeTestStore(items: items)
    #expect(store.transitiveDependencyCount == 1)
    #expect(store.count(for: .all) == 9)
    #expect(store.count(for: .appStore) == 2)
    #expect(store.count(for: .independent) == 2)
    #expect(store.count(for: .brewCask) == 2)
    #expect(store.count(for: .brewFormula) == 2)
    #expect(store.count(for: .system) == 1)

    let expectedByFilter: [(SoftwareFilter, Set<String>)] = [
      (
        .all, ["mas-1", "mas-2", "ind-1", "ind-2", "cask-1", "cask-2", "form-1", "form-2", "sys-1"]
      ),
      (.appStore, ["mas-1", "mas-2"]),
      (.independent, ["ind-1", "ind-2"]),
      (.brewCask, ["cask-1", "cask-2"]),
      (.brewFormula, ["form-1", "form-2"]),
      (.system, ["sys-1"]),
    ]
    for (filter, expectedIDs) in expectedByFilter {
      store.selectedFilter = filter
      #expect(Set(store.filteredItems.map(\.id)) == expectedIDs)
      #expect(store.filteredItems.count == store.count(for: filter))
    }

    store.showFormulaDependencies = true
    #expect(store.count(for: .all) == 10)
    #expect(store.count(for: .brewFormula) == 3)
    store.selectedFilter = .brewFormula
    #expect(Set(store.filteredItems.map(\.id)) == ["form-1", "form-2", "form-dep"])
  }

  /// 验证四种排序模式顺序以及未知体积排在已知零字节条目之后的规则。
  @Test("All four sort orders sort deterministically with unknown size placed after zero bytes")
  func sortOrdersAndUnknownSizeOrdering() {
    let items: [SoftwareItem] = [
      SoftwareItem(
        id: "alpha", name: "alpha", source: .system,
        installPath: "/System/Applications/Alpha.app", diskBytes: nil, isProtected: true),
      SoftwareItem(
        id: "beta", name: "Beta", source: .appBundle, installPath: "/Applications/Beta.app",
        diskBytes: 0),
      SoftwareItem(
        id: "charlie", name: "charlie", source: .homebrewCask,
        installPath: "/Applications/Charlie.app", diskBytes: 500_000_000, brewToken: "charlie"),
      SoftwareItem(
        id: "delta", name: "Delta", source: .appStore, installPath: "/Applications/Delta.app",
        diskBytes: 1_500_000_000),
      SoftwareItem(
        id: "echo", name: "echo", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/echo", diskBytes: nil, brewToken: "echo",
        installedOnRequest: true),
      SoftwareItem(
        id: "foxtrot", name: "foxtrot", source: .appBundle,
        installPath: "/Applications/Foxtrot.app", diskBytes: 200_000_000),
    ]
    let options = StoreFixtureOptions(
      updateStatuses: [
        "beta": .updateAvailable(latestVersion: "2.0", channel: .sparkle),
        "delta": .updateAvailable(latestVersion: "3.0", channel: .appStore),
      ],
      breakdowns: [
        "foxtrot": AppStorageBreakdown(
          appID: "foxtrot", binaryBytes: 200_000_000, cacheBytes: 1_800_000_000,
          userDataBytes: 0, otherBytes: 0, artifacts: [])
      ]
    )
    let store = makeTestStore(items: items, options: options)

    store.sortOrder = .nameAscending
    #expect(
      store.filteredItems.map(\.id) == ["alpha", "beta", "charlie", "delta", "echo", "foxtrot"])

    store.sortOrder = .sourceThenName
    #expect(
      store.filteredItems.map(\.id) == ["beta", "foxtrot", "delta", "charlie", "echo", "alpha"])

    store.sortOrder = .sizeDescending
    #expect(
      store.filteredItems.map(\.id) == ["foxtrot", "delta", "charlie", "beta", "alpha", "echo"])

    store.sortOrder = .updateFirst
    #expect(
      store.filteredItems.map(\.id) == ["beta", "delta", "alpha", "charlie", "echo", "foxtrot"])
  }

  /// 验证快捷洞察筛选与按名称、包标识、路径、版本及配方名的搜索匹配能力。
  @Test("QuickInsightFilter and multi-field search match name, bundle ID, path, version, and token")
  func quickInsightFiltersAndSearchMatching() {
    let now = Date()
    let staleEpoch = UInt64(now.addingTimeInterval(-Self.staleAgeSeconds).timeIntervalSince1970)
    let recentEpoch = UInt64(now.addingTimeInterval(-Self.recentAgeSeconds).timeIntervalSince1970)

    let items: [SoftwareItem] = [
      SoftwareItem(
        id: "large-app", name: "Obsidian", bundleID: "md.obsidian", version: "1.8.4",
        source: .appBundle, installPath: "/Applications/Obsidian.app",
        diskBytes: Self.largeAppBytes, lastUsedEpoch: recentEpoch),
      SoftwareItem(
        id: "unused-app", name: "VintageTool", bundleID: "com.vintage.tool", version: "4.9.2-rc1",
        source: .homebrewCask, installPath: "/Applications/VintageTool.app",
        diskBytes: 40_000_000, brewToken: "vintage-cask", lastUsedEpoch: staleEpoch),
      SoftwareItem(
        id: "active-app", name: "Slack", bundleID: "com.tinyspeck.slackmacgap", version: "4.42.0",
        source: .appStore, installPath: "/Applications/Slack.app",
        diskBytes: 320_000_000, lastUsedEpoch: recentEpoch),
      SoftwareItem(
        id: "sys-large", name: "Safari", bundleID: "com.apple.Safari", version: "18.3",
        source: .system, installPath: "/System/Applications/Safari.app",
        diskBytes: 3_000_000_000, isProtected: true, lastUsedEpoch: staleEpoch),
      SoftwareItem(
        id: "formula-large", name: "llvm", version: "19.1.7", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/llvm/19.1.7", diskBytes: 2_200_000_000,
        brewToken: "llvm-formula", installedOnRequest: true),
    ]
    let options = StoreFixtureOptions(updateStatuses: [
      "unused-app": .updateAvailable(latestVersion: "5.0.0", channel: .homebrewCask),
      "active-app": .updateAvailable(latestVersion: "4.43.0", channel: .appStore),
    ])
    let store = makeTestStore(items: items, options: options)

    store.quickInsight = .none
    #expect(store.filteredItems.count == 5)
    #expect(store.outdatedCount == 2)
    #expect(store.largeOrUnusedCount == 2)

    store.quickInsight = .updatable
    #expect(Set(store.filteredItems.map(\.id)) == ["unused-app", "active-app"])

    store.quickInsight = .largeOrUnused
    #expect(Set(store.filteredItems.map(\.id)) == ["large-app", "unused-app"])

    store.quickInsight = .none
    store.searchText = "  OBSIDIAN  "
    #expect(store.filteredItems.map(\.id) == ["large-app"])

    store.searchText = "COM.VINTAGE.TOOL"
    #expect(store.filteredItems.map(\.id) == ["unused-app"])

    store.searchText = "/opt/homebrew/Cellar/llvm"
    #expect(store.filteredItems.map(\.id) == ["formula-large"])

    store.searchText = "4.9.2-RC1"
    #expect(store.filteredItems.map(\.id) == ["unused-app"])

    store.searchText = "llvm-formula"
    #expect(store.filteredItems.map(\.id) == ["formula-large"])

    store.selectedFilter = .brewCask
    store.quickInsight = .largeOrUnused
    store.searchText = "vintage"
    #expect(store.filteredItems.map(\.id) == ["unused-app"])

    store.searchText = "nonexistent-keyword-xyz"
    #expect(store.filteredItems.isEmpty)
  }

  /// 验证键盘上下导航边界钳制、不可见选择收敛与清除筛选重置行为。
  @Test(
    "Keyboard navigation, selection reconciliation, batch pruning, and filter reset behave consistently"
  )
  func keyboardNavigationReconcileAndClearFilters() {
    let emptyStore = makeTestStore(items: [])
    #expect(emptyStore.moveSelection(by: 1) == nil)
    #expect(emptyStore.moveSelection(by: -1) == nil)

    let items: [SoftwareItem] = [
      SoftwareItem(id: "a", name: "Alpha", source: .appStore, installPath: "/Applications/A.app"),
      SoftwareItem(id: "b", name: "Beta", source: .appBundle, installPath: "/Applications/B.app"),
      SoftwareItem(
        id: "c", name: "Charlie", source: .homebrewCask, installPath: "/Applications/C.app",
        brewToken: "charlie"),
      SoftwareItem(id: "d", name: "Delta", source: .appBundle, installPath: "/Applications/D.app"),
    ]
    let reverseStore = makeTestStore(items: items)
    #expect(reverseStore.moveSelection(by: -1) == "d")

    let store = makeTestStore(items: items)
    #expect(store.moveSelection(by: 1) == "a")
    #expect(store.moveSelection(by: 1) == "b")
    #expect(store.moveSelection(by: 2) == "d")
    #expect(store.moveSelection(by: 5) == "d")
    #expect(store.moveSelection(by: -1) == "c")
    #expect(store.moveSelection(by: -10) == "a")
    #expect(store.focusedItemID == "a")
    #expect(store.selectedItem?.id == "a")

    store.isBatchSelectionMode = true
    store.batchSelectedAppIDs = ["a", "b", "c"]
    store.selectedFilter = .independent
    store.reconcileSelection()
    #expect(store.selectedItemID == nil)
    #expect(store.batchSelectedAppIDs == ["b"])

    store.selectedItemID = "b"
    store.reconcileSelection()
    #expect(store.selectedItemID == "b")

    store.searchText = "Delta"
    store.quickInsight = .updatable
    store.clearFilters()
    #expect(store.searchText.isEmpty)
    #expect(store.selectedFilter == .all)
    #expect(store.quickInsight == .none)
    #expect(store.filteredItems.count == 4)
  }

  /// 验证软件更新中心全部八种渠道筛选分类及系统托管与可纳管状态识别。
  @Test("UpdateChannelFilter accurately classifies all eight updater channels and adoptable items")
  func updateChannelFilteringAccuracy() {
    let items: [SoftwareItem] = [
      SoftwareItem(
        id: "cask-out", name: "Raycast", source: .homebrewCask,
        installPath: "/Applications/Raycast.app", brewToken: "raycast"),
      SoftwareItem(
        id: "form-out", name: "ripgrep", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/ripgrep", brewToken: "ripgrep",
        installedOnRequest: true),
      SoftwareItem(
        id: "form-dep-out", name: "libdep", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/libdep", brewToken: "libdep",
        installedOnRequest: false),
      SoftwareItem(
        id: "mas-out", name: "Xcode", source: .appStore, installPath: "/Applications/Xcode.app",
        masAppID: 497_799_835),
      SoftwareItem(
        id: "ind-out", name: "Arc", source: .appBundle, installPath: "/Applications/Arc.app"),
      SoftwareItem(
        id: "ind-up", name: "Notion", source: .appBundle, installPath: "/Applications/Notion.app"),
      SoftwareItem(
        id: "form-pin", name: "git", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/git", brewToken: "git", installedOnRequest: true,
        isPinned: true),
      SoftwareItem(
        id: "cask-ign", name: "Docker", source: .homebrewCask,
        installPath: "/Applications/Docker.app", brewToken: "docker"),
      SoftwareItem(
        id: "ind-unsup", name: "LocalTool", source: .appBundle,
        installPath: "/Applications/LocalTool.app"),
      SoftwareItem(
        id: "sys-app", name: "Safari", source: .system,
        installPath: "/System/Applications/Safari.app", isProtected: true),
    ]
    let rule = UserUpdateRule(targetKey: "brew:cask:docker", appName: "Docker", kind: .ignoreAll)
    let options = StoreFixtureOptions(updateStatuses: [
      "cask-out": .updateAvailable(
        latestVersion: "2.0", channel: .homebrewCask,
        execution: .brewUpgrade(token: "raycast", isCask: true)),
      "form-out": .updateAvailable(
        latestVersion: "14.2", channel: .homebrewFormula,
        execution: .brewUpgrade(token: "ripgrep", isCask: false)),
      "form-dep-out": .updateAvailable(
        latestVersion: "1.2", channel: .homebrewFormula,
        execution: .brewUpgrade(token: "libdep", isCask: false)),
      "mas-out": .updateAvailable(
        latestVersion: "16.3", channel: .appStore, execution: .masUpgrade(appID: 497_799_835)),
      "ind-out": .updateAvailable(latestVersion: "1.80", channel: .sparkle),
      "ind-up": .upToDate(
        latestVersion: "4.1.0", channel: .caskCatalog, adoptableCaskToken: "notion"),
      "form-pin": .pinned(
        latestVersion: "2.49.0", channel: .homebrewFormula, token: "git", isCask: false),
      "cask-ign": .ignored(latestVersion: "4.41.0", channel: .homebrewCask, rule: rule),
      "ind-unsup": .unsupported(reason: "no feed"),
    ])
    let store = makeTestStore(items: items, options: options)

    #expect(
      Set(store.updaterItems(for: .allOutdated).map(\.id))
        == ["cask-out", "form-out", "mas-out", "ind-out"])
    #expect(store.updaterItems(for: .brewCask).map(\.id) == ["cask-out"])
    #expect(store.updaterItems(for: .brewFormula).map(\.id) == ["form-out"])
    #expect(store.updaterItems(for: .appStore).map(\.id) == ["mas-out"])
    #expect(store.updaterItems(for: .independent).map(\.id) == ["ind-out"])
    #expect(store.updaterItems(for: .upToDate).map(\.id) == ["ind-up"])
    #expect(Set(store.updaterItems(for: .pinnedOrIgnored).map(\.id)) == ["form-pin", "cask-ign"])
    #expect(store.updaterItems(for: .unsupported).map(\.id) == ["ind-unsup"])
    #expect(store.adoptableUpToDateItems.map(\.token) == ["notion"])
    #expect(store.updateStatus(for: items[9]) == .systemManaged)

    store.showFormulaDependencies = true
    #expect(Set(store.updaterItems(for: .brewFormula).map(\.id)) == ["form-out", "form-dep-out"])
  }

  /// 验证版本固定切换、单版本忽略、全量忽略与恢复检测的完整规则生命周期。
  @Test("Brew pin toggle and ignore version/all/restore rules update status and selection")
  func brewPinAndIgnoreRulesLifecycle() async {
    let formula = SoftwareItem(
      id: "brew:formula:ripgrep", name: "ripgrep", version: "14.1.0", source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/ripgrep", brewToken: "ripgrep", installedOnRequest: true)
    let cask = SoftwareItem(
      id: "brew:cask:iterm2", name: "iTerm", version: "3.5.0", source: .homebrewCask,
      installPath: "/Applications/iTerm.app", brewToken: "iterm2", installedOnRequest: true)
    let plain = SoftwareItem(
      id: "app:plain", name: "Plain", version: "1.0", source: .appBundle,
      installPath: "/Applications/Plain.app")

    let tmpRulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-unit-rules-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: tmpRulesURL) }

    let engine = UnitTestEngine(
      items: [formula, cask, plain],
      outdated: [
        BrewOutdatedEntry(
          token: "ripgrep", isCask: false, installedVersions: ["14.1.0"], currentVersion: "14.2.0"),
        BrewOutdatedEntry(
          token: "iterm2", isCask: true, installedVersions: ["3.5.0"], currentVersion: "3.6.0"),
      ]
    )
    let store = makeTestStore(
      items: [formula, cask, plain],
      engine: engine,
      rulesStore: UpdateRulesStore(fileURL: tmpRulesURL)
    )

    await store.checkUpdates()
    #expect(store.updateStatus(for: formula).isUpdateAvailable)
    #expect(store.updateStatus(for: cask).isUpdateAvailable)
    #expect(store.selectedUpdateAppIDs.contains(formula.id))
    #expect(store.selectedUpdateAppIDs.contains(cask.id))

    await store.toggleBrewPin(for: plain)
    #expect(engine.pinCalls.isEmpty)

    await store.toggleBrewPin(for: formula)
    #expect(engine.pinCalls.count == 1)
    #expect(engine.pinCalls.last?.pin == true)
    #expect(store.updaterItems(for: .pinnedOrIgnored).map(\.id) == [formula.id])

    if let pinnedFormula = store.items.first(where: { $0.id == formula.id }) {
      await store.toggleBrewPin(for: pinnedFormula)
    }
    #expect(engine.pinCalls.count == 2)
    #expect(engine.pinCalls.last?.pin == false)
    #expect(store.updateStatus(for: formula).isUpdateAvailable)

    await store.toggleBrewPin(for: formula)
    #expect(store.updaterItems(for: .pinnedOrIgnored).map(\.id) == [formula.id])

    engine.setPinShouldSucceed(false)
    await store.toggleBrewPin(for: cask)
    #expect(store.lastError != nil)
    store.dismissError()
    #expect(store.lastError == nil)

    engine.setPinShouldSucceed(true)
    await store.ignoreCurrentUpdateVersion(for: cask)
    #expect(!store.selectedUpdateAppIDs.contains(cask.id))
    #expect(store.updateStatus(for: cask).isMutedOrPinned)

    engine.setOutdatedEntries([
      BrewOutdatedEntry(
        token: "ripgrep", isCask: false, installedVersions: ["14.1.0"], currentVersion: "14.2.0",
        pinned: true),
      BrewOutdatedEntry(
        token: "iterm2", isCask: true, installedVersions: ["3.5.0"], currentVersion: "3.7.0"),
    ])
    await store.checkUpdates()
    #expect(store.updateStatus(for: cask).isUpdateAvailable)

    await store.ignoreAllUpdates(for: cask)
    engine.setOutdatedEntries([
      BrewOutdatedEntry(
        token: "ripgrep", isCask: false, installedVersions: ["14.1.0"], currentVersion: "14.2.0",
        pinned: true),
      BrewOutdatedEntry(
        token: "iterm2", isCask: true, installedVersions: ["3.5.0"], currentVersion: "9.0.0"),
    ])
    await store.checkUpdates()
    #expect(store.updateStatus(for: cask).isMutedOrPinned)

    await store.restoreIgnoredRule(for: cask)
    #expect(store.updateStatus(for: cask).isUpdateAvailable)
  }
}
