// 验证应用管理 checkUpdates 严格按先引擎对账后总线广播顺序同步权威软件总数与待更新列表。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSoftware

/// 覆盖应用管理更新检测结果向核心引擎与跨模块总线同步闭环的单元测试套件。
@MainActor
@Suite("Unit: FeatureSoftware Update Sync Regressions")
struct SoftwareStoreUpdateSyncTests {
  /// 验证 checkUpdates 排除传递性依赖并按先同步核心引擎再广播总线的顺序推送权威待更新数量。
  @Test(
    "checkUpdates reconciles engine before publishing softwareUpdatesSynced excluding transitive deps"
  )
  func checkUpdatesSyncsAuthoritativeCountsBeforePublishingEvent() async throws {
    let cask = SoftwareItem(
      id: "brew:cask:orbstack",
      name: "OrbStack",
      bundleID: "dev.kdrag0n.MacVirt",
      version: "1.9.0",
      source: .homebrewCask,
      installPath: "/Applications/OrbStack.app",
      brewToken: "orbstack",
      installedOnRequest: true
    )
    let explicitFormula = SoftwareItem(
      id: "brew:formula:fd",
      name: "fd",
      version: "9.0.0",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/fd",
      brewToken: "fd",
      installedOnRequest: true
    )
    let transitiveFormula = SoftwareItem(
      id: "brew:formula:openssl",
      name: "openssl",
      version: "3.3.0",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/openssl",
      brewToken: "openssl",
      installedOnRequest: false
    )
    let standaloneApp = SoftwareItem(
      id: "app:/Applications/DemoApp.app",
      name: "DemoApp",
      bundleID: "com.example.demoapp",
      version: "1.0.0",
      source: .appBundle,
      installPath: "/Applications/DemoApp.app"
    )
    let engine = Wave2SoftwareEngine(
      items: [cask, explicitFormula, transitiveFormula, standaloneApp],
      outdated: [
        BrewOutdatedEntry(
          token: "orbstack",
          isCask: true,
          installedVersions: ["1.9.0"],
          currentVersion: "1.10.0"
        ),
        BrewOutdatedEntry(
          token: "fd",
          isCask: false,
          installedVersions: ["9.0.0"],
          currentVersion: "10.0.0"
        ),
        BrewOutdatedEntry(
          token: "openssl",
          isCask: false,
          installedVersions: ["3.3.0"],
          currentVersion: "3.4.0",
          installedOnRequest: false
        ),
      ]
    )
    let bus = WorkspaceMutationBus()
    var timeline: [String] = []
    let observer = NSObject()
    bus.subscribe(owner: observer) { event in
      if case .softwareUpdatesSynced(let installed, let outdated) = event {
        timeline.append(
          "bus:\(installed):\(outdated):engineSynced=\(engine.softwareUpdateSyncCalls.count)")
      }
    }

    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-sync-updates-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }

    let store = makeIsolatedSoftwareStore(
      items: [cask, explicitFormula, transitiveFormula, standaloneApp],
      engine: engine,
      bus: bus,
      rulesURL: rulesURL
    )

    await store.checkUpdates()

    let lastSync = try #require(engine.softwareUpdateSyncCalls.last)
    #expect(lastSync.installedCount == 3)
    #expect(Set(lastSync.outdatedIDs) == Set([cask.id, explicitFormula.id]))
    #expect(timeline == ["bus:3:2:engineSynced=1"])

    await store.ignoreAllUpdates(for: cask)
    let syncAfterIgnore = try #require(engine.softwareUpdateSyncCalls.last)
    #expect(syncAfterIgnore.installedCount == 3)
    #expect(syncAfterIgnore.outdatedIDs == [explicitFormula.id])
    #expect(timeline.last == "bus:3:1:engineSynced=2")
  }
}
