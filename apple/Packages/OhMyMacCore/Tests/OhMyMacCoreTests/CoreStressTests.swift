// 验证版本比较解析、跨语言并发护栏调用与千级软件清单导出恢复的高频吞吐与并发稳定性。

import Foundation
import Testing

@testable import OhMyMacCore

/// 覆盖核心算法吞吐、跨语言高并发线程安全与大批量清单计算的压力测试套件。
@Suite("Stress: Core Concurrency & Throughput", .serialized)
struct CoreStressTests {
  private static let versionComparisonIterations = 10_000  // 版本比较与语义化解析高频迭代总次数
  private static let concurrentWorkerCount = 20  // 跨语言并发安全校验的工作协程数量
  private static let iterationsPerWorker = 200  // 每个并发工作协程执行的校验与健康查询轮次
  private static let syntheticSoftwareCount = 1_000  // 清单导出与恢复差异吞吐测试的合成软件总数
  private static let versionBudgetMs: Int64 = 1_500  // 版本比较与解析压测允许的最大耗时毫秒数
  private static let concurrencyBudgetMs: Int64 = 2_000  // 跨语言并发护栏压测允许的最大耗时毫秒数
  private static let manifestBudgetMs: Int64 = 1_500  // 千条软件清单导出与恢复规划压测允许的最大耗时毫秒数

  /// 验证万次版本比较与语义化版本解析排序在一点五秒预算内准确完成。
  @Test("10,000 VersionComparator comparisons and SemanticVersion parses finish under 1.5s")
  func versionComparatorAndSemanticVersionThroughput() throws {
    let comparatorPool = [
      "1.0.0",
      "1.0.0-alpha.1",
      "1.0.0-beta.2",
      "1.0.0-beta.11",
      "1.0.0-rc.1",
      "1.0.1",
      "2.0,47",
      "2.0.1",
      "3.8",
      "3.8a",
      "9.0.2_1",
      "9.1_1",
      "2026.2.2,46",
      "2026.2.4,47",
      "v14.1.0",
      "14.1.1+build.99",
    ]
    let semVerPool = [
      "v0.1.0",
      "0.2.0-alpha.1",
      "0.2.0-alpha.10",
      "0.2.0-beta.2",
      "0.2.0-rc.1",
      "0.2.0",
      "1.2.3+build.1",
      "1.2.4",
      "2.0.0-alpha.1",
      "2.0.0",
    ]

    let clock = ContinuousClock()
    var nonSameComparisons = 0
    var parsedSemVers: [SemanticVersion] = []
    parsedSemVers.reserveCapacity(Self.versionComparisonIterations)

    let elapsed = clock.measure {
      for idx in 0..<Self.versionComparisonIterations {
        let lhs = comparatorPool[idx % comparatorPool.count]
        let rhs = comparatorPool[(idx * 7 + 3) % comparatorPool.count]
        let order = VersionComparator.compare(lhs, rhs)
        if order != .orderedSame {
          nonSameComparisons += 1
        }
        let rawSemVer = semVerPool[idx % semVerPool.count]
        if let parsed = SemanticVersion(rawSemVer) {
          parsedSemVers.append(parsed)
        }
      }
      parsedSemVers.sort()
    }

    #expect(parsedSemVers.count == Self.versionComparisonIterations)
    #expect(nonSameComparisons > 0)
    #expect(parsedSemVers.first == SemanticVersion("0.1.0"))
    #expect(parsedSemVers.last == SemanticVersion("2.0.0"))
    #expect(elapsed < .milliseconds(Self.versionBudgetMs))
  }

  /// 验证二十路并发任务通过跨语言引擎执行四千次路径校验与健康查询零崩溃且耗时达标。
  @Test("20 concurrent tasks execute 4,000 RustOhMyMacEngine safety and health calls under 2.0s")
  func concurrentRustEngineSafetyAndHealthStress() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let blockedSamples = [
      "/Applications/../System/Library",
      "/tmp/../../etc/passwd",
      "/System/Applications/Safari.app",
      "/Users/example/repo/.git",
      "\(home)/Documents",
      "\(home)/.ssh/id_ed25519",
    ]
    let allowedSamples = [
      "/Applications/StressSampleA.app",
      "/Applications/StressSampleB.app",
      "/private/tmp/omm-stress-cache-a.dmg",
      "/private/tmp/omm-stress-cache-b.dmg",
    ]

    let start = ContinuousClock.now
    let completedTotal = try await withThrowingTaskGroup(of: Int.self) { group in
      for workerID in 0..<Self.concurrentWorkerCount {
        group.addTask {
          Self.runConcurrentFFIWorker(
            workerID: workerID,
            engine: engine,
            blockedSamples: blockedSamples,
            allowedSamples: allowedSamples
          )
        }
      }
      var sum = 0
      for try await count in group {
        sum += count
      }
      return sum
    }
    let elapsed = start.duration(to: .now)

    let expectedTotal = Self.concurrentWorkerCount * Self.iterationsPerWorker
    #expect(completedTotal == expectedTotal)
    #expect(elapsed < .milliseconds(Self.concurrencyBudgetMs))
  }

  /// 验证千条合成软件清单的导出、序列化、脚本渲染与恢复差异计算吞吐在一点五秒内完成。
  @Test("1,000 synthetic SoftwareItems manifest export and restore diff finish under 1.5s")
  func manifestThousandItemThroughput() throws {
    let fixture = Self.makeThousandItemFixture()
    let clock = ContinuousClock()
    var manifestCount = 0
    var brewfileLength = 0
    var plannedTotal = 0
    var alreadyCount = 0
    var installableCount = 0
    var manualCount = 0

    let elapsed = try clock.measure {
      let manifest = ManifestService.exportManifest(
        from: fixture.allItems,
        updateStatuses: fixture.updateStatuses,
        updateRules: fixture.updateRules
      )
      let jsonData = try ManifestService.encodeJSON(manifest)
      let decoded = try ManifestService.decodeJSON(jsonData)
      let brewfile = ManifestService.renderBrewfile(decoded)
      let plan = ManifestService.planRestore(
        manifest: decoded,
        installedItems: fixture.installedSubset,
        hasHomebrew: true,
        hasMas: true
      )

      manifestCount =
        decoded.formulae.count + decoded.casks.count + decoded.masApps.count
        + decoded.independentApps.count
      brewfileLength = brewfile.utf8.count
      alreadyCount = plan.alreadyInstalled.count
      installableCount = plan.installableMissing.count
      manualCount = plan.manualOnly.count
      plannedTotal = alreadyCount + installableCount + manualCount
    }

    #expect(manifestCount == 800)
    #expect(plannedTotal == 800)
    #expect(alreadyCount == 400)
    #expect(installableCount == 362)
    #expect(manualCount == 38)
    #expect(brewfileLength > 10_000)
    #expect(elapsed < .milliseconds(Self.manifestBudgetMs))
  }

  /// 封装千条软件清单压测所需的合成软件列表、状态与已安装子集。
  private struct ThousandItemFixture {
    let allItems: [SoftwareItem]
    let installedSubset: [SoftwareItem]
    let updateStatuses: [SoftwareItem.ID: SoftwareUpdateStatus]
    let updateRules: [UserUpdateRule]
  }

  /// 在单个并发工作协程内执行指定轮次的健康查询与路径安全校验。
  private static func runConcurrentFFIWorker(
    workerID: Int,
    engine: RustOhMyMacEngine,
    blockedSamples: [String],
    allowedSamples: [String]
  ) -> Int {
    var verified = 0
    for step in 0..<iterationsPerWorker {
      let health = engine.health()
      let healthOK =
        !health.engineVersion.isEmpty && health.registeredProviders.contains("app_bundle")
      let checkBlocked = (workerID + step).isMultiple(of: 2)
      let guardOK: Bool
      if checkBlocked {
        let target = blockedSamples[(workerID + step) % blockedSamples.count]
        do {
          _ = try engine.validateRemovablePath(target)
          guardOK = false
        } catch is OhMyMacEngineError {
          guardOK = true
        } catch {
          guardOK = false
        }
      } else {
        let target = allowedSamples[(workerID + step) % allowedSamples.count]
        guardOK = (try? engine.validateRemovablePath(target)) == true
      }
      if healthOK && guardOK {
        verified += 1
      }
    }
    return verified
  }

  /// 生成包含全部安装来源的千条合成软件数据集与对应半数已安装基线。
  private static func makeThousandItemFixture() -> ThousandItemFixture {
    var allItems: [SoftwareItem] = []
    allItems.reserveCapacity(syntheticSoftwareCount)
    var installedSubset: [SoftwareItem] = []
    installedSubset.reserveCapacity(syntheticSoftwareCount / 2)
    var updateStatuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [:]
    var updateRules: [UserUpdateRule] = []

    for idx in 0..<syntheticSoftwareCount {
      let item = makeSyntheticItem(index: idx)
      allItems.append(item)
      if idx < 800 && idx.isMultiple(of: 2) {
        installedSubset.append(item)
      }
      if idx >= 650 && idx < 800 && idx % 4 == 1 {
        updateStatuses[item.id] = .upToDate(
          latestVersion: "2.0.\(idx)",
          channel: .caskCatalog,
          adoptableCaskToken: "indie-cask-\(idx)"
        )
      }
      if idx < 40 {
        updateRules.append(
          UserUpdateRule(
            targetKey: item.stableRuleKey,
            appName: item.name,
            kind: .ignoreVersion("99.0.\(idx)")
          )
        )
      }
    }

    return ThousandItemFixture(
      allItems: allItems,
      installedSubset: installedSubset,
      updateStatuses: updateStatuses,
      updateRules: updateRules
    )
  }

  /// 按索引区间构造不同安装来源类型的合成软件条目。
  private static func makeSyntheticItem(index: Int) -> SoftwareItem {
    if index < 250 {
      return SoftwareItem(
        id: "stress:formula:\(index)",
        name: "formula-\(index)",
        version: "1.0.\(index)",
        source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/formula-\(index)",
        brewToken: "formula-\(index)",
        brewTap: index.isMultiple(of: 25) ? "custom/tap-\(index / 25)" : "homebrew/core",
        installedOnRequest: true,
        isPinned: index.isMultiple(of: 10)
      )
    }
    if index < 500 {
      return SoftwareItem(
        id: "stress:cask:\(index)",
        name: "CaskApp\(index)",
        bundleID: "dev.ohmymac.cask.\(index)",
        version: "2.0.\(index)",
        source: .homebrewCask,
        installPath: "/Applications/CaskApp\(index).app",
        brewToken: "cask-app-\(index)",
        brewTap: "homebrew/cask"
      )
    }
    if index < 650 {
      return SoftwareItem(
        id: "stress:mas:\(index)",
        name: "StoreApp\(index)",
        bundleID: "dev.ohmymac.store.\(index)",
        version: "3.0.\(index)",
        source: .appStore,
        installPath: "/Applications/StoreApp\(index).app",
        masAppID: UInt64(500_000_000 + index)
      )
    }
    if index < 800 {
      return SoftwareItem(
        id: "stress:indep:\(index)",
        name: "IndieApp\(index)",
        bundleID: "dev.ohmymac.indie.\(index)",
        version: "4.0.\(index)",
        source: .appBundle,
        installPath: "/Applications/IndieApp\(index).app"
      )
    }
    if index < 900 {
      return SoftwareItem(
        id: "stress:dep:\(index)",
        name: "dep-\(index)",
        version: "0.9.\(index)",
        source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/dep-\(index)",
        brewToken: "dep-\(index)",
        installedOnRequest: false
      )
    }
    return SoftwareItem(
      id: "stress:sys:\(index)",
      name: "SystemTool\(index)",
      bundleID: "com.apple.systemtool.\(index)",
      version: "15.0",
      source: .system,
      installPath: "/System/Applications/SystemTool\(index).app",
      isProtected: true
    )
  }
}
