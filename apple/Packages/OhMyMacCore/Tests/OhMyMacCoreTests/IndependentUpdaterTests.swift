// 验证独立应用多渠道更新策略、目录安全匹配以及多源更新检查加固行为。

import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 为更新目录与订阅测试提供确定性离线网络拦截的模拟协议类。
final class MockUpdaterURLProtocol: URLProtocol, @unchecked Sendable {
  static let routes = Mutex<[String: (status: Int, data: Data)]>([:])  // 按请求地址注册的模拟响应路由表

  /// 判断请求地址是否已注册到离线模拟路由表。
  override class func canInit(with request: URLRequest) -> Bool {
    guard let key = request.url?.absoluteString else { return false }
    return routes.withLock { $0[key] != nil }
  }

  /// 返回保持原样的规范网络请求对象。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  /// 读取已注册的模拟响应数据并推送给网络客户端。
  override func startLoading() {
    guard let url = request.url,
      let match = Self.routes.withLock({ $0[url.absoluteString] }),
      let response = HTTPURLResponse(
        url: url,
        statusCode: match.status,
        httpVersion: "HTTP/1.1",
        headerFields: nil
      )
    else {
      client?.urlProtocol(self, didFailWithError: URLError(.fileDoesNotExist))
      return
    }
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: match.data)
    client?.urlProtocolDidFinishLoading(self)
  }

  /// 响应停止加载回调且无需额外清理操作。
  override func stopLoading() {}
}

/// 注册离线路由并构造使用模拟协议的临时网络会话。
func makeMockURLSession(routes: [String: Data]) -> URLSession {
  MockUpdaterURLProtocol.routes.withLock { map in
    for (key, value) in routes {
      map[key] = (200, value)
    }
  }
  let cfg = URLSessionConfiguration.ephemeral
  cfg.protocolClasses = [MockUpdaterURLProtocol.self]
  return URLSession(configuration: cfg)
}

/// 覆盖独立应用路线调度、目录身份校验与多渠道加固逻辑的测试套件。
@Suite("Independent App Updater (Route A & Route B)", .serialized)
struct IndependentUpdaterTests {
  /// 验证有包管理器时目录路线优先与直连回退，以及无包管理器时直接走直连路线。
  @Test(
    "Route A has priority over Route B when Homebrew is installed; falls back to Route B when not in Cask"
  )
  func routeAPriorityWithRouteBFallback() async throws {
    let caskURL = "https://formulae.brew.sh/api/cask.json"
    let bothFeedURL = "https://example.test/dual-app/appcast.xml"
    let sparkleOnlyFeedURL = "https://example.test/oneclip/appcast.xml"
    let session = makeMockURLSession(routes: [
      caskURL: Data(Self.makeRoutePriorityCaskJSON().utf8),
      bothFeedURL: Data(Self.makeDualAppSparkleXML().utf8),
      sparkleOnlyFeedURL: Data(Self.makeSparkleOnlyXML().utf8),
    ])

    let dualApp = SoftwareItem(
      id: "app:/Applications/DualApp.app",
      name: "DualApp",
      bundleID: "com.dualapp.mac",
      version: "3.0.0",
      bundleVersion: "300",
      source: .appBundle,
      installPath: "/Applications/DualApp.app",
      sparkleFeedURL: bothFeedURL
    )
    let sparkleOnlyApp = SoftwareItem(
      id: "app:/Applications/OneClip.app",
      name: "OneClip",
      bundleID: "wcowin.OneClip",
      version: "2.1.1",
      bundleVersion: "211",
      source: .appBundle,
      installPath: "/Applications/OneClip.app",
      sparkleFeedURL: sparkleOnlyFeedURL
    )

    let brewEngine = MockOhMyMacEngine(
      items: [dualApp, sparkleOnlyApp], simulatedDelayMs: 0, outdated: [], homebrewInstalled: true)
    let withBrewStatuses = await UpdateCheckService(session: session).checkUpdates(
      for: [dualApp, sparkleOnlyApp], engine: brewEngine)
    Self.assertWithBrewRouteResults(
      withBrewStatuses, dualAppID: dualApp.id, sparkleOnlyAppID: sparkleOnlyApp.id)

    let noBrewEngine = MockOhMyMacEngine(
      items: [dualApp, sparkleOnlyApp], simulatedDelayMs: 0, outdated: [], homebrewInstalled: false)
    let noBrewStatuses = await UpdateCheckService(session: session).checkUpdates(
      for: [dualApp, sparkleOnlyApp], engine: noBrewEngine)

    if case .updateAvailable(let latest, let channel, _, _, _, let execution) = noBrewStatuses[
      dualApp.id]
    {
      #expect(latest == "3.2.0")
      #expect(channel == .sparkle)
      #expect(execution.isRouteBSparkleDirect)
    } else {
      Issue.record(
        "Expected DualApp to go directly to Route B when Homebrew is absent, got \(String(describing: noBrewStatuses[dualApp.id]))"
      )
    }
  }

  /// 验证公开目录匹配过滤停用配方、拦截跨厂商冒名冲突并识别构建号一致性。
  @Test(
    "Cask matcher filters disabled/deprecated casks, prevents cross-vendor collisions, and respects build numbers"
  )
  func caskMatchingSafetyAndBuildAwareness() throws {
    let catalog = UpdateCheckService.parsePublicCaskCatalogJSON(
      Data(Self.makeCaskSafetyCatalogJSON().utf8)
    )
    #expect(catalog["orca.app"] == nil)

    let myTool = SoftwareItem(
      id: "app:/Applications/MyTool.app",
      name: "MyTool",
      bundleID: "com.myrealcompany.mytool",
      version: "1.0.0",
      source: .appBundle,
      installPath: "/Applications/MyTool.app"
    )
    #expect(
      UpdateCheckService.selectVerifiedCask(for: myTool, candidates: catalog["mytool.app"] ?? [])
        == nil)

    let wechatRecord = try #require(catalog["wechat.app"]?.first)
    #expect(
      !UpdateCheckService.isCaskVersionNewer(
        wechatRecord, installedShort: "4.2.1", installedBuild: "270692"))
    #expect(
      UpdateCheckService.isCaskVersionNewer(
        wechatRecord, installedShort: "4.2.0", installedBuild: "260000"))

    let tmRecord = try #require(catalog["tencentmeeting.app"]?.first)
    #expect(
      !UpdateCheckService.isCaskVersionNewer(
        tmRecord, installedShort: "3.50.0", installedBuild: "440"))
    #expect(
      UpdateCheckService.isCaskVersionNewer(
        tmRecord, installedShort: "3.49.0", installedBuild: "410"))
  }

  /// 验证重复配方去重、固定与忽略规则、可纳管应用标记、商店升级及多附件订阅筛选。
  @Test(
    "UpdateCheckService handles duplicate brew tokens, pinned/ignored statuses, adoptable up-to-date casks, mas upgrades, and multi-enclosure Sparkle XML"
  )
  func updateCheckServiceHardeningAndTopFeatures() async throws {
    let caskURL = "https://formulae.brew.sh/api/cask.json"
    let multiEncFeedURL = "https://example.test/multi/appcast.xml"
    let session = makeMockURLSession(routes: [
      caskURL: Data(Self.makeHardeningCaskJSON().utf8),
      multiEncFeedURL: Data(Self.makeMultiEnclosureSparkleXML().utf8),
    ])

    let fixture = Self.makeHardeningItemsFixture(multiEncFeedURL: multiEncFeedURL)
    let tmpRuleURL = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omm-rules-svc-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: tmpRuleURL) }
    let rules = UpdateRulesStore(fileURL: tmpRuleURL)
    rules.setRule(
      UserUpdateRule(
        targetKey: fixture.ignoredFormula.stableRuleKey,
        appName: "fd",
        kind: .ignoreVersion("10.2.0")
      )
    )

    let engine = MockOhMyMacEngine(
      items: fixture.allItems,
      simulatedDelayMs: 0,
      outdated: fixture.duplicateBrewEntries,
      masOutdated: fixture.masOutdatedEntries,
      homebrewInstalled: true,
      masInstalled: true
    )
    let statuses = await UpdateCheckService(session: session).checkUpdates(
      for: fixture.allItems,
      engine: engine,
      rulesStore: rules
    )

    Self.assertHardeningStatuses(statuses, fixture: fixture)
  }

  /// 封装综合更新检查加固测试所需的软件项与模拟过期条目。
  private struct HardeningFixture {
    let pinnedFormula: SoftwareItem
    let ignoredFormula: SoftwareItem
    let upToDateIndie: SoftwareItem
    let masApp: SoftwareItem
    let multiEncApp: SoftwareItem
    let duplicateBrewEntries: [BrewOutdatedEntry]
    let masOutdatedEntries: [MasOutdatedEntry]

    /// 返回按测试顺序排列的全部软件项列表。
    var allItems: [SoftwareItem] {
      [pinnedFormula, ignoredFormula, upToDateIndie, masApp, multiEncApp]
    }
  }

  /// 断言存在 Homebrew 环境下双通道应用的路由优先级结果。
  private static func assertWithBrewRouteResults(
    _ statuses: [SoftwareItem.ID: SoftwareUpdateStatus],
    dualAppID: SoftwareItem.ID,
    sparkleOnlyAppID: SoftwareItem.ID
  ) {
    if case .updateAvailable(let latest, let channel, _, _, _, let execution) = statuses[dualAppID]
    {
      #expect(latest == "3.2.0")
      #expect(channel == .caskCatalog)
      #expect(
        execution == .brewCaskAdopt(token: "dual-app", requiresAdmin: false, forceOverwrite: true))
    } else {
      Issue.record(
        "Expected DualApp to choose Route A when Brew is installed, got \(String(describing: statuses[dualAppID]))"
      )
    }

    if case .updateAvailable(let latest, let channel, _, _, _, let execution) = statuses[
      sparkleOnlyAppID]
    {
      #expect(latest == "2.1.4")
      #expect(channel == .sparkle)
      if case .sparkleDirect(let url, let sig, let len, let minOS, _) = execution {
        #expect(url.absoluteString == "https://example.test/oneclip/OneClip-2.1.4.zip")
        #expect(sig == "SIG123==")
        #expect(len == 47_393_455)
        #expect(minOS == "12.0")
      } else {
        Issue.record("Expected OneClip to fall back to Route B sparkleDirect, got \(execution)")
      }
    } else {
      Issue.record(
        "Expected OneClip update via Route B, got \(String(describing: statuses[sparkleOnlyAppID]))"
      )
    }
  }

  /// 构造包含固定项、忽略项、可纳管项、商店项与多平台订阅项的测试夹具。
  private static func makeHardeningItemsFixture(multiEncFeedURL: String) -> HardeningFixture {
    let pinnedFormula = SoftwareItem(
      id: "brew:formula:git",
      name: "git",
      version: "2.48.0",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/git",
      brewToken: "git",
      installedOnRequest: true,
      isPinned: true
    )
    let ignoredFormula = SoftwareItem(
      id: "brew:formula:fd",
      name: "fd",
      version: "10.1.0",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/fd",
      brewToken: "fd",
      installedOnRequest: true
    )
    let upToDateIndie = SoftwareItem(
      id: "app:/Applications/CurrentIndie.app",
      name: "CurrentIndie",
      bundleID: "com.currentindie.app",
      version: "2.0.0",
      source: .appBundle,
      installPath: "/Applications/CurrentIndie.app"
    )
    let masApp = SoftwareItem(
      id: "app:/Applications/Pages.app",
      name: "Pages",
      bundleID: "com.apple.iWork.Pages",
      version: "14.1",
      source: .appStore,
      installPath: "/Applications/Pages.app",
      masAppID: 409_201_541
    )
    let multiEncApp = SoftwareItem(
      id: "app:/Applications/MultiEnc.app",
      name: "MultiEnc",
      bundleID: "com.multienc.mac",
      version: "4.0.0",
      source: .appBundle,
      installPath: "/Applications/MultiEnc.app",
      sparkleFeedURL: multiEncFeedURL
    )
    let duplicateBrewEntries = [
      BrewOutdatedEntry(
        token: "git", isCask: false, installedVersions: ["2.48.0"], currentVersion: "2.49.0",
        pinned: true),
      BrewOutdatedEntry(
        token: "git", isCask: false, installedVersions: ["2.48.0"], currentVersion: "2.49.0",
        pinned: true),
      BrewOutdatedEntry(
        token: "fd", isCask: false, installedVersions: ["10.1.0"], currentVersion: "10.2.0"),
    ]
    let masOutdatedEntries = [
      MasOutdatedEntry(
        appID: 409_201_541, name: "Pages", installedVersion: "14.1", latestVersion: "14.2")
    ]
    return HardeningFixture(
      pinnedFormula: pinnedFormula,
      ignoredFormula: ignoredFormula,
      upToDateIndie: upToDateIndie,
      masApp: masApp,
      multiEncApp: multiEncApp,
      duplicateBrewEntries: duplicateBrewEntries,
      masOutdatedEntries: masOutdatedEntries
    )
  }

  /// 校验综合加固场景下各类软件项的更新状态与执行计划。
  private static func assertHardeningStatuses(
    _ statuses: [SoftwareItem.ID: SoftwareUpdateStatus],
    fixture: HardeningFixture
  ) {
    if case .pinned(let latest, .homebrewFormula, "git", false) = statuses[fixture.pinnedFormula.id]
    {
      #expect(latest == "2.49.0")
    } else {
      Issue.record(
        "Expected git to be .pinned, got \(String(describing: statuses[fixture.pinnedFormula.id]))")
    }

    if case .ignored(let latest, .homebrewFormula, let rule) = statuses[fixture.ignoredFormula.id] {
      #expect(latest == "10.2.0")
      #expect(rule.kind == UserUpdateRule.Kind.ignoreVersion("10.2.0"))
    } else {
      Issue.record(
        "Expected fd to be .ignored, got \(String(describing: statuses[fixture.ignoredFormula.id]))"
      )
    }

    if case .upToDate(let latest, .caskCatalog, _, let adoptable) = statuses[
      fixture.upToDateIndie.id]
    {
      #expect(latest == "2.0.0")
      #expect(adoptable == "current-indie")
    } else {
      Issue.record(
        "Expected upToDateIndie to expose adoptableCaskToken, got \(String(describing: statuses[fixture.upToDateIndie.id]))"
      )
    }

    if case .updateAvailable(let latest, .appStore, _, _, _, let exec) = statuses[fixture.masApp.id]
    {
      #expect(latest == "14.2")
      #expect(exec == .masUpgrade(appID: 409_201_541))
    } else {
      Issue.record(
        "Expected Pages to plan .masUpgrade, got \(String(describing: statuses[fixture.masApp.id]))"
      )
    }

    if case .updateAvailable(
      let latest, .sparkle, _, _, _, .sparkleDirect(let url, let sig, _, _, _)) = statuses[
        fixture.multiEncApp.id]
    {
      #expect(latest == "4.2.0")
      #expect(url.absoluteString == "https://example.test/multi/mac-42.zip")
      #expect(sig == "MACSIG==")
    } else {
      Issue.record(
        "Expected MultiEnc to select macOS enclosure 4.2.0 and skip beta/Windows-only items, got \(String(describing: statuses[fixture.multiEncApp.id]))"
      )
    }
  }

  /// 生成路由优先级测试所需的公开目录数据报文。
  private static func makeRoutePriorityCaskJSON() -> String {
    """
    [
      {
        "token": "dual-app",
        "name": ["DualApp"],
        "version": "3.2.0",
        "desc": "Dual-channel test app",
        "homepage": "https://dualapp.example.com/",
        "disabled": false,
        "deprecated": false,
        "artifacts": [
          {"app": ["DualApp.app"]},
          {"uninstall": [{"quit": "com.dualapp.mac"}]}
        ]
      },
      {
        "token": "dual-app@beta",
        "name": ["DualApp Beta"],
        "version": "3.9.0-beta.1",
        "homepage": "https://dualapp.example.com/",
        "disabled": false,
        "deprecated": false,
        "artifacts": [
          {"app": ["DualApp.app"]},
          {"uninstall": [{"quit": "com.dualapp.mac"}]}
        ]
      }
    ]
    """
  }

  /// 生成双通道应用的模拟直连订阅报文。
  private static func makeDualAppSparkleXML() -> String {
    """
    <?xml version="1.0" encoding="utf-8"?>
    <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0">
      <channel>
        <item>
          <sparkle:shortVersionString>3.2.0</sparkle:shortVersionString>
          <sparkle:version>320</sparkle:version>
          <enclosure url="https://example.test/dual-app/DualApp-3.2.0.zip" length="12345" sparkle:edSignature="AAAA"/>
        </item>
      </channel>
    </rss>
    """
  }

  /// 生成含增量差分包的纯直连订阅测试报文。
  private static func makeSparkleOnlyXML() -> String {
    """
    <?xml version="1.0" encoding="utf-8"?>
    <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0">
      <channel>
        <item>
          <sparkle:shortVersionString>2.1.4</sparkle:shortVersionString>
          <sparkle:version>214</sparkle:version>
          <sparkle:minimumSystemVersion>12.0</sparkle:minimumSystemVersion>
          <enclosure url="https://example.test/oneclip/OneClip-2.1.4.zip" length="47393455" sparkle:edSignature="SIG123=="/>
          <sparkle:deltas>
            <enclosure url="https://example.test/oneclip/OneClip-2.1.4-from-2.1.1.delta" length="1024"/>
          </sparkle:deltas>
        </item>
      </channel>
    </rss>
    """
  }

  /// 生成用于目录安全过滤与构建号比较验证的目录测试报文。
  private static func makeCaskSafetyCatalogJSON() -> String {
    """
    [
      {
        "token": "orca",
        "name": ["Orca"],
        "version": "1.3.1",
        "homepage": "https://other-vendor.example.com/",
        "disabled": true,
        "artifacts": [{"app": ["Orca.app"]}]
      },
      {
        "token": "impostor-notes",
        "name": ["Impostor"],
        "version": "9.0.0",
        "homepage": "https://impostor.example.com/",
        "disabled": false,
        "artifacts": [
          {"app": ["MyTool.app"]},
          {"uninstall": [{"quit": "com.othervendor.impostor"}]}
        ]
      },
      {
        "token": "wechat",
        "name": ["WeChat"],
        "version": "4.2.1.100,270692",
        "homepage": "https://weixin.qq.com/",
        "artifacts": [
          {"app": ["WeChat.app"]},
          {"uninstall": [{"quit": "com.tencent.xinWeChat"}]}
        ]
      },
      {
        "token": "tencent-meeting",
        "name": ["Tencent Meeting"],
        "version": "3.50.0.440,56832c6f3b",
        "homepage": "https://meeting.tencent.com/",
        "artifacts": [
          {"app": ["TencentMeeting.app"]},
          {"uninstall": [{"quit": "com.tencent.meeting"}]}
        ]
      }
    ]
    """
  }

  /// 生成可纳管独立应用验证所需的公开目录报文。
  private static func makeHardeningCaskJSON() -> String {
    """
    [
      {
        "token": "current-indie",
        "name": ["CurrentIndie"],
        "version": "2.0.0",
        "homepage": "https://currentindie.example.com/",
        "artifacts": [
          {"app": ["CurrentIndie.app"]},
          {"uninstall": [{"quit": "com.currentindie.app"}]}
        ]
      }
    ]
    """
  }

  /// 生成包含预发布频道与多平台附件的直连订阅报文。
  private static func makeMultiEnclosureSparkleXML() -> String {
    """
    <?xml version="1.0" encoding="utf-8"?>
    <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0">
      <channel>
        <item>
          <sparkle:channel>beta</sparkle:channel>
          <sparkle:shortVersionString>9.0.0-beta.1</sparkle:shortVersionString>
          <enclosure url="https://example.test/multi/beta.zip" sparkle:os="macos"/>
        </item>
        <item>
          <sparkle:shortVersionString>5.0.0</sparkle:shortVersionString>
          <enclosure url="https://example.test/multi/win.exe" sparkle:os="windows"/>
        </item>
        <item>
          <sparkle:shortVersionString>4.2.0</sparkle:shortVersionString>
          <enclosure url="https://example.test/multi/win-42.exe" sparkle:os="windows"/>
          <enclosure url="https://example.test/multi/mac-42.zip" sparkle:os="macos" sparkle:edSignature="MACSIG=="/>
        </item>
      </channel>
    </rss>
    """
  }
}
