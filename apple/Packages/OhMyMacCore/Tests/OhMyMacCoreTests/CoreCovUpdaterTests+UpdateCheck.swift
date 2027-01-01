// 覆盖 UpdateCheckService 多渠道评估、iTunes App Store 查询、Sparkle Appcast 解析与 Cask 目录匹配测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 覆盖多渠道更新检查服务、商店接口回退、Appcast 解析与 Cask 身份匹配的测试套件。
@Suite("Coverage: UpdateCheckService Channels, AppStore, Appcast & Cask", .serialized)
struct CoreCovUpdateCheckTests {
  /// 验证 App Store 渠道的 CN/US 区域回退查询、mas CLI 优先级、忽略规则、外部打开降级与日期格式化。
  @Test("UpdateCheckService+AppStore covers CN/US fallback, CLI/lookup updates, ignore, and errors")
  func appStoreLookupFallbackAndEvaluationMatrix() async throws {
    let cnURL =
      "https://itunes.apple.com/lookup?bundleId=com.cn.app,com.us.app,com.miss.app,com.uptodate.app&country=cn&entity=macSoftware"
    let usURL =
      "https://itunes.apple.com/lookup?bundleId=com.us.app,com.miss.app&country=us&entity=macSoftware"
    let cnJSON = """
      {"results":[
        {"bundleId":"com.cn.app","version":"3.0.0","trackId":101,"releaseNotes":"CN notes","currentVersionReleaseDate":"2026-12-01T08:00:00Z"},
        {"bundleId":"com.uptodate.app","version":"1.0.0","trackId":104,"releaseNotes":"Same","currentVersionReleaseDate":"not-iso-date"}
      ]}
      """
    let usJSON = """
      {"results":[
        {"bundleId":"com.us.app","version":"2.5.0","trackId":102,"releaseNotes":"US notes","currentVersionReleaseDate":"2026-11-15T00:00:00Z"}
      ]}
      """
    let cfg = makeCovUpdaterSessionConfig(routes: [
      cnURL: .response(status: 200, headers: [:], body: Data(cnJSON.utf8), chunkSize: 1_024),
      usURL: .response(status: 200, headers: [:], body: Data(usJSON.utf8), chunkSize: 1_024),
    ])
    let service = UpdateCheckService(session: URLSession(configuration: cfg))

    let cnApp = SoftwareItem(
      id: "mas:cn", name: "CNApp", bundleID: "com.cn.app", version: "2.0.0", source: .appStore,
      installPath: "/Applications/CNApp.app", masAppID: 101
    )
    let usApp = SoftwareItem(
      id: "mas:us", name: "USApp", bundleID: "com.us.app", version: "2.0.0", source: .appStore,
      installPath: "/Applications/USApp.app"
    )
    let missApp = SoftwareItem(
      id: "mas:miss", name: "MissApp", bundleID: "com.miss.app", version: "1.0.0",
      source: .appStore,
      installPath: "/Applications/MissApp.app"
    )
    let upToDateApp = SoftwareItem(
      id: "mas:up", name: "UpApp", bundleID: "com.uptodate.app", version: "1.0.0",
      source: .appStore,
      installPath: "/Applications/UpApp.app", masAppID: 104
    )

    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-mas-rules-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }
    let rules = UpdateRulesStore(fileURL: rulesURL)
    rules.setRule(
      UserUpdateRule(
        targetKey: cnApp.stableRuleKey, appName: "CNApp", kind: .ignoreVersion("3.0.0")))

    let noMasEngine = MockOhMyMacEngine(
      items: [cnApp, usApp, missApp, upToDateApp], simulatedDelayMs: 0,
      homebrewInstalled: false, masInstalled: false
    )
    let statusesNoMas = await service.checkUpdates(
      for: [cnApp, usApp, missApp, upToDateApp], engine: noMasEngine, rulesStore: rules
    )
    if case .ignored(let v, .appStore, _) = statusesNoMas[cnApp.id] {
      #expect(v == "3.0.0")
    } else {
      Issue.record("Expected cnApp ignored, got \(String(describing: statusesNoMas[cnApp.id]))")
    }
    if case .updateAvailable(let v, .appStore, _, let date, _, let exec) = statusesNoMas[usApp.id] {
      #expect(v == "2.5.0" && date == "2026-11-15" && exec == .openExternal)
    } else {
      Issue.record("Expected usApp updateAvailable via openExternal")
    }
    if case .unsupported = statusesNoMas[missApp.id] {
      #expect(Bool(true))
    } else {
      Issue.record("Expected missApp unsupported when missing from iTunes and no mas")
    }
    if case .upToDate(let v, .appStore, _, _) = statusesNoMas[upToDateApp.id] {
      #expect(v == "1.0.0")
    } else {
      Issue.record("Expected upToDateApp upToDate")
    }
  }

  /// 验证已安装 mas CLI 时 App Store 渠道的忽略规则拦截与 masUpgrade 计划生成。
  @Test("UpdateCheckService+AppStore plans masUpgrade and honors ignore rules with mas installed")
  func appStoreEvaluationWithMasCLI() async throws {
    let cnURL =
      "https://itunes.apple.com/lookup?bundleId=com.cn.app2,com.us.app2&country=cn&entity=macSoftware"
    let usURL =
      "https://itunes.apple.com/lookup?bundleId=com.cn.app2,com.us.app2&country=us&entity=macSoftware"
    let cfg = makeCovUpdaterSessionConfig(routes: [
      cnURL: .response(
        status: 200, headers: [:], body: Data("{\"results\":[]}".utf8), chunkSize: 128),
      usURL: .response(
        status: 200, headers: [:],
        body: Data(
          "{\"results\":[{\"bundleId\":\"com.us.app2\",\"version\":\"2.5.0\",\"trackId\":102}]}"
            .utf8),
        chunkSize: 128
      ),
    ])
    let service = UpdateCheckService(session: URLSession(configuration: cfg))
    let cnApp = SoftwareItem(
      id: "mas:cn2", name: "CNApp2", bundleID: "com.cn.app2", version: "2.0.0", source: .appStore,
      installPath: "/Applications/CNApp2.app", masAppID: 101
    )
    let usApp = SoftwareItem(
      id: "mas:us2", name: "USApp2", bundleID: "com.us.app2", version: "2.0.0", source: .appStore,
      installPath: "/Applications/USApp2.app"
    )
    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-mas2-rules-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }
    let rules = UpdateRulesStore(fileURL: rulesURL)
    rules.setRule(
      UserUpdateRule(targetKey: cnApp.stableRuleKey, appName: "CNApp2", kind: .ignoreAll))

    let withMasEngine = MockOhMyMacEngine(
      items: [cnApp, usApp], simulatedDelayMs: 0,
      masOutdated: [
        MasOutdatedEntry(
          appID: 101, name: "CNApp2", installedVersion: "2.0.0", latestVersion: "3.0.0")
      ],
      homebrewInstalled: false, masInstalled: true
    )
    let statusesWithMas = await service.checkUpdates(
      for: [cnApp, usApp], engine: withMasEngine, rulesStore: rules
    )
    if case .ignored(_, .appStore, _) = statusesWithMas[cnApp.id] {
      #expect(Bool(true))
    } else {
      Issue.record("Expected CLI outdated cnApp ignored by rule")
    }
    if case .updateAvailable(_, .appStore, _, _, _, .masUpgrade(appID: 102)) = statusesWithMas[
      usApp.id]
    {
      #expect(Bool(true))
    } else {
      Issue.record("Expected usApp to plan masUpgrade when mas installed")
    }
  }

  /// 验证 UpdateCheckService 在系统应用、Homebrew 本地领先/直连回退及无 Brew 只读 Cask 场景下的全路径分支。
  @Test("UpdateCheckService covers system, unknown, localAhead, brew+sparkle, and read-only cask")
  func updateCheckServiceAllChannelBranches() async throws {
    let caskURL = "https://formulae.brew.sh/api/cask.json"
    let sparkleAheadURL = "https://example.test/brew-sparkle/appcast.xml"
    let caskJSON = """
      [{"token":"ignored-indie","name":["IgnoredIndie"],"version":"2.0.0",
        "homepage":"https://ignored.example.com/",
        "artifacts":[{"app":["IgnoredIndie.app"]},{"uninstall":[{"quit":"com.ignored.indie"}]}]}]
      """
    let sparkleAheadXML = """
      <?xml version="1.0" encoding="utf-8"?>
      <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0"><channel>
        <item><sparkle:shortVersionString>5.0.0</sparkle:shortVersionString>
        <enclosure url="https://example.test/brew-sparkle/app-5.zip"/></item>
      </channel></rss>
      """

    let cfg = makeCovUpdaterSessionConfig(routes: [
      caskURL: .response(status: 200, headers: [:], body: Data(caskJSON.utf8), chunkSize: 2_048),
      sparkleAheadURL: .response(
        status: 200, headers: [:], body: Data(sparkleAheadXML.utf8), chunkSize: 1_024),
    ])
    let service = UpdateCheckService(session: URLSession(configuration: cfg))

    let sysApp = SoftwareItem(
      id: "sys:1", name: "Finder", source: .system, installPath: "/System/Finder.app")
    let unknownItem = SoftwareItem(
      id: "unk:1", name: "Unknown", source: .unknown, installPath: "/tmp/u")
    let localAheadCask = SoftwareItem(
      id: "brew:ahead", name: "Ahead", version: "4.0.0", source: .homebrewCask,
      installPath: "/Applications/Ahead.app", brewToken: "ahead"
    )
    let pinnedNoOutdated = SoftwareItem(
      id: "brew:pin", name: "Pinned", version: "1.0.0", source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/pinned", brewToken: "pinned", isPinned: true
    )
    let brewWithSparkle = SoftwareItem(
      id: "brew:sp", name: "BrewSp", version: "4.0.0", source: .homebrewCask,
      installPath: "/Applications/BrewSp.app", brewToken: "brewsp", sparkleFeedURL: sparkleAheadURL
    )
    let ignoredIndie = SoftwareItem(
      id: "ind:ign", name: "IgnoredIndie", bundleID: "com.ignored.indie", version: "1.0.0",
      source: .appBundle, installPath: "/Applications/IgnoredIndie.app"
    )

    let rulesURL = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-uc-rules-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: rulesURL) }
    let rules = UpdateRulesStore(fileURL: rulesURL)
    rules.setRule(
      UserUpdateRule(
        targetKey: ignoredIndie.stableRuleKey, appName: "IgnoredIndie", kind: .ignoreAll))

    let items = [
      sysApp, unknownItem, localAheadCask, pinnedNoOutdated, brewWithSparkle, ignoredIndie,
    ]
    let withBrew = MockOhMyMacEngine(
      items: items, simulatedDelayMs: 0,
      outdated: [
        BrewOutdatedEntry(
          token: "ahead", isCask: true, installedVersions: ["3.0"], currentVersion: "3.5.0")
      ],
      homebrewInstalled: true
    )
    let resBrew = await service.checkUpdates(for: items, engine: withBrew, rulesStore: rules)
    #expect(resBrew[sysApp.id] == .systemManaged)
    #expect(resBrew[unknownItem.id]?.channel == .unsupported)
    if case .upToDate(_, .homebrewCask, let note, _) = resBrew[localAheadCask.id] {
      #expect(note != nil)
    } else {
      Issue.record("Expected localAheadCask upToDate with note")
    }
    #expect(resBrew[pinnedNoOutdated.id]?.isMutedOrPinned == true)
    #expect(resBrew[brewWithSparkle.id]?.latestVersion == "5.0.0")
    #expect(resBrew[ignoredIndie.id]?.isMutedOrPinned == true)
  }

  /// 验证无 Homebrew 环境下独立应用的只读 Cask 外部打开降级、直连最新与不支持回退路径。
  @Test(
    "UpdateCheckService without Homebrew handles read-only cask, up-to-date sparkle, unsupported")
  func updateCheckServiceWithoutHomebrewBranches() async throws {
    let caskURL = "https://formulae.brew.sh/api/cask.json"
    let sparkleSameURL = "https://example.test/same-sparkle2/appcast.xml"
    let caskJSON = """
      [{"token":"readonly-app","name":["ReadOnlyApp"],"version":"3.0.0","desc":"Read-only",
        "homepage":"https://readonly.example.com/",
        "artifacts":[{"app":["ReadOnlyApp.app"]},{"uninstall":[{"quit":"com.readonly.app"}]}]}]
      """
    let sparkleSameXML = """
      <?xml version="1.0" encoding="utf-8"?>
      <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0"><channel>
        <item><sparkle:shortVersionString>1.0.0</sparkle:shortVersionString>
        <enclosure url="https://example.test/same-sparkle2/app-1.zip"/></item>
      </channel></rss>
      """
    let cfg = makeCovUpdaterSessionConfig(routes: [
      caskURL: .response(status: 200, headers: [:], body: Data(caskJSON.utf8), chunkSize: 1_024),
      sparkleSameURL: .response(
        status: 200, headers: [:], body: Data(sparkleSameXML.utf8), chunkSize: 1_024),
    ])
    let service = UpdateCheckService(session: URLSession(configuration: cfg))
    let readOnlyIndie = SoftwareItem(
      id: "ind:ro", name: "ReadOnlyApp", bundleID: "com.readonly.app", version: "2.0.0",
      source: .appBundle, installPath: "/Applications/ReadOnlyApp.app"
    )
    let sameSparkleIndie = SoftwareItem(
      id: "ind:same", name: "SameSp", bundleID: "com.same.sp", version: "1.0.0",
      source: .appBundle, installPath: "/Applications/SameSp.app", sparkleFeedURL: sparkleSameURL
    )
    let lonelyIndie = SoftwareItem(
      id: "ind:none", name: "Lonely", bundleID: "com.lonely.app", version: "1.0.0",
      source: .appBundle, installPath: "/Applications/Lonely.app"
    )
    let items = [readOnlyIndie, sameSparkleIndie, lonelyIndie]
    let noBrew = MockOhMyMacEngine(items: items, simulatedDelayMs: 0, homebrewInstalled: false)
    let resNoBrew = await service.checkUpdates(for: items, engine: noBrew, rulesStore: nil)
    if case .updateAvailable(let v, .caskCatalog, let notes, _, _, .openExternal) = resNoBrew[
      readOnlyIndie.id]
    {
      #expect(v == "3.0.0" && notes?.isEmpty == false)
    } else {
      Issue.record("Expected readOnlyIndie read-only openExternal update")
    }
    if case .upToDate(_, .sparkle, _, _) = resNoBrew[sameSparkleIndie.id] {
      #expect(Bool(true))
    } else {
      Issue.record("Expected sameSparkleIndie upToDate")
    }
    if case .unsupported = resNoBrew[lonelyIndie.id] {
      #expect(Bool(true))
    } else {
      Issue.record("Expected lonelyIndie unsupported")
    }
  }

  /// 验证 Sparkle Appcast XML 解析器与公开 Cask 目录解析器覆盖复杂边界与异常格式。
  @Test("Appcast XML parser and PublicCaskCatalog parser handle edge versions, HTML, and artifacts")
  func appcastAndCaskCatalogDeepEdgeCases() throws {
    #expect(
      UpdateCheckService.SparkleXMLParser.parseLatestRelease(from: Data("<not-xml".utf8)) == nil)

    let xml = """
      <?xml version="1.0" encoding="utf-8"?>
      <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0"><channel>
        <item>
          <pubDate>Mon, 01 Dec 2026 00:00:00 +0000</pubDate>
          <sparkle:releaseNotesLink>http://insecure.example.com/notes</sparkle:releaseNotesLink>
          <sparkle:minimumSystemVersion>99.0</sparkle:minimumSystemVersion>
          <enclosure url="https://example.test/too-new.zip" sparkle:shortVersionString="9.0.0" sparkle:version="900"/>
        </item>
        <item>
          <sparkle:channel>beta</sparkle:channel>
          <description><![CDATA[<h1>H1</h1><h2>H2</h2><h4>H4</h4><em>Em</em><br/><hr/>&lt;&gt;&quot;&#39;&apos;&nbsp;]]></description>
          <enclosure url="https://example.test/b1.zip" sparkle:shortVersionString="2.0.0" sparkle:version="200"/>
        </item>
        <item>
          <sparkle:channel>beta</sparkle:channel>
          <enclosure url="https://example.test/b2.zip" sparkle:shortVersionString="2.0.0" sparkle:version="205"/>
        </item>
      </channel></rss>
      """
    let parsed = try #require(
      UpdateCheckService.SparkleXMLParser.parseLatestRelease(
        from: Data(xml.utf8), hostOSVersion: "15.0.0", allowPrereleaseChannels: true
      )
    )
    #expect(parsed.buildVersion == "205")

    let htmlConverted = UpdateCheckService.SparkleXMLParser.convertHTMLToMarkdown(
      "<h1>Title</h1><h2>Sub</h2><h4>Small</h4><em>Italic</em><br/><hr/>&lt;a&gt;&quot;&#39;&apos;&nbsp;"
    )
    #expect(htmlConverted.contains("# Title"))
    #expect(htmlConverted.contains("## Sub"))
    #expect(htmlConverted.contains("*Italic*"))
    #expect(htmlConverted.contains("---"))
    #expect(UpdateCheckService.SparkleXMLParser.convertHTMLToMarkdown("").isEmpty)

    let deltaRelease = UpdateCheckService.SparkleRelease(
      shortVersion: "2.0.0", buildVersion: "210", pubDate: nil, releaseNotes: nil,
      releaseNotesURL: URL(string: "https://example.test/notes"),
      downloadURL: URL(string: "https://example.test/app.delta"),
      edSignature: nil, expectedLength: nil, minimumSystemVersion: nil, channel: nil
    )
    let deltaStatus = UpdateCheckService.makeSparkleUpdateStatus(deltaRelease)
    #expect(deltaStatus.executionPlan == .openExternal)
    #expect(
      !UpdateCheckService.isSupportedSparkleDownloadURL(
        try #require(URL(string: "ftp://example.test/a.zip"))))

    let buildItem = SoftwareItem(
      id: "b1", name: "App", version: "2.0.0", bundleVersion: "200", source: .appBundle,
      installPath: "/Applications/App.app"
    )
    #expect(UpdateCheckService.isSparkleReleaseNewer(deltaRelease, than: buildItem))
    let olderRelease = UpdateCheckService.SparkleRelease(
      shortVersion: "1.0.0", buildVersion: "100", pubDate: nil, releaseNotes: nil,
      releaseNotesURL: nil, downloadURL: nil, edSignature: nil, expectedLength: nil,
      minimumSystemVersion: nil, channel: nil
    )
    #expect(!UpdateCheckService.isSparkleReleaseNewer(olderRelease, than: buildItem))
    let buildOnlyRelease = UpdateCheckService.SparkleRelease(
      shortVersion: nil, buildVersion: "300", pubDate: nil, releaseNotes: nil,
      releaseNotesURL: nil, downloadURL: nil, edSignature: nil, expectedLength: nil,
      minimumSystemVersion: nil, channel: nil
    )
    let noShortItem = SoftwareItem(
      id: "b2", name: "App", version: nil, bundleVersion: "200", source: .appBundle,
      installPath: "/Applications/App.app"
    )
    #expect(UpdateCheckService.isSparkleReleaseNewer(buildOnlyRelease, than: noShortItem))
  }

  /// 验证公开 Cask 目录 JSON 解析器的停用/最新跳过、重命名产物、特权识别与无 BundleID 匹配。
  @Test("PublicCaskCatalog parser handles renamed apps, pkg admin flags, zap tokens, and matching")
  func publicCaskCatalogDeepEdgeCases() throws {
    let complexCatalogJSON = """
      [
        {"token":"dep","name":["Dep"],"version":"1.0","deprecated":true,"artifacts":[{"app":["Dep.app"]}]},
        {"token":"lat","name":["Lat"],"version":"latest","artifacts":[{"app":["Lat.app"]}]},
        {
          "token":"pro-tool-beta","name":["ProTool Beta"],"version":"3.0.0,301",
          "homepage":"https://protool.example.com",
          "artifacts":[
            {"app":[["OldName.app",{"target":"ProTool.app"}]]},
            {"pkg":["Installer.pkg"]},
            {"uninstall":[{"pkgutil":"com.protool.*","quit":["com.protool.beta"],"delete":["/Library/ProTool"]}]},
            {"zap":[{"trash":["~/Library/Preferences/com.protool.beta.plist"]}]}
          ]
        },
        {
          "token":"no-bid-app","name":["NoBidApp"],"version":"1.2.0",
          "artifacts":[{"app":[["NoBidApp.app"]]}]
        }
      ]
      """
    let parsedCatalog = UpdateCheckService.parsePublicCaskCatalogJSON(Data(complexCatalogJSON.utf8))
    #expect(parsedCatalog["dep.app"] == nil && parsedCatalog["lat.app"] == nil)
    let proRec = try #require(parsedCatalog["protool.app"]?.first)
    #expect(proRec.requiresAdmin)
    #expect(proRec.isPrereleaseOrVersionedToken)
    #expect(proRec.extraVersionComponents == ["301"])

    let betaItem = SoftwareItem(
      id: "a:beta", name: "ProTool Beta", bundleID: "com.protool.beta", version: "2.0.0",
      source: .appBundle, installPath: "/Applications/ProTool.app"
    )
    #expect(
      UpdateCheckService.selectVerifiedCask(
        for: betaItem, candidates: parsedCatalog["protool.app"] ?? []
      )?.token == "pro-tool-beta"
    )

    let noBidItem = SoftwareItem(
      id: "a:nobid", name: "NoBidApp", bundleID: nil, version: "1.0.0",
      source: .appBundle, installPath: "/Applications/NoBidApp.app"
    )
    #expect(
      UpdateCheckService.selectVerifiedCask(
        for: noBidItem, candidates: parsedCatalog["nobidapp.app"] ?? []
      )?.token == "no-bid-app"
    )

    let latestRecord = UpdateCheckService.PublicCaskRecord(
      token: "foo", names: ["Foo"], version: "latest"
    )
    #expect(latestRecord.cleanVersion.isEmpty)
    #expect(UpdateCheckService.parsePublicCaskCatalogJSON(Data("not-json".utf8)).isEmpty)
  }
}
