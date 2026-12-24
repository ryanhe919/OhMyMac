// 提供模拟核心引擎所需的示例软件清单、过期包与存储分析测试夹具
import Foundation

extension MockOhMyMacEngine {
  public static let defaultHealth = CoreHealthInfo(  // 默认模拟核心引擎健康状态
    engineVersion: "0.1.0",
    rustTarget: "aarch64-macos",
    hostArch: "aarch64",
    registeredProviders: ["app_bundle", "homebrew"],
    uptimeMs: 1_240
  )

  public static let sampleBrewOutdated: [BrewOutdatedEntry] = [  // 示例过期 Homebrew 软件包清单
    BrewOutdatedEntry(
      token: "raycast",
      isCask: true,
      installedVersions: ["1.95.0"],
      currentVersion: "1.98.2",
      installedOnRequest: true
    ),
    BrewOutdatedEntry(
      token: "ripgrep",
      isCask: false,
      installedVersions: ["14.1.1"],
      currentVersion: "14.2.0",
      installedOnRequest: true
    ),
  ]

  public static let sampleItems: [SoftwareItem] = [  // 示例已安装软件清单数据
    SoftwareItem(
      id: "app:/Applications/Surge.app",
      name: "Surge",
      bundleID: "com.nssurge.surge-mac",
      version: "5.11.0",
      source: .appBundle,
      installPath: "/Applications/Surge.app",
      architecture: .appleSilicon,
      diskBytes: 68_400_000,
      isProtected: false,
      sparkleFeedURL: "https://sgupd.com/latest/appcast-signed.xml",
      lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 3600 * 12),
      codeSignStatus: .signedValid,
      signingTeamID: "3377234567",
      notarizationStatus: .notarized
    ),
    SoftwareItem(
      id: "app:/Applications/Xcode.app",
      name: "Xcode",
      bundleID: "com.apple.dt.Xcode",
      version: "27.3",
      source: .appStore,
      installPath: "/Applications/Xcode.app",
      architecture: .universal,
      diskBytes: 12_800_000_000,
      isProtected: false,
      lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 3600 * 48),
      codeSignStatus: .signedValid,
      notarizationStatus: .notarized
    ),
    SoftwareItem(
      id: "app:/Applications/Raycast.app",
      name: "Raycast",
      bundleID: "com.raycast.macos",
      version: "1.95.0",
      source: .homebrewCask,
      installPath: "/Applications/Raycast.app",
      architecture: .appleSilicon,
      diskBytes: 185_000_000,
      isProtected: false,
      brewToken: "raycast",
      installedOnRequest: true,
      lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 3600 * 6),
      codeSignStatus: .signedValid,
      signingTeamID: "SY64MV22J9",
      notarizationStatus: .notarized
    ),
    SoftwareItem(
      id: "brew:formula:ripgrep",
      name: "ripgrep",
      version: "14.1.1",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/ripgrep",
      architecture: .appleSilicon,
      diskBytes: 6_200_000,
      isProtected: false,
      brewToken: "ripgrep",
      installedOnRequest: true
    ),
    SoftwareItem(
      id: "brew:formula:just",
      name: "just",
      version: "1.60.0",
      source: .homebrewFormula,
      installPath: "/opt/homebrew/Cellar/just",
      architecture: .appleSilicon,
      diskBytes: 5_900_000,
      isProtected: false,
      brewToken: "just",
      installedOnRequest: true
    ),
    SoftwareItem(
      id: "app:/System/Applications/Safari.app",
      name: "Safari",
      bundleID: "com.apple.Safari",
      version: "19.4",
      source: .system,
      installPath: "/System/Applications/Safari.app",
      architecture: .appleSilicon,
      diskBytes: 42_000_000,
      isProtected: true,
      codeSignStatus: .signedValid,
      notarizationStatus: .systemBuiltIn
    ),
  ]

  public static let securityAndLegacyFixtureItems: [SoftwareItem] = [  // 安全风险与遗留应用夹具
    SoftwareItem(
      id: "app:/Applications/UnsignedTool.app",
      name: "UnsignedTool",
      bundleID: "com.example.unsignedtool",
      version: "0.9.1",
      source: .appBundle,
      installPath: "/Applications/UnsignedTool.app",
      architecture: .appleSilicon,
      diskBytes: 24_000_000,
      lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 35 * 24 * 3_600),
      codeSignStatus: .unsigned,
      notarizationStatus: .notNotarized
    ),
    SoftwareItem(
      id: "app:/Applications/TamperedSuite.app",
      name: "TamperedSuite",
      bundleID: "com.example.tamperedsuite",
      version: "2.4.0",
      source: .appBundle,
      installPath: "/Applications/TamperedSuite.app",
      architecture: .universal,
      diskBytes: 156_000_000,
      lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 10 * 24 * 3_600),
      codeSignStatus: .brokenSignature,
      signingTeamID: "BROKEN1234",
      notarizationStatus: .notNotarized
    ),
    SoftwareItem(
      id: "app:/Applications/UnnotarizedHelper.app",
      name: "UnnotarizedHelper",
      bundleID: "com.example.unnotarized",
      version: "1.3.0",
      source: .homebrewCask,
      installPath: "/Applications/UnnotarizedHelper.app",
      architecture: .intel,
      diskBytes: 92_000_000,
      brewToken: "unnotarized-helper",
      lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 100 * 24 * 3_600),
      codeSignStatus: .signedValid,
      signingTeamID: "DEV9988776",
      notarizationStatus: .notNotarized
    ),
    SoftwareItem(
      id: "app:/Applications/Classic32Bit.app",
      name: "Classic32Bit",
      bundleID: "com.example.classic32",
      version: "3.0.2",
      source: .appBundle,
      installPath: "/Applications/Classic32Bit.app",
      architecture: .intel,
      diskBytes: 64_000_000,
      lastUsedEpoch: UInt64(Date().timeIntervalSince1970 - 200 * 24 * 3_600),
      codeSignStatus: .adHoc,
      notarizationStatus: .notNotarized,
      isLegacy32Bit: true
    ),
  ]

  public static let longNameItems: [SoftwareItem] = [  // 超长名称布局压测软件清单数据
    SoftwareItem(
      id: "app:long-1",
      name:
        "Super Ultra Hyper Long Enterprise Productivity & Cloud Synchronization Suite Pro Max 2026 超长中文软件名称测试确保不会挤压右侧标签或导致窗口抖动",
      bundleID:
        "com.very-long-organization-subdomain.enterprise.productivity.suite.macos.universal.client.helper",
      version: "2026.12.23-beta.1029384+build.abcdef1234567890",
      source: .appBundle,
      installPath:
        "/Users/heyufan/Applications/Very Deeply Nested Organization Folder/Subfolder With Spaces/Another Level/SuperLongApplicationBundleNameWithManyWords.app",
      architecture: .universal,
      diskBytes: 48_920_000_000,
      isProtected: false
    ),
    SoftwareItem(
      id: "brew:cask:long-2",
      name: "jetbrains-toolbox-enterprise-edition-with-extended-plugin-marketplace-preview-channel",
      bundleID: "com.jetbrains.toolbox.enterprise.extended.preview.channel.macos",
      version: "2.9.4.55123-nightly-20261223",
      source: .homebrewCask,
      installPath:
        "/opt/homebrew/Caskroom/jetbrains-toolbox-enterprise-edition-with-extended-plugin-marketplace-preview-channel/2.9.4.55123",
      architecture: .appleSilicon,
      diskBytes: 912_400_000,
      isProtected: false,
      brewToken: "jetbrains-toolbox-enterprise"
    ),
    SoftwareItem(
      id: "brew:formula:long-3",
      name: "postgresql@18-with-pgvector-and-timescaledb-custom-tap-formula",
      version: "18.2.0_revision_99",
      source: .homebrewFormula,
      installPath:
        "/opt/homebrew/Cellar/postgresql@18-with-pgvector-and-timescaledb-custom-tap-formula/18.2.0_revision_99",
      architecture: .appleSilicon,
      diskBytes: 245_000_000,
      isProtected: false,
      brewToken: "postgresql@18",
      installedOnRequest: true
    ),
    SoftwareItem(
      id: "app:long-4",
      name: "极长中文应用程序名称测试工具箱（苹果芯片原生高速引擎专业旗舰版 2026 冬季更新）",
      bundleID: "cn.ohmymac.test.super-long-cjk-application-identifier.desktop",
      version: "9.99.999-rc.12",
      source: .appStore,
      installPath: "/Applications/极长中文应用程序名称测试工具箱（苹果芯片原生高速引擎专业旗舰版 2026 冬季更新）.app",
      architecture: .appleSilicon,
      diskBytes: 1_420_000_000,
      isProtected: true
    ),
  ]

  /// 构造单应用存储分析用的模拟关联产物列表
  static func makeSampleAppArtifacts(
    appID: String,
    item: SoftwareItem,
    binaryBytes: UInt64,
    home: String
  ) -> [AssociatedArtifact] {
    let bid = item.bundleID ?? "com.example.\(item.name.lowercased())"
    return [
      AssociatedArtifact(
        id: "cache:\(appID)",
        path: "\(home)/Library/Caches/\(bid)",
        displayName: bid,
        sizeBytes: 612_000_000,
        confidence: .exact,
        category: .cache,
        reason: "精确匹配 Bundle ID (\(bid))",
        safeToClean: true
      ),
      AssociatedArtifact(
        id: "http:\(appID)",
        path: "\(home)/Library/HTTPStorages/\(bid)",
        displayName: "\(bid) HTTPStorages",
        sizeBytes: 146_000_000,
        confidence: .exact,
        category: .cache,
        reason: "精确匹配 Bundle ID (\(bid))",
        safeToClean: true
      ),
      AssociatedArtifact(
        id: "logs:\(appID)",
        path: "\(home)/Library/Logs/\(item.name)",
        displayName: "\(item.name) Logs",
        sizeBytes: 82_000_000,
        confidence: .exact,
        category: .logs,
        reason: "精确匹配应用日志目录",
        safeToClean: true
      ),
      AssociatedArtifact(
        id: "group:\(appID)",
        path: "\(home)/Library/Group Containers/group.\(bid)",
        displayName: "group.\(bid)",
        sizeBytes: 1_310_000_000,
        confidence: .exact,
        category: .groupContainer,
        reason: "精确匹配共享容器"
      ),
      AssociatedArtifact(
        id: "support:\(appID)",
        path: "\(home)/Library/Application Support/\(item.name)",
        displayName: "\(item.name) Support",
        sizeBytes: 168_000_000,
        confidence: .exact,
        category: .userData,
        reason: "Homebrew Cask 官方 zap 关联清单"
      ),
      AssociatedArtifact(
        id: "agent:\(appID)",
        path: "\(home)/Library/LaunchAgents/\(bid).helper.plist",
        displayName: "\(bid).helper.plist",
        sizeBytes: 12_000,
        confidence: .exact,
        category: .launchAgent,
        reason: "精确匹配启动项"
      ),
      AssociatedArtifact(
        id: "heuristic:\(appID)",
        path: "\(home)/Library/Application Support/\(item.name) Archive",
        displayName: "\(item.name) Archive",
        sizeBytes: 18_400_000,
        confidence: .heuristic,
        category: .userData,
        reason: "按应用名称启发式匹配（请人工确认）"
      ),
      AssociatedArtifact(
        id: "binary:\(appID)",
        path: item.installPath,
        displayName: URL(fileURLWithPath: item.installPath).lastPathComponent,
        sizeBytes: binaryBytes,
        confidence: .exact,
        category: .appBinary,
        reason: "应用本体安装路径",
        isProtected: item.isProtected
      ),
    ]
  }

  /// 构造全局空间扫描用的模拟应用缓存汇总列表
  static func makeSampleAppCacheSummaries(home: String) -> [AppCacheSummary] {
    [
      AppCacheSummary(
        appID: "app:/Applications/Xcode.app",
        appName: "Xcode",
        source: .appStore,
        installPath: "/Applications/Xcode.app",
        isProtected: false,
        cacheBytes: 1_800_000_000,
        artifactCount: 3,
        categoriesSummary: "应用缓存 · 运行日志",
        artifacts: [
          AssociatedArtifact(
            id: "c-xcode",
            path: "\(home)/Library/Caches/com.apple.dt.Xcode",
            displayName: "com.apple.dt.Xcode",
            sizeBytes: 1_800_000_000,
            confidence: .exact,
            category: .cache,
            reason: "精确匹配 Bundle ID",
            safeToClean: true
          )
        ]
      ),
      AppCacheSummary(
        appID: "app:/Applications/Surge.app",
        appName: "Surge",
        source: .appBundle,
        installPath: "/Applications/Surge.app",
        isProtected: false,
        cacheBytes: 640_000_000,
        artifactCount: 2,
        categoriesSummary: "应用缓存 · HTTPStorages",
        artifacts: [
          AssociatedArtifact(
            id: "c-surge",
            path: "\(home)/Library/Caches/com.nssurge.surge-mac",
            displayName: "com.nssurge.surge-mac",
            sizeBytes: 640_000_000,
            confidence: .exact,
            category: .cache,
            reason: "精确匹配 Bundle ID",
            safeToClean: true
          )
        ]
      ),
      AppCacheSummary(
        appID: "app:/System/Applications/Safari.app",
        appName: "Safari",
        source: .system,
        installPath: "/System/Applications/Safari.app",
        isProtected: true,
        cacheBytes: 360_000_000,
        artifactCount: 1,
        categoriesSummary: "仅清理用户缓存（系统本体受保护）",
        artifacts: [
          AssociatedArtifact(
            id: "c-safari",
            path: "\(home)/Library/Caches/com.apple.Safari",
            displayName: "com.apple.Safari",
            sizeBytes: 360_000_000,
            confidence: .exact,
            category: .cache,
            reason: "精确匹配 Bundle ID",
            safeToClean: true
          )
        ]
      ),
    ]
  }

  /// 构造全局空间扫描用的模拟快捷清理条目列表
  static func makeSampleQuickCleanItems(home: String) -> [AssociatedArtifact] {
    [
      AssociatedArtifact(
        id: "q-orca",
        path: "\(home)/Library/Caches/orca-updater",
        displayName: "orca-updater",
        sizeBytes: 677_500_000,
        confidence: .exact,
        category: .shipItUpdater,
        reason: "Electron 更新暂存包，清理不影响应用数据",
        safeToClean: true
      ),
      AssociatedArtifact(
        id: "q-brew",
        path: "\(home)/Library/Caches/Homebrew",
        displayName: "Homebrew",
        sizeBytes: 184_000_000,
        confidence: .exact,
        category: .homebrewCache,
        reason: "Homebrew 下载缓存与旧安装包",
        safeToClean: true
      ),
    ]
  }

  /// 构造全局空间扫描用的模拟孤立残留分组列表
  static func makeSampleOrphanGroups(home: String) -> [OrphanLeftoverGroup] {
    [
      OrphanLeftoverGroup(
        id: "orphan-slack",
        inferredName: "Slack",
        bundleID: "com.tinyspeck.slackmacgap",
        confidence: .exact,
        totalBytes: 684_000_000,
        artifacts: [
          AssociatedArtifact(
            id: "o-slack-1",
            path: "\(home)/Library/Application Support/com.tinyspeck.slackmacgap",
            displayName: "com.tinyspeck.slackmacgap",
            sizeBytes: 684_000_000,
            confidence: .exact,
            category: .userData,
            reason: "未在本机已安装应用中找到对应 Bundle ID"
          )
        ]
      ),
      OrphanLeftoverGroup(
        id: "orphan-figma",
        inferredName: "Figma",
        bundleID: "com.figma.Desktop",
        confidence: .exact,
        totalBytes: 312_000_000,
        artifacts: [
          AssociatedArtifact(
            id: "o-figma-1",
            path: "\(home)/Library/Caches/com.figma.Desktop",
            displayName: "com.figma.Desktop",
            sizeBytes: 312_000_000,
            confidence: .exact,
            category: .cache,
            reason: "未在本机已安装应用中找到对应 Bundle ID",
            safeToClean: true
          )
        ]
      ),
    ]
  }
}
