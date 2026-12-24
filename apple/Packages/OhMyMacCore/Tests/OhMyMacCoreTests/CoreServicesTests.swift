// 验证更新规则存储、权限数据库只读巡检、清单导出恢复与宿主命令安全校验。

import Foundation
import SQLite3
import Testing

@testable import OhMyMacCore

/// 覆盖规则存储、权限巡检、清单同步及宿主安全工具的测试套件。
@Suite("Update Rules, TCC, Manifest & Host Services")
struct CoreServicesTests {
  /// 验证更新忽略规则持久化、跨版本自动解除与缓存自动清理开关保存。
  @Test(
    "UpdateRulesStore persists version ignore, auto-resets on newer versions, and persists auto-clean flag"
  )
  func updateRulesStorePersistenceAndVersionFiltering() throws {
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-rules-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let fileURL = tmpDir.appendingPathComponent("rules.json")

    let store = UpdateRulesStore(fileURL: fileURL)
    #expect(store.autoCleanBrewCacheAfterUpgrade == false)
    store.autoCleanBrewCacheAfterUpgrade = true
    store.setRule(
      UserUpdateRule(targetKey: "brew:formula:tmux", appName: "tmux", kind: .ignoreVersion("3.8a")))
    store.setRule(
      UserUpdateRule(targetKey: "bundle:com.example.foo", appName: "Foo", kind: .ignoreAll))

    let reloaded = UpdateRulesStore(fileURL: fileURL)
    #expect(reloaded.autoCleanBrewCacheAfterUpgrade == true)
    #expect(reloaded.matchesIgnoreRule(for: "brew:formula:tmux", latestVersion: "3.8a") != nil)
    #expect(reloaded.matchesIgnoreRule(for: "brew:formula:tmux", latestVersion: "3.9") == nil)
    #expect(reloaded.matchesIgnoreRule(for: "bundle:com.example.foo", latestVersion: "99.0") != nil)

    reloaded.removeRule(for: "brew:formula:tmux")
    #expect(UpdateRulesStore(fileURL: fileURL).rule(for: "brew:formula:tmux") == nil)
  }

  /// 验证权限巡检服务以只读方式解析访问控制数据库并映射已知服务名。
  @Test("TccPermissionInspector reads SQLite access table read-only and maps known services")
  func tccPermissionInspectorReadsFixtureDatabase() async throws {
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-tcc-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let dbPath = tmpDir.appendingPathComponent("TCC.db").path
    var db: OpaquePointer?
    #expect(sqlite3_open(dbPath, &db) == SQLITE_OK)
    let setupSQL = """
      CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, auth_value INTEGER NOT NULL);
      INSERT INTO access VALUES ('kTCCServiceScreenCapture', 'dev.ohmymac.sample', 2);
      INSERT INTO access VALUES ('kTCCServiceCamera', 'dev.ohmymac.sample', 0);
      INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.other.app', 2);
      """
    #expect(sqlite3_exec(db, setupSQL, nil, nil, nil) == SQLITE_OK)
    sqlite3_close(db)

    let result = await TccPermissionInspector.inspect(
      bundleID: "dev.ohmymac.sample",
      userDBPath: dbPath,
      systemDBPath: tmpDir.appendingPathComponent("missing-sys.db").path
    )
    #expect(!result.userDBRestricted)
    #expect(result.permissions.count == 2)
    #expect(result.permissions.first?.service == "kTCCServiceScreenCapture")
    #expect(result.permissions.first?.allowed == true)
    #expect(result.permissions.first?.tccutilServiceName == "ScreenCapture")
    #expect(result.permissions.last?.service == "kTCCServiceCamera")
    #expect(result.permissions.last?.allowed == false)
  }

  /// 验证软件清单的序列化导出、脚本渲染与跨机恢复差异计算准确性。
  @Test("ManifestService exports JSON + Brewfile and computes accurate restore diffs")
  func manifestExportAndRestoreDiff() throws {
    let items: [SoftwareItem] = [
      SoftwareItem(
        id: "f1", name: "ripgrep", version: "14.1.0", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/ripgrep", brewToken: "ripgrep", brewTap: "homebrew/core",
        installedOnRequest: true, isPinned: true),
      SoftwareItem(
        id: "f2", name: "libomp", version: "19.0", source: .homebrewFormula,
        installPath: "/opt/homebrew/Cellar/libomp", brewToken: "libomp", installedOnRequest: false),
      SoftwareItem(
        id: "c1", name: "Docker", bundleID: "com.docker.docker", version: "4.40.0",
        source: .homebrewCask, installPath: "/Applications/Docker.app", brewToken: "docker",
        brewTap: "homebrew/cask"),
      SoftwareItem(
        id: "m1", name: "Xcode", bundleID: "com.apple.dt.Xcode", version: "16.2", source: .appStore,
        installPath: "/Applications/Xcode.app", masAppID: 497_799_835),
      SoftwareItem(
        id: "i1", name: "Notion", bundleID: "notion.id", version: "4.1.0", source: .appBundle,
        installPath: "/Applications/Notion.app"),
      SoftwareItem(
        id: "i2", name: "CustomTool", bundleID: "com.custom.tool", version: "1.0",
        source: .appBundle, installPath: "/Applications/CustomTool.app"),
    ]
    let statuses: [SoftwareItem.ID: SoftwareUpdateStatus] = [
      "i1": .upToDate(latestVersion: "4.1.0", channel: .caskCatalog, adoptableCaskToken: "notion")
    ]

    let manifest = ManifestService.exportManifest(from: items, updateStatuses: statuses)
    #expect(manifest.formulae.map(\.token) == ["ripgrep"])
    #expect(manifest.casks.map(\.token) == ["docker"])
    #expect(manifest.masApps.first?.appID == 497_799_835)
    #expect(
      manifest.independentApps.first(where: { $0.name == "Notion" })?.suggestedBrewCask == "notion")

    let data = try ManifestService.encodeJSON(manifest)
    let decoded = try ManifestService.decodeJSON(data)
    #expect(decoded.formulae == manifest.formulae)

    let brewfile = ManifestService.renderBrewfile(manifest)
    #expect(brewfile.contains("brew \"ripgrep\""))
    #expect(brewfile.contains("cask \"docker\""))
    #expect(brewfile.contains("cask \"notion\""))
    #expect(brewfile.contains("mas \"Xcode\", id: 497799835"))

    let plan = ManifestService.planRestore(
      manifest: decoded,
      installedItems: [items[2]],
      hasHomebrew: true,
      hasMas: true
    )
    #expect(plan.alreadyInstalled.map(\.name) == ["Docker"])
    #expect(plan.installableMissing.count == 3)
    #expect(plan.manualOnly.map(\.name) == ["CustomTool"])
  }

  /// 验证软件包标识白名单校验与预览命令行参数转义能阻断命令注入。
  @Test("MacOSHostServices token validation and shell preview quoting block injection")
  func brewTokenValidationAndShellQuoting() {
    #expect(MacOSHostServices.isValidBrewToken("ripgrep"))
    #expect(MacOSHostServices.isValidBrewToken("homebrew/cask/iterm2"))
    #expect(!MacOSHostServices.isValidBrewToken("../evil"))
    #expect(!MacOSHostServices.isValidBrewToken("/tmp/evil.rb"))
    #expect(!MacOSHostServices.isValidBrewToken("foo;rm -rf /"))
    #expect(!MacOSHostServices.isValidBrewToken("$(touch /tmp/pwn)"))
    let preview = MacOSHostServices.formatBrewCommandPreview(
      token: "visual-studio-code",
      isCask: true,
      isAdoptCask: true,
      forceOverwrite: false,
      appdir: "/Users/test/My Apps"
    )
    #expect(preview.contains("--adopt"))
    #expect(preview.contains("'--appdir=/Users/test/My Apps'"))
  }
}
