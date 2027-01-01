// 补充覆盖 Sparkle 解包与签名校验分支、AppUpdateManager 状态分支与自更新安装器验证边界。

import CryptoKit
import Foundation
import Testing

@testable import OhMyMacCore

/// 补充覆盖更新器剩余关键分支的高精度测试套件。
@Suite("Coverage: Updater Polish Branches", .serialized)
struct CoreCovUpdaterPolishTests {
  /// 验证 Sparkle 解包器处理 ZIP 内嵌 pkg、DMG 内嵌 pkg、空 DMG 与损坏压缩包的全部路径。
  @Test("SparkleUpdaterService+Archive handles zip/dmg with pkg, empty dmg, and corrupt archives")
  func sparkleArchivePkgAndCorruptBranches() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-sp-arc2-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let service = SparkleUpdaterService()

    let pkgSrcDir = sandbox.appendingPathComponent("PkgSrc", isDirectory: true)
    try FileManager.default.createDirectory(at: pkgSrcDir, withIntermediateDirectories: true)
    try Data("pkg-bytes".utf8).write(to: pkgSrcDir.appendingPathComponent("Tool.pkg"))

    let zipWithPkg = sandbox.appendingPathComponent("ToolPkg.zip")
    #expect(
      SparkleUpdaterService.runProcess(
        "/usr/bin/ditto", arguments: ["-c", "-k", pkgSrcDir.path, zipWithPkg.path]
      ).exitCode == 0
    )
    let zipPkgPayload = try await service.extractArchive(
      SparkleUpdaterService.ArchiveExtractionRequest(
        archiveURL: zipWithPkg,
        extractDir: try Self.makeDir(sandbox, "ex-zpkg"),
        mountRoot: try Self.makeDir(sandbox, "mnt-zpkg"),
        operationID: "op-zpkg",
        preferredAppFilename: "Tool.app",
        expectedBundleID: nil,
        skipDMGVerify: false
      )
    )
    if case .pkgInstaller(let url) = zipPkgPayload {
      #expect(url.lastPathComponent == "Tool.pkg")
    } else {
      Issue.record("Expected pkgInstaller from zip")
    }

    let dmgWithPkg = sandbox.appendingPathComponent("ToolPkg.dmg")
    #expect(
      SparkleUpdaterService.runProcess(
        "/usr/bin/hdiutil",
        arguments: [
          "create", "-volname", "ToolPkg", "-srcfolder", pkgSrcDir.path, "-ov", "-format", "UDZO",
          dmgWithPkg.path,
        ]
      ).exitCode == 0
    )
    let dmgPkgPayload = try await service.extractArchive(
      SparkleUpdaterService.ArchiveExtractionRequest(
        archiveURL: dmgWithPkg,
        extractDir: try Self.makeDir(sandbox, "ex-dpkg"),
        mountRoot: try Self.makeDir(sandbox, "mnt-dpkg"),
        operationID: "op-dpkg",
        preferredAppFilename: "Tool.app",
        expectedBundleID: nil,
        skipDMGVerify: true
      )
    )
    if case .pkgInstaller(let url) = dmgPkgPayload {
      #expect(url.lastPathComponent == "Tool.pkg")
    } else {
      Issue.record("Expected pkgInstaller from DMG")
    }

    let emptyDir = try Self.makeDir(sandbox, "EmptySrc")
    try Data("readme".utf8).write(to: emptyDir.appendingPathComponent("README.txt"))
    let emptyDMG = sandbox.appendingPathComponent("Empty.dmg")
    _ = SparkleUpdaterService.runProcess(
      "/usr/bin/hdiutil",
      arguments: [
        "create", "-volname", "EmptyDMG", "-srcfolder", emptyDir.path, "-ov", "-format", "UDZO",
        emptyDMG.path,
      ]
    )

    let corruptZip = sandbox.appendingPathComponent("Corrupt.zip")
    let corruptTar = sandbox.appendingPathComponent("Corrupt.tar.gz")
    let corruptDMG = sandbox.appendingPathComponent("Corrupt.dmg")
    for url in [corruptZip, corruptTar, corruptDMG] {
      try Data("corrupt-bytes".utf8).write(to: url)
    }

    for (idx, badURL) in [emptyDMG, corruptZip, corruptTar, corruptDMG].enumerated() {
      await #expect(throws: Error.self) {
        _ = try await service.extractArchive(
          SparkleUpdaterService.ArchiveExtractionRequest(
            archiveURL: badURL,
            extractDir: try Self.makeDir(sandbox, "ex-bad-\(idx)"),
            mountRoot: try Self.makeDir(sandbox, "mnt-bad-\(idx)"),
            operationID: "op-bad-\(idx)",
            preferredAppFilename: "A.app",
            expectedBundleID: nil,
            skipDMGVerify: true
          )
        )
      }
    }
  }

  /// 验证 Sparkle 对已签名旧应用的签名验证、逃逸符号链接拦截、无 Ed25519 拦截及只读父目录保护。
  @Test("SparkleUpdaterService+Install checks signed app verification, symlinks, and read-only dir")
  func sparkleInstallSignedAppAndWritePermissionGuards() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-sp-sig-\(UUID().uuidString)", isDirectory: true)
    let writableDir = try Self.makeDir(sandbox, "Apps")
    defer {
      try? FileManager.default.setAttributes(
        [.posixPermissions: 0o755], ofItemAtPath: writableDir.path)
      try? FileManager.default.removeItem(at: sandbox)
    }

    let targetApp = writableDir.appendingPathComponent("SignedDemo.app", isDirectory: true)
    try AppUpdateTests.createSignedTestApp(
      at: targetApp, bundleID: "dev.ohmymac.signeddemo", version: "1.0.0", marker: "v1",
      signAdHoc: true
    )

    let privateKey = Curve25519.Signing.PrivateKey()
    let pubKeyB64 = privateKey.publicKey.rawRepresentation.base64EncodedString()
    let engine = MockOhMyMacEngine(items: [], simulatedDelayMs: 0)

    let unsignedNewZip = try Self.makeSignedZip(
      sandbox: sandbox, version: "2.0.0", signAdHoc: false, addEscapeSymlink: false,
      zipName: "unsigned-new.zip"
    )
    let escapeZip = try Self.makeSignedZip(
      sandbox: sandbox, version: "2.0.0", signAdHoc: true, addEscapeSymlink: true,
      zipName: "escape-new.zip"
    )
    let goodNewZip = try Self.makeSignedZip(
      sandbox: sandbox, version: "2.0.0", signAdHoc: true, addEscapeSymlink: false,
      zipName: "good-new.zip"
    )

    let unsignedData = try Data(contentsOf: unsignedNewZip)
    let escapeData = try Data(contentsOf: escapeZip)
    let goodData = try Data(contentsOf: goodNewZip)

    let urlUnsigned = "https://example.test/sp-sig-unsigned.zip"
    let urlEscape = "https://example.test/sp-sig-escape.zip"
    let urlGood = "https://example.test/sp-sig-good.zip"
    let cfg = makeCovUpdaterSessionConfig(routes: [
      urlUnsigned: .response(
        status: 200, headers: [:], body: unsignedData, chunkSize: unsignedData.count),
      urlEscape: .response(
        status: 200, headers: [:], body: escapeData, chunkSize: escapeData.count),
      urlGood: .response(status: 200, headers: [:], body: goodData, chunkSize: goodData.count),
    ])
    let updater = SparkleUpdaterService(sessionConfiguration: cfg)

    let itemWithKey = SoftwareItem(
      id: "app:\(targetApp.path)", name: "SignedDemo", bundleID: "dev.ohmymac.signeddemo",
      version: "1.0.0", source: .appBundle, installPath: targetApp.path,
      sparklePublicEDKey: pubKeyB64
    )
    let unsignedSig = try privateKey.signature(for: unsignedData).base64EncodedString()
    let escapeSig = try privateKey.signature(for: escapeData).base64EncodedString()
    let goodSig = try privateKey.signature(for: goodData).base64EncodedString()
    for (op, raw, sig) in [
      ("op-sig-unsigned", urlUnsigned, unsignedSig),
      ("op-sig-escape", urlEscape, escapeSig),
    ] {
      #expect(
        await !updater.updateApp(
          SparkleUpdateRequest(
            operationID: op, item: itemWithKey, latestVersion: "2.0.0",
            downloadURL: try #require(URL(string: raw)), edSignature: sig
          ),
          engine: engine, onLog: { _ in }
        )
      )
    }

    let itemNoKey = SoftwareItem(
      id: "app:\(targetApp.path)", name: "SignedDemo", bundleID: "dev.ohmymac.signeddemo",
      version: "1.0.0", source: .appBundle, installPath: targetApp.path
    )
    #expect(
      await !updater.updateApp(
        SparkleUpdateRequest(
          operationID: "op-sig-noed", item: itemNoKey, latestVersion: "2.0.0",
          downloadURL: try #require(URL(string: urlGood))
        ),
        engine: engine, onLog: { _ in }
      )
    )

    try FileManager.default.setAttributes(
      [.posixPermissions: 0o555], ofItemAtPath: writableDir.path)
    #expect(
      await !updater.updateApp(
        SparkleUpdateRequest(
          operationID: "op-sig-ro", item: itemWithKey, latestVersion: "2.0.0",
          downloadURL: try #require(URL(string: urlGood)), edSignature: goodSig
        ),
        engine: engine, onLog: { _ in }
      )
    )
  }

  /// 验证 AppUpdateManager 全部状态标志、防重入去重、已是最新、旧暂存目录清理与安装器验证边界。
  @MainActor
  @Test("AppUpdateManager and MacOSAppUpdateInstaller cover remaining status and validation edges")
  func appUpdateManagerAndInstallerRemainingEdges() async throws {
    let suite = "dev.ohmymac.cov.polish.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-up-pol-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let release = AppUpdateManager.sampleAvailableRelease
    let okTransport = CovControllableTransport(onData: { req in
      let url = try #require(req.url)
      let resp = try #require(
        HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
      return (Data("[]".utf8), resp)
    })
    let mgr = AppUpdateManager(
      currentVersion: SemanticVersion(major: 1, minor: 0, patch: 0),
      client: GitHubReleaseClient(transport: okTransport),
      installer: CovFailingAppUpdateInstaller(),
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: defaults,
      downloadsDirectory: sandbox,
      terminateApplication: {},
      requestUserAttention: {},
      relaunchAfterInstall: false,
      terminationYieldDuration: .milliseconds(5),
      initialStatus: .checking
    )
    #expect(mgr.isChecking && mgr.isBusy)
    await mgr.checkForUpdates(userInitiated: true)
    #expect(mgr.isChecking)

    let idleMgr = AppUpdateManager(
      currentVersion: SemanticVersion(major: 1, minor: 0, patch: 0),
      client: GitHubReleaseClient(transport: okTransport),
      installer: CovFailingAppUpdateInstaller(),
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: defaults,
      downloadsDirectory: sandbox,
      terminateApplication: {},
      requestUserAttention: {},
      relaunchAfterInstall: false,
      terminationYieldDuration: .milliseconds(5)
    )
    await idleMgr.checkForUpdates(userInitiated: true)
    if case .upToDate = idleMgr.status {
      #expect(idleMgr.nextScheduledCheckDelay(from: Date()) != nil)
    } else {
      Issue.record("Expected .upToDate when no releases returned")
    }
    await idleMgr.downloadAvailableUpdate()
    #expect(await !idleMgr.installPreparedUpdateAndRestart())

    let dlMgr = AppUpdateManager(
      currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
      client: GitHubReleaseClient(
        transport: CovControllableTransport(
          onData: { req in
            let url = try #require(req.url)
            let resp = try #require(
              HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
            return (Data("bad-hash".utf8), resp)
          }
        )
      ),
      installer: CovFailingAppUpdateInstaller(),
      notificationPoster: InMemoryAppUpdateNotificationPoster(),
      userDefaults: defaults,
      downloadsDirectory: sandbox,
      initialStatus: .updateAvailable(release),
      initialAvailableRelease: release
    )
    await dlMgr.downloadAvailableUpdate()
    if case .failed = dlMgr.status {
      #expect(Bool(true))
    } else {
      Issue.record("Expected .failed when download throws non-cancellation error")
    }
  }

  /// 验证 MacOSAppUpdateInstaller 对符号链接暂存包、缺失暂存路径、嵌套候选发现及配额超限的拦截。
  @Test("MacOSAppUpdateInstaller+Validation guards symlinks, nested candidate search, and quotas")
  func installerValidationSymlinkCandidateAndQuotaEdges() throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-inst-pol-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let release = AppUpdateManager.sampleAvailableRelease
    let inst = MacOSAppUpdateInstaller()
    let symStaged = sandbox.appendingPathComponent("SymStaged.app")
    try FileManager.default.createSymbolicLink(
      atPath: symStaged.path, withDestinationPath: "/tmp"
    )
    #expect(throws: AppUpdateError.self) {
      try inst.validateStagedAppBundle(
        symStaged,
        request: AppUpdatePrepareRequest(
          release: release, localDMGURL: sandbox.appendingPathComponent("a.dmg"),
          sha256Verified: true, currentVersion: SemanticVersion(major: 0, minor: 1, patch: 0),
          expectedBundleID: "dev.ohmymac.app", targetAppURL: symStaged, stagingRootURL: sandbox
        )
      )
    }
    #expect(throws: AppUpdateError.self) {
      try inst.validateStagedContainment(
        prepared: PreparedAppUpdate(
          localDMGURL: sandbox.appendingPathComponent("a.dmg"),
          stagedAppURL: sandbox.appendingPathComponent("DoesNotExist.app"),
          stagingDirectoryURL: sandbox, targetAppURL: sandbox, sha256Verified: true,
          canAutoInstall: true
        )
      )
    }

    let searchRoot = try Self.makeDir(sandbox, "SearchRoot")
    _ = try Self.makeDir(searchRoot, "__MACOSX")
    let nested = try Self.makeDir(searchRoot, "Folder")
    let candidateApp = try Self.makeDir(nested, "OhMyMac.app")
    let symCand = nested.appendingPathComponent("Alias.app")
    try FileManager.default.createSymbolicLink(at: symCand, withDestinationURL: candidateApp)
    let found = MacOSAppUpdateInstaller.findCandidateAppBundle(
      in: searchRoot, expectedBundleID: "com.unmatched.id"
    )
    #expect(found?.lastPathComponent == "OhMyMac.app")

    try Data(repeating: 0x55, count: 4_096).write(to: searchRoot.appendingPathComponent("blob.bin"))
    let quotaHit = MacOSAppUpdateInstaller.runCommandWithSizeQuota(
      "/bin/sleep", arguments: ["1"], watchDirectory: searchRoot, maxBytes: 100
    )
    #expect(quotaHit.exitCode == -2)
  }

  /// 创建子目录并返回路径。
  private static func makeDir(_ parent: URL, _ name: String) throws -> URL {
    let dir = parent.appendingPathComponent(name, isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
  }

  /// 构造可选签名与逃逸符号链接的测试应用 ZIP 归档。
  private static func makeSignedZip(
    sandbox: URL,
    version: String,
    signAdHoc: Bool,
    addEscapeSymlink: Bool,
    zipName: String
  ) throws -> URL {
    let stage = try makeDir(sandbox, "sz-\(UUID().uuidString)")
    let appURL = stage.appendingPathComponent("SignedDemo.app", isDirectory: true)
    try AppUpdateTests.createSignedTestApp(
      at: appURL, bundleID: "dev.ohmymac.signeddemo", version: version, marker: version,
      signAdHoc: signAdHoc
    )
    if addEscapeSymlink {
      let esc = appURL.appendingPathComponent("Contents/Resources/escape-link")
      try FileManager.default.createSymbolicLink(
        atPath: esc.path, withDestinationPath: "../../../../../../etc/hosts"
      )
    }
    let zipURL = sandbox.appendingPathComponent(zipName)
    #expect(
      SparkleUpdaterService.runProcess(
        "/usr/bin/ditto", arguments: ["-c", "-k", "--keepParent", appURL.path, zipURL.path]
      ).exitCode == 0
    )
    return zipURL
  }
}
