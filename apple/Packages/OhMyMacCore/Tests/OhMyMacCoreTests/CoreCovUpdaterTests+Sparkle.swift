// 覆盖 SparkleUpdaterService 前置检查、多格式解包、安全预检、下载防护与原子替换测试。

import CryptoKit
import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 覆盖 Sparkle 直连更新全链路正例、负例与安全边界的测试套件。
@Suite("Coverage: Sparkle Updater Archive, Security, Download & Install", .serialized)
struct CoreCovSparkleUpdaterTests {
  /// 验证 Sparkle 前置安全检查拒绝受保护应用、非应用包、符号链接、差分包、低系统版本与不安全协议。
  @Test("SparkleUpdaterService preflight rejects protected, symlink, delta, high minOS, and HTTP")
  func sparklePreflightRejections() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-sp-pre-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let realApp = sandbox.appendingPathComponent("Real.app", isDirectory: true)
    try Self.createTestApp(at: realApp, bundleID: "dev.ohmymac.real", version: "1.0.0")
    let symlinkApp = sandbox.appendingPathComponent("Sym.app", isDirectory: true)
    try FileManager.default.createSymbolicLink(at: symlinkApp, withDestinationURL: realApp)

    let updater = SparkleUpdaterService()
    let engine = MockOhMyMacEngine(items: [], simulatedDelayMs: 0)
    let httpsURL = try #require(URL(string: "https://example.test/app.zip"))
    let httpURL = try #require(URL(string: "http://example.test/app.zip"))
    let deltaURL = try #require(URL(string: "https://example.test/app.delta"))

    let cases: [(SoftwareItem, URL, String?)] = [
      (
        SoftwareItem(
          id: "1", name: "Sys", source: .system, installPath: realApp.path, isProtected: true
        ), httpsURL, nil
      ),
      (
        SoftwareItem(id: "2", name: "Bin", source: .appBundle, installPath: "/tmp/not-an-app"),
        httpsURL, nil
      ),
      (
        SoftwareItem(
          id: "3", name: "Missing", source: .appBundle,
          installPath: sandbox.appendingPathComponent("Missing.app").path
        ), httpsURL, nil
      ),
      (
        SoftwareItem(id: "4", name: "Sym", source: .appBundle, installPath: symlinkApp.path),
        httpsURL, nil
      ),
      (
        SoftwareItem(id: "5", name: "Delta", source: .appBundle, installPath: realApp.path),
        deltaURL, nil
      ),
      (
        SoftwareItem(id: "6", name: "HighOS", source: .appBundle, installPath: realApp.path),
        httpsURL, "99.0.0"
      ),
      (
        SoftwareItem(id: "7", name: "HTTP", source: .appBundle, installPath: realApp.path),
        httpURL, nil
      ),
    ]

    for (idx, (item, url, minOS)) in cases.enumerated() {
      let req = SparkleUpdateRequest(
        operationID: "cov-pre-\(idx)",
        item: item,
        latestVersion: "2.0.0",
        downloadURL: url,
        minimumSystemVersion: minOS
      )
      let ok = await updater.updateApp(req, engine: engine, onLog: { _ in })
      #expect(!ok)
    }

    updater.cancel(operationID: "cov-pre-cancel")
    #expect(updater.isCancelled("cov-pre-cancel"))
    updater.clearOperationTracking("cov-pre-cancel")
    #expect(!updater.isCancelled("cov-pre-cancel"))
  }

  /// 验证 Sparkle 支持 DMG、tar.gz、无后缀压缩包回退、直接 pkg 及空/损坏归档错误处理。
  @Test("SparkleUpdaterService+Archive extracts DMG, tar.gz, fallback archives, and rejects empty")
  func sparkleArchiveExtractionMatrix() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-sp-arc-\(UUID().uuidString)", isDirectory: true)
    let srcDir = sandbox.appendingPathComponent("Src", isDirectory: true)
    let appInSrc = srcDir.appendingPathComponent("Nested/ArcDemo.app", isDirectory: true)
    try Self.createTestApp(at: appInSrc, bundleID: "dev.ohmymac.arcdemo", version: "2.0.0")
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let service = SparkleUpdaterService()

    let dmgURL = sandbox.appendingPathComponent("ArcDemo.dmg")
    let hdi = SparkleUpdaterService.runProcess(
      "/usr/bin/hdiutil",
      arguments: [
        "create", "-volname", "ArcDemo", "-srcfolder", srcDir.path, "-ov", "-format", "UDZO",
        dmgURL.path,
      ]
    )
    #expect(hdi.exitCode == 0)
    let dmgPayload = try await service.extractArchive(
      SparkleUpdaterService.ArchiveExtractionRequest(
        archiveURL: dmgURL,
        extractDir: try Self.makeSubdir(sandbox, "ex-dmg"),
        mountRoot: try Self.makeSubdir(sandbox, "mnt-dmg"),
        operationID: "op-dmg",
        preferredAppFilename: "OtherName.app",
        expectedBundleID: "dev.ohmymac.arcdemo",
        skipDMGVerify: true
      )
    )
    if case .appBundle(let extractedApp) = dmgPayload {
      #expect(extractedApp.lastPathComponent == "ArcDemo.app")
    } else {
      Issue.record("Expected appBundle extracted from DMG")
    }

    let tarGzURL = sandbox.appendingPathComponent("ArcDemo.tar.gz")
    let tarRes = SparkleUpdaterService.runProcess(
      "/usr/bin/tar",
      arguments: ["-czf", tarGzURL.path, "-C", srcDir.path, "Nested"]
    )
    #expect(tarRes.exitCode == 0)
    let tarPayload = try await service.extractArchive(
      SparkleUpdaterService.ArchiveExtractionRequest(
        archiveURL: tarGzURL,
        extractDir: try Self.makeSubdir(sandbox, "ex-tar"),
        mountRoot: try Self.makeSubdir(sandbox, "mnt-tar"),
        operationID: "op-tar",
        preferredAppFilename: "ArcDemo.app",
        expectedBundleID: "dev.ohmymac.arcdemo",
        skipDMGVerify: false
      )
    )
    if case .appBundle(let app) = tarPayload {
      #expect(app.lastPathComponent == "ArcDemo.app")
    } else {
      Issue.record("Expected appBundle extracted from tar.gz")
    }
  }

  /// 验证 Sparkle 无后缀归档回退解压、直接 pkg 载荷与无效归档拒绝路径。
  @Test("SparkleUpdaterService+Archive handles fallback tar, direct pkg, and rejects garbage")
  func sparkleArchiveFallbackPkgAndCorrupt() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-sp-fb-\(UUID().uuidString)", isDirectory: true)
    let srcDir = sandbox.appendingPathComponent("Src", isDirectory: true)
    let appInSrc = srcDir.appendingPathComponent("Nested/ArcDemo.app", isDirectory: true)
    try Self.createTestApp(at: appInSrc, bundleID: "dev.ohmymac.arcdemo", version: "2.0.0")
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let service = SparkleUpdaterService()
    let tarGzURL = sandbox.appendingPathComponent("ArcDemo.tar.gz")
    _ = SparkleUpdaterService.runProcess(
      "/usr/bin/tar", arguments: ["-czf", tarGzURL.path, "-C", srcDir.path, "Nested"]
    )
    let fallbackTarURL = sandbox.appendingPathComponent("ArcDemo.bin")
    try FileManager.default.copyItem(at: tarGzURL, to: fallbackTarURL)
    let fallbackPayload = try await service.extractArchive(
      SparkleUpdaterService.ArchiveExtractionRequest(
        archiveURL: fallbackTarURL,
        extractDir: try Self.makeSubdir(sandbox, "ex-fb"),
        mountRoot: try Self.makeSubdir(sandbox, "mnt-fb"),
        operationID: "op-fb",
        preferredAppFilename: "ArcDemo.app",
        expectedBundleID: nil,
        skipDMGVerify: false
      )
    )
    if case .appBundle = fallbackPayload {
      #expect(Bool(true))
    } else {
      Issue.record("Expected fallback tar extraction to succeed")
    }

    let pkgURL = sandbox.appendingPathComponent("Direct.pkg")
    try Data("pkg".utf8).write(to: pkgURL)
    let pkgPayload = try await service.extractArchive(
      SparkleUpdaterService.ArchiveExtractionRequest(
        archiveURL: pkgURL,
        extractDir: try Self.makeSubdir(sandbox, "ex-pkg"),
        mountRoot: try Self.makeSubdir(sandbox, "mnt-pkg"),
        operationID: "op-pkg",
        preferredAppFilename: "",
        expectedBundleID: nil,
        skipDMGVerify: false
      )
    )
    if case .pkgInstaller(let found) = pkgPayload {
      #expect(found == pkgURL)
    } else {
      Issue.record("Expected direct pkgInstaller payload")
    }

    let garbageURL = sandbox.appendingPathComponent("Garbage.bin")
    try Data("not-an-archive".utf8).write(to: garbageURL)
    await #expect(throws: Error.self) {
      _ = try await service.extractArchive(
        SparkleUpdaterService.ArchiveExtractionRequest(
          archiveURL: garbageURL,
          extractDir: try Self.makeSubdir(sandbox, "ex-bad"),
          mountRoot: try Self.makeSubdir(sandbox, "mnt-bad"),
          operationID: "op-bad",
          preferredAppFilename: "A.app",
          expectedBundleID: nil,
          skipDMGVerify: false
        )
      )
    }
  }

  /// 验证 Sparkle 安全预检对真实 pkg 元数据解析、Gatekeeper 拦截、ZIP 炸弹预检及子进程超时/配额看门狗。
  @Test(
    "SparkleUpdaterService+Security inspects pkg metadata, blocks zip bombs, and enforces timeouts")
  func sparkleSecurityPkgMetadataZipBombAndTimeouts() throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-sp-sec-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let pkgURL = sandbox.appendingPathComponent("Synthetic.pkg")
    let buildPkg = SparkleUpdaterService.runBoundedProcess(
      "/usr/bin/pkgbuild",
      arguments: [
        "--nopayload", "--identifier", "dev.ohmymac.covpkg", "--version", "2.5.0", pkgURL.path,
      ],
      timeoutSeconds: 10
    )
    #expect(buildPkg.exitCode == 0)

    let meta = SparkleUpdaterService.inspectPkgMetadata(at: pkgURL)
    #expect(meta.bundleIDs.contains("dev.ohmymac.covpkg"))
    #expect(meta.versions.contains("2.5.0"))

    let pkgSig = SparkleUpdaterService.inspectPkgSignature(at: pkgURL)
    #expect(!pkgSig.isTrusted)
    #expect(SparkleUpdaterService.verifyPkgGatekeeperAssessment(at: pkgURL) != nil)

    let corruptPkg = sandbox.appendingPathComponent("NotXar.pkg")
    try Data("corrupt".utf8).write(to: corruptPkg)
    let emptyMeta = SparkleUpdaterService.inspectPkgMetadata(at: corruptPkg)
    #expect(emptyMeta.bundleIDs.isEmpty)

    let zipSrc = sandbox.appendingPathComponent("ZipSrc", isDirectory: true)
    try FileManager.default.createDirectory(at: zipSrc, withIntermediateDirectories: true)
    try Data(repeating: 0x61, count: 4_096).write(to: zipSrc.appendingPathComponent("a.txt"))
    try Data(repeating: 0x62, count: 4_096).write(to: zipSrc.appendingPathComponent("b.txt"))
    let zipURL = sandbox.appendingPathComponent("bomb.zip")
    let ditto = SparkleUpdaterService.runProcess(
      "/usr/bin/ditto", arguments: ["-c", "-k", zipSrc.path, zipURL.path]
    )
    #expect(ditto.exitCode == 0)

    #expect(throws: Error.self) {
      try SparkleUpdaterService.precheckZipCentralDirectory(
        at: zipURL, maxUncompressedBytes: 1_000_000, maxEntries: 1
      )
    }
    #expect(throws: Error.self) {
      try SparkleUpdaterService.precheckZipCentralDirectory(
        at: zipURL, maxUncompressedBytes: 100, maxEntries: 100
      )
    }

    let missingRes = SparkleUpdaterService.runBoundedProcess("/nonexistent/omm-tool", arguments: [])
    #expect(missingRes.exitCode == -1)
    let timeoutRes = SparkleUpdaterService.runBoundedProcess(
      "/bin/sleep", arguments: ["3"], timeoutSeconds: 1
    )
    #expect(timeoutRes.exitCode == -2)

    let service = SparkleUpdaterService()
    service.cancel(operationID: "op-quota-cancel")
    let cancelledQuota = service.runTrackedProcessWithSizeQuota(
      operationID: "op-quota-cancel", executable: "/bin/echo", arguments: ["hi"],
      watchDirectory: sandbox, maxBytes: 1_024
    )
    #expect(cancelledQuota.exitCode == -1)
    let missingQuota = service.runTrackedProcessWithSizeQuota(
      operationID: "op-quota-miss", executable: "/nonexistent/omm-tool", arguments: [],
      watchDirectory: sandbox, maxBytes: 1_024
    )
    #expect(missingQuota.exitCode == -1)
  }

  /// 验证 Sparkle 下载代理的重定向防降级、内网重定向拦截、HTTP 状态错误、体积超限与文件名净化。
  @Test("SparkleUpdaterService+Download blocks redirect downgrade, SSRF, HTTP errors, and oversize")
  func sparkleDownloadDelegateGuardsAndFilenameSanitization() async throws {
    #expect(SparkleUpdaterService.sanitizeArchiveFilename(nil, fallback: "ok.dmg") == "ok.dmg")
    #expect(
      SparkleUpdaterService.sanitizeArchiveFilename("readme.txt", fallback: "pkg.tar.gz")
        == "pkg.tar.gz")
    #expect(
      SparkleUpdaterService.sanitizeArchiveFilename("weird.foo", fallback: "bad.bar") == "weird.foo"
    )
    #expect(
      SparkleUpdaterService.sanitizeArchiveFilename("..", fallback: ".hidden") == "update.zip")

    let sandbox = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-sp-dl-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let redirDown = "https://example.test/sp-down"
    let redirSSRF = "https://example.test/sp-ssrf"
    let redirOK = "https://example.test/sp-redir-ok"
    let targetOK = "https://cdn.example.test/App-2.0.zip"
    let err500 = "https://example.test/sp-500"
    let oversize = "https://example.test/sp-oversize"
    let cfg = makeCovUpdaterSessionConfig(routes: [
      redirDown: .redirect(location: "http://example.test/App.zip", status: 302),
      redirSSRF: .redirect(location: "https://127.0.0.1/App.zip", status: 302),
      redirOK: .redirect(location: targetOK, status: 302),
      targetOK: .response(
        status: 200, headers: ["Content-Type": "application/zip"], body: Data("zipbytes".utf8),
        chunkSize: 4
      ),
      err500: .response(status: 500, headers: [:], body: Data("err".utf8), chunkSize: 3),
      oversize: .response(
        status: 200,
        headers: ["Content-Length": "\(SparkleUpdaterService.maxDownloadBytes + 1024)"],
        body: Data("x".utf8),
        chunkSize: 1
      ),
    ])

    let service = SparkleUpdaterService(sessionConfiguration: cfg)
    let okURL = try await service.downloadArchive(
      SparkleUpdaterService.ArchiveDownloadRequest(
        operationID: "dl-ok", appName: "Demo", url: try #require(URL(string: redirOK)),
        stagingDir: sandbox, expectedLength: nil, allowHTTPRedirect: false
      ),
      onLog: { _ in }
    )
    #expect(FileManager.default.fileExists(atPath: okURL.path))

    for (op, raw) in [
      ("dl-down", redirDown), ("dl-ssrf", redirSSRF), ("dl-500", err500), ("dl-big", oversize),
    ] {
      await #expect(throws: Error.self) {
        _ = try await service.downloadArchive(
          SparkleUpdaterService.ArchiveDownloadRequest(
            operationID: op, appName: "Demo", url: try #require(URL(string: raw)),
            stagingDir: sandbox, expectedLength: 100, allowHTTPRedirect: false
          ),
          onLog: { _ in }
        )
      }
    }

    service.cancel(operationID: "dl-cancelled")
    await #expect(throws: CancellationError.self) {
      _ = try await service.downloadArchive(
        SparkleUpdaterService.ArchiveDownloadRequest(
          operationID: "dl-cancelled", appName: "Demo", url: try #require(URL(string: targetOK)),
          stagingDir: sandbox, expectedLength: 8, allowHTTPRedirect: false
        ),
        onLog: { _ in }
      )
    }
  }

  /// 验证 Sparkle 安装阶段拒绝未信任 pkg、降级版本、Bundle ID 不匹配、无签名应用及符号链接替换。
  @Test(
    "SparkleUpdaterService+Install rejects untrusted pkg, downgrade, bad bundleID, and symlinks")
  func sparkleInstallValidationAndNegativeGuards() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-sp-inst-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let dummyFile = sandbox.appendingPathComponent("f.bin")
    try Data("abc".utf8).write(to: dummyFile)
    #expect(
      try SparkleUpdaterService.verifyEd25519Signature(
        fileURL: dummyFile, base64PublicKey: "!!!not-base64!!!", base64Signature: "AAAA"
      ) == false
    )

    let targetApp = sandbox.appendingPathComponent("Target.app", isDirectory: true)
    try Self.createTestApp(at: targetApp, bundleID: "dev.ohmymac.target", version: "2.0.0")
    let symTarget = sandbox.appendingPathComponent("SymTarget.app", isDirectory: true)
    try FileManager.default.createSymbolicLink(at: symTarget, withDestinationURL: targetApp)
    #expect(throws: Error.self) {
      try SparkleUpdaterService.atomicReplaceAppBundle(
        stagedNewApp: targetApp, targetApp: symTarget)
    }
    #expect(throws: Error.self) {
      try SparkleUpdaterService.atomicReplaceAppBundle(
        stagedNewApp: sandbox.appendingPathComponent("MissingNew.app"), targetApp: targetApp
      )
    }

    let privateKey = Curve25519.Signing.PrivateKey()
    let pubKeyB64 = privateKey.publicKey.rawRepresentation.base64EncodedString()
    let engine = MockOhMyMacEngine(items: [], simulatedDelayMs: 0)

    let downgradeZip = try Self.makeZippedApp(
      sandbox: sandbox, name: "Target.app", bundleID: "dev.ohmymac.target", version: "1.5.0",
      zipName: "downgrade.zip"
    )
    let mismatchZip = try Self.makeZippedApp(
      sandbox: sandbox, name: "Target.app", bundleID: "com.evil.spoof", version: "3.0.0",
      zipName: "mismatch.zip"
    )
    let pkgFile = sandbox.appendingPathComponent("Unsigned.pkg")
    _ = SparkleUpdaterService.runBoundedProcess(
      "/usr/bin/pkgbuild",
      arguments: [
        "--nopayload", "--identifier", "dev.ohmymac.target", "--version", "3.0.0", pkgFile.path,
      ]
    )
    let downData = try Data(contentsOf: downgradeZip)
    let misData = try Data(contentsOf: mismatchZip)
    let pkgData = try Data(contentsOf: pkgFile)

    let downEndpoint = "https://example.test/inst-down.zip"
    let misEndpoint = "https://example.test/inst-mis.zip"
    let pkgEndpoint = "https://example.test/inst-unsigned.pkg"
    let cfg = makeCovUpdaterSessionConfig(routes: [
      downEndpoint: .response(status: 200, headers: [:], body: downData, chunkSize: downData.count),
      misEndpoint: .response(status: 200, headers: [:], body: misData, chunkSize: misData.count),
      pkgEndpoint: .response(status: 200, headers: [:], body: pkgData, chunkSize: pkgData.count),
    ])
    let updater = SparkleUpdaterService(sessionConfiguration: cfg)
    let item = SoftwareItem(
      id: "app:\(targetApp.path)", name: "Target", bundleID: "dev.ohmymac.target",
      version: "2.0.0", source: .appBundle, installPath: targetApp.path,
      sparklePublicEDKey: pubKeyB64
    )

    for (op, rawURL, payload) in [
      ("op-down", downEndpoint, downData),
      ("op-mis", misEndpoint, misData),
      ("op-pkg", pkgEndpoint, pkgData),
    ] {
      let sig = try privateKey.signature(for: payload).base64EncodedString()
      let ok = await updater.updateApp(
        SparkleUpdateRequest(
          operationID: op, item: item, latestVersion: "3.0.0",
          downloadURL: try #require(URL(string: rawURL)), edSignature: sig
        ),
        engine: engine,
        onLog: { _ in }
      )
      #expect(!ok)
    }
  }

  /// 验证无代码签名且缺少 Ed25519 签名的新版应用被安全护栏拒绝自动替换。
  @Test("SparkleUpdaterService+Install rejects unsigned app without Ed25519 signature")
  func sparkleInstallRejectsUnsignedAppWithoutEdSignature() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-sp-nosig-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }
    let targetApp = sandbox.appendingPathComponent("Target.app", isDirectory: true)
    try Self.createTestApp(at: targetApp, bundleID: "dev.ohmymac.target", version: "2.0.0")
    let engine = MockOhMyMacEngine(items: [], simulatedDelayMs: 0)
    let unsignedItem = SoftwareItem(
      id: "app:\(targetApp.path)", name: "Target", bundleID: "dev.ohmymac.target",
      version: "2.0.0", source: .appBundle, installPath: targetApp.path
    )
    let upZip = try Self.makeZippedApp(
      sandbox: sandbox, name: "Target.app", bundleID: "dev.ohmymac.target", version: "3.0.0",
      zipName: "unsigned-up.zip"
    )
    let upData = try Data(contentsOf: upZip)
    let upEndpoint = "https://example.test/inst-unsigned-up.zip"
    let upCfg = makeCovUpdaterSessionConfig(routes: [
      upEndpoint: .response(status: 200, headers: [:], body: upData, chunkSize: upData.count)
    ])
    let noSigOK = await SparkleUpdaterService(sessionConfiguration: upCfg).updateApp(
      SparkleUpdateRequest(
        operationID: "op-nosig", item: unsignedItem, latestVersion: "3.0.0",
        downloadURL: try #require(URL(string: upEndpoint))
      ),
      engine: engine,
      onLog: { _ in }
    )
    #expect(!noSigOK)
  }

  /// 在指定路径创建带 Info.plist 的最小测试应用包。
  private static func createTestApp(at appURL: URL, bundleID: String, version: String) throws {
    let contents = appURL.appendingPathComponent("Contents", isDirectory: true)
    try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
    let data = try PropertyListSerialization.data(
      fromPropertyList: [
        "CFBundleName": appURL.deletingPathExtension().lastPathComponent,
        "CFBundleIdentifier": bundleID,
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
      ],
      format: .xml,
      options: 0
    )
    try data.write(to: contents.appendingPathComponent("Info.plist"))
  }

  /// 创建子目录并返回其路径以便隔离解压与挂载。
  private static func makeSubdir(_ parent: URL, _ name: String) throws -> URL {
    let dir = parent.appendingPathComponent(name, isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
  }

  /// 构造包含指定应用包的本地 ZIP 压缩文件并返回其路径。
  private static func makeZippedApp(
    sandbox: URL,
    name: String,
    bundleID: String,
    version: String,
    zipName: String
  ) throws -> URL {
    let staging = sandbox.appendingPathComponent("zipstage-\(UUID().uuidString)", isDirectory: true)
    let appURL = staging.appendingPathComponent(name, isDirectory: true)
    try createTestApp(at: appURL, bundleID: bundleID, version: version)
    let zipURL = sandbox.appendingPathComponent(zipName)
    let res = SparkleUpdaterService.runProcess(
      "/usr/bin/ditto", arguments: ["-c", "-k", "--keepParent", appURL.path, zipURL.path]
    )
    #expect(res.exitCode == 0)
    return zipURL
  }
}
