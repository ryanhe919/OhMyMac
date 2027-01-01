// 覆盖 TCC 权限只读审计、聚合排序、高危组合、签名叠加、数据模型与 Vision 相似图片聚类引擎边界测试。

import CoreGraphics
import Foundation
import ImageIO
import SQLite3
import Synchronization
import Testing
import UniformTypeIdentifiers

@testable import OhMyMacCore

/// 覆盖 TCC 全机审计/聚合/模型与 Vision 相似图片聚类引擎正负例及边界条件的测试套件。
@Suite("CoreCov: TCC Global Audit, Aggregation & Vision Clusterer")
struct CoreCovTccAndVisionTests {
  /// 构造单条测试用 TCC 审计记录以覆盖聚合、排序与高危组合判定。
  private func makeEntry(
    bundleID: String,
    displayName: String = "App",
    service: String,
    allowed: Bool = true,
    riskLevel: TccPermissionRiskLevel = .standard,
    flags: (scope: TccPermissionScope, isInstalled: Bool, codeSign: CodeSignStatus) = (
      .user, true, .unknown
    )
  ) -> TccAuditEntry {
    let info = TccPermissionInspector.serviceDisplayInfo(for: service)
    return TccAuditEntry(
      clientBundleID: bundleID,
      clientDisplayName: displayName,
      service: service,
      tccutilServiceName: info.tccutilName,
      serviceDisplayName: info.displayName,
      symbolName: info.symbolName,
      allowed: allowed,
      scope: flags.scope,
      riskLevel: riskLevel,
      settingsURL: info.settingsURL,
      isInstalled: flags.isInstalled,
      installPath: flags.isInstalled ? "/Applications/\(displayName).app" : nil,
      codeSignStatus: flags.codeSign,
      isAppleSystemApp: false,
      canRevokeViaTccutil: info.tccutilName != nil
    )
  }

  /// 创建带给定尺寸与棋盘纹理的 CoreGraphics 测试位图。
  private func makeCheckerCGImage(width: Int, height: Int, tile: Int = 8) throws -> CGImage {
    var rgba = [UInt8](repeating: 0, count: width * height * 4)
    for y in 0..<height {
      for x in 0..<width {
        let on = ((x / max(1, tile)) + (y / max(1, tile))) % 2 == 0
        let off = (y * width + x) * 4
        rgba[off] = on ? 240 : 20
        rgba[off + 1] = on ? 240 : 20
        rgba[off + 2] = on ? 240 : 20
        rgba[off + 3] = 255
      }
    }
    let cs = CGColorSpaceCreateDeviceRGB()
    let info = CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
    let img: CGImage? = rgba.withUnsafeMutableBytes { ptr in
      guard let base = ptr.baseAddress,
        let ctx = CGContext(
          data: base, width: width, height: height, bitsPerComponent: 8,
          bytesPerRow: width * 4, space: cs, bitmapInfo: info
        )
      else { return nil }
      return ctx.makeImage()
    }
    return try #require(img)
  }

  /// 将 CoreGraphics 位图写入本地 PNG 文件。
  private func writePNG(_ image: CGImage, to url: URL) throws {
    let dest = try #require(
      CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)
    )
    CGImageDestinationAddImage(dest, image, nil)
    #expect(CGImageDestinationFinalize(dest))
  }

  /// 验证 TccPermissionInspector 单应用查询、损坏/无权 DB 隔离、撤销参数校验与未知服务兜底。
  @Test(
    "TccPermissionInspector handles empty ID, corrupt/unreadable DB, revocation validation, and fallback"
  )
  func tccInspectorNegativeAndValidationBranches() async throws {
    let emptyRes = await TccPermissionInspector.inspect(bundleID: "   ")
    #expect(
      emptyRes.permissions.isEmpty && !emptyRes.userDBRestricted && !emptyRes.systemDBRestricted)

    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-tcc-neg-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let corruptDB = tmpDir.appendingPathComponent("corrupt.db")
    try Data("not a valid sqlite database".utf8).write(to: corruptDB)

    let unreadableDB = tmpDir.appendingPathComponent("unreadable.db")
    try Data("secret".utf8).write(to: unreadableDB)
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o000], ofItemAtPath: unreadableDB.path)
    defer {
      try? FileManager.default.setAttributes(
        [.posixPermissions: 0o644], ofItemAtPath: unreadableDB.path)
    }

    let restrictedRes = await TccPermissionInspector.inspect(
      bundleID: "com.demo.app",
      userDBPath: corruptDB.path,
      systemDBPath: unreadableDB.path
    )
    #expect(restrictedRes.userDBRestricted)
    #expect(restrictedRes.systemDBRestricted)

    #expect(throws: OhMyMacEngineError.self) {
      try TccPermissionInspector.validateRevocation(
        service: "SystemPolicyAllFiles", bundleID: "com.demo.app"
      )
    }
    #expect(throws: OhMyMacEngineError.self) {
      try TccPermissionInspector.validateRevocation(
        service: "kTCCServiceSystemPolicyAllFiles", bundleID: "com.demo.app"
      )
    }
    #expect(throws: OhMyMacEngineError.self) {
      try TccPermissionInspector.validateRevocation(
        service: " Camera ", bundleID: "com.demo.app"
      )
    }
    #expect(throws: OhMyMacEngineError.self) {
      try TccPermissionInspector.validateRevocation(
        service: "UnknownService", bundleID: "com.demo.app"
      )
    }
    #expect(throws: OhMyMacEngineError.self) {
      try TccPermissionInspector.validateRevocation(service: "Camera", bundleID: "bad id")
    }
    #expect(throws: OhMyMacEngineError.self) {
      try TccPermissionInspector.validateRevocation(
        service: "Camera", bundleID: "com.apple.Safari"
      )
    }
    try TccPermissionInspector.validateRevocation(service: "Camera", bundleID: "com.demo.valid")

    let unknownInfo = TccPermissionInspector.serviceDisplayInfo(for: "kTCCServiceCustomSensor")
    #expect(unknownInfo.displayName == "CustomSensor")
    #expect(unknownInfo.symbolName == "hand.raised.fill")
    #expect(unknownInfo.tccutilName == nil)
    #expect(unknownInfo.settingsURL != nil)
  }

  /// 验证 TCC 聚合的四大高危权限组合、静态签名叠加与排序决胜规则及全部模型展示属性。
  @Test("TccPermissionInspector+Aggregation detects all 4 combos, overlays signatures, and sorts")
  func tccAggregationCombosSignatureOverlayAndModels() {
    for risk in TccPermissionRiskLevel.allCases {
      #expect(risk.id == risk.rawValue)
      #expect(!risk.displayName.isEmpty && !risk.systemImage.isEmpty)
    }
    for clientType in TccClientType.allCases {
      #expect(!clientType.displayName.isEmpty)
    }

    let entries: [TccAuditEntry] = [
      makeEntry(
        bundleID: "com.combo.all", displayName: "ComboAll",
        service: "kTCCServiceScreenCapture", riskLevel: .critical,
        flags: (.user, true, .unknown)
      ),
      makeEntry(
        bundleID: "com.combo.all", displayName: "ComboAll",
        service: "kTCCServiceAccessibility", riskLevel: .critical,
        flags: (.user, true, .unsigned)
      ),
      makeEntry(
        bundleID: "com.combo.all", displayName: "ComboAll",
        service: "kTCCServiceListenEvent", riskLevel: .critical,
        flags: (.user, true, .signedValid)
      ),
      makeEntry(
        bundleID: "com.combo.all", displayName: "ComboAll",
        service: "kTCCServiceSystemPolicyAllFiles", riskLevel: .critical,
        flags: (.user, true, .adHoc)
      ),
      makeEntry(
        bundleID: "com.combo.screeninput", displayName: "ScreenInput",
        service: "kTCCServiceScreenCapture", riskLevel: .critical
      ),
      makeEntry(
        bundleID: "com.combo.screeninput", displayName: "ScreenInput",
        service: "kTCCServiceListenEvent", riskLevel: .critical
      ),
      makeEntry(
        bundleID: "com.tie.b", displayName: "SameName",
        service: "kTCCServiceCamera", riskLevel: .high,
        flags: (.user, false, .unknown)
      ),
      makeEntry(
        bundleID: "com.tie.a", displayName: "SameName",
        service: "kTCCServiceCamera", riskLevel: .high,
        flags: (.user, false, .unknown)
      ),
      makeEntry(
        bundleID: "com.tie.a", displayName: "SameName",
        service: "kTCCServiceCamera", riskLevel: .high,
        flags: (.system, false, .unknown)
      ),
      makeEntry(
        bundleID: "com.tie.a", displayName: "SameName",
        service: "kTCCServiceMicrophone", allowed: false, riskLevel: .high,
        flags: (.user, false, .unknown)
      ),
    ]

    let report = TccPermissionInspector.buildReport(
      entries: entries, userDBRestricted: true, systemDBRestricted: false, scannedAtEpochSecs: 500
    )
    #expect(report.isPartiallyRestricted && !report.isFullyRestricted)
    #expect(report.byApplication.first?.clientBundleID == "com.combo.all")
    #expect(report.byApplication.first?.highRiskComboReasons.count == 3)
    #expect(report.byApplication.first?.codeSignStatus == .unsigned)
    #expect(report.byApplication.first?.revokableEntries.count == 3)
    #expect(report.byApplication.first?.systemSettingsOnlyEntries.count == 1)
    #expect(report.byApplication.first?.id == "com.combo.all")
    #expect(report.byService.first?.id != nil)

    let screenInputApp = report.byApplication.first { $0.clientBundleID == "com.combo.screeninput" }
    #expect(screenInputApp?.hasHighRiskCombo == true)
    #expect(screenInputApp?.highRiskComboReasons.count == 1)

    let software = [
      SoftwareItem(
        id: "sw-1", name: "ScreenInput", bundleID: "com.combo.screeninput", version: "1.0",
        source: .appBundle, installPath: "/Applications/ScreenInput.app",
        codeSignStatus: .brokenSignature
      )
    ]
    let overlaid = TccPermissionInspector.applyingSoftwareSecurityMetadata(software, to: report)
    let updatedApp = overlaid.byApplication.first { $0.clientBundleID == "com.combo.screeninput" }
    #expect(updatedApp?.codeSignStatus == .brokenSignature)
    #expect(updatedApp?.isUnsignedOrBrokenSignature == true)
    #expect(overlaid.unsignedAppCount >= 2)
  }

  /// 验证 TCC 全局审计覆盖旧版表结构、缺少必需列、可执行文件路径解析、包映射去重与孤儿名称推导。
  @Test(
    "TccPermissionInspector+GlobalAudit covers legacy schema, missing columns, executables, and resolver"
  )
  func tccGlobalAuditSchemaAndResolutionBranches() async throws {
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-tcc-global-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let existingBin = tmpDir.appendingPathComponent("custom-cli")
    try Data("#!/bin/sh\n".utf8).write(to: existingBin)

    let userDB = tmpDir.appendingPathComponent("user.db").path
    var db1: OpaquePointer?
    #expect(sqlite3_open(userDB, &db1) == SQLITE_OK)
    let legacySQL = """
      CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, auth_value INTEGER NOT NULL);
      INSERT INTO access VALUES ('kTCCServiceCamera', 'com.installed.app', 2);
      INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.resolved.app', 2);
      INSERT INTO access VALUES ('kTCCServicePhotos', 'com.orphan.my_cool-tool', 2);
      INSERT INTO access VALUES ('kTCCServiceCalendar', 'singleword', 2);
      INSERT INTO access VALUES ('kTCCServiceReminders', '/Applications/Owned.app/Contents/MacOS/Owned', 2);
      INSERT INTO access VALUES ('kTCCServiceScreenCapture', '/usr/bin/python3', 2);
      INSERT INTO access VALUES ('kTCCServiceAppleEvents', '\(existingBin.path)', 2);
      INSERT INTO access VALUES ('kTCCServiceLocation', '/tmp/missing-bin-\(UUID().uuidString)', 2);
      INSERT INTO access VALUES ('', 'com.blank.service', 2);
      """
    #expect(sqlite3_exec(db1, legacySQL, nil, nil, nil) == SQLITE_OK)
    sqlite3_close(db1)

    let badSchemaDB = tmpDir.appendingPathComponent("badschema.db").path
    var db2: OpaquePointer?
    #expect(sqlite3_open(badSchemaDB, &db2) == SQLITE_OK)
    #expect(sqlite3_exec(db2, "CREATE TABLE access (only_col TEXT);", nil, nil, nil) == SQLITE_OK)
    sqlite3_close(db2)

    let software: [SoftwareItem] = [
      SoftwareItem(
        id: "f-dup", name: "FormulaDup", bundleID: "com.installed.app", version: "1",
        source: .homebrewFormula, installPath: "/opt/homebrew/Cellar/dup"
      ),
      SoftwareItem(
        id: "a-real", name: "InstalledApp", bundleID: "com.installed.app", version: "1",
        source: .appBundle, installPath: "/Applications/InstalledApp.app",
        codeSignStatus: .signedValid
      ),
      SoftwareItem(
        id: "a-empty", name: "NoBid", bundleID: "   ", version: "1",
        source: .appBundle, installPath: "/Applications/NoBid.app"
      ),
      SoftwareItem(
        id: "a-owned", name: "OwnedApp", bundleID: "com.owned.app", version: "1",
        source: .appBundle, installPath: "/Applications/Owned.app",
        codeSignStatus: .signedValid
      ),
    ]

    let report = await TccPermissionInspector.auditGlobal(
      installedSoftware: software,
      userDBPath: userDB,
      systemDBPath: badSchemaDB,
      bundleInstallResolver: { bid in
        bid == "com.resolved.app" ? URL(fileURLWithPath: "/System/Applications/Resolved.app") : nil
      },
      nowEpochSecs: 1_780_000_000
    )
    #expect(!report.userDBRestricted)
    #expect(report.systemDBRestricted)
    #expect(report.isPartiallyRestricted)
    #expect(
      report.entries.contains {
        $0.clientBundleID == "com.installed.app" && $0.clientDisplayName == "InstalledApp"
      })
    #expect(
      report.entries.contains { $0.clientBundleID == "com.resolved.app" && $0.isAppleSystemApp })
    #expect(
      report.entries.contains { $0.clientDisplayName == "My cool tool" && $0.isLeftoverOrphan })
    #expect(
      report.entries.contains {
        $0.clientDisplayName == "OwnedApp" && $0.clientType == .executablePath
      })
    #expect(
      report.entries.contains { $0.clientBundleID == "/usr/bin/python3" && $0.isAppleSystemApp })
    #expect(report.entries.contains { $0.clientBundleID == existingBin.path && $0.isInstalled })
  }

  /// 验证 VisionSimilarImageClusterer 空输入、清晰度边界、解码降级、大批量进度、多组排序与任务取消。
  @Test(
    "VisionSimilarImageClusterer handles empty input, decode fallback, sorting, progress, and cancel"
  )
  func visionClustererCoversFallbackSortingProgressAndCancel() async throws {
    let clusterer = VisionSimilarImageClusterer()
    let emptyReport = try await clusterer.cluster(
      preScan: SimilarImagePreScanReport(
        scannedRoots: ["/tmp"], totalImagesScanned: 0, buckets: []),
      sensitivity: .balanced
    )
    #expect(emptyReport.groups.isEmpty)

    let tinyImg = try makeCheckerCGImage(width: 2, height: 2, tile: 1)
    #expect(VisionSimilarImageClusterer.computeLaplacianSharpness(cgImage: tinyImg) == 0)
    let largeImg = try makeCheckerCGImage(width: 400, height: 300, tile: 10)
    #expect(VisionSimilarImageClusterer.computeLaplacianSharpness(cgImage: largeImg) > 0)
    #expect(
      VisionSimilarImageClusterer.computeLaplacianSharpness(atPath: "/tmp/no-such-img.png") == 0)

    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-vision-cov-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let validPNG = tmpDir.appendingPathComponent("valid.png")
    try writePNG(largeImg, to: validPNG)
    #expect(VisionSimilarImageClusterer.computeLaplacianSharpness(atPath: validPNG.path) > 0)

    var corruptBucketA: [SimilarImageCandidate] = []
    for idx in 0..<5 {
      let path = tmpDir.appendingPathComponent("bad_a_\(idx).png").path
      try Data("corrupt-\(idx)".utf8).write(to: URL(fileURLWithPath: path))
      corruptBucketA.append(
        SimilarImageCandidate(
          id: "ca-\(idx)", path: path, fileName: "bad_a_\(idx).png",
          sizeBytes: UInt64(1_000 + idx * 100), width: 800, height: 600,
          dhash: 0xAA, phash: 0xBB, capturedEpochSecs: 100, modifiedEpochSecs: 100,
          exifScore: UInt32(idx * 10), format: "png"
        )
      )
    }

    var corruptBucketB: [SimilarImageCandidate] = []
    for idx in 0..<4 {
      let path = tmpDir.appendingPathComponent("bad_b_\(idx).png").path
      try Data("corrupt-b-\(idx)".utf8).write(to: URL(fileURLWithPath: path))
      corruptBucketB.append(
        SimilarImageCandidate(
          id: "cb-\(idx)", path: path, fileName: "bad_b_\(idx).png",
          sizeBytes: UInt64(5_000 + idx * 100), width: 1200, height: 900,
          dhash: 0xCC, phash: 0xDD, capturedEpochSecs: 200, modifiedEpochSecs: 200,
          exifScore: 50, format: "png"
        )
      )
    }

    let progressEvents = Mutex<[ScanProgressEvent]>([])
    let preScan = SimilarImagePreScanReport(
      scannedRoots: [tmpDir.path],
      totalImagesScanned: 9,
      buckets: [
        SimilarImageBucket(id: "b1", candidates: corruptBucketA),
        SimilarImageBucket(id: "b2", candidates: corruptBucketB),
      ]
    )
    let report = try await clusterer.cluster(preScan: preScan, sensitivity: .balanced) { ev in
      progressEvents.withLock { $0.append(ev) }
    }
    #expect(report.groups.count == 2)
    #expect(report.groups[0].reclaimableBytes >= report.groups[1].reclaimableBytes)
    #expect(report.warnings.count == 9)
    #expect(progressEvents.withLock { $0.count } >= 3)

    let cancelledTask = Task {
      try await clusterer.cluster(preScan: preScan, sensitivity: .balanced)
    }
    cancelledTask.cancel()
    await #expect(throws: CancellationError.self) {
      _ = try await cancelledTask.value
    }
  }
}
